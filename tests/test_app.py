from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest

from src.config import Settings, parse_proxy_pool
from src.db import AccountDB, parse_account_line
from src.oauth_protocol import (
    CODEX_CLIENT_ID,
    CodexOAuthResult,
    ProtocolError,
    build_codex_authorize_url,
    extract_callback_params,
    generate_pkce,
    is_codex_redirect_uri,
    parse_id_token,
)
from src.proxy_chain import ProxyChainManager, _is_hop_in_cooldown, _is_http_200, _mark_hop_failed, _mark_hop_ok
from src.proxy_router import ProxyHealthRouter
from src.scheduler import OAuthBatchScheduler
from src.sub2api_client import Sub2ApiClient, Sub2ApiConfig
from src.totp import current_totp, normalize_totp_secret
from src.webapp import create_app


def _make_fake_jwt(claims: dict) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode("ascii")
    pl = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{hdr}.{pl}.sig"


def _make_app(tmp_path: Path, *, env_text: str = "", **sched_kwargs):
    if env_text:
        (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    settings = Settings(project_root=tmp_path, data_dir=tmp_path / "data", log_dir=tmp_path / "logs")
    db = AccountDB(settings.db_path)
    sched = OAuthBatchScheduler(settings, db, **sched_kwargs)
    app = create_app(settings, db=db, scheduler=sched)
    app.config["TESTING"] = True
    return app, settings, db


def test_pkce_callback_and_id_token_parsing():
    verifier, challenge = generate_pkce()
    assert len(verifier) > 40 and "=" not in challenge
    url = build_codex_authorize_url("st_123", challenge)
    assert CODEX_CLIENT_ID in url
    assert "localhost%3A1455%2Fauth%2Fcallback" in url

    cb = "http://localhost:1455/auth/callback?code=ac_test_999&state=st_123"
    assert is_codex_redirect_uri(cb) is True
    assert extract_callback_params(cb, expected_state="st_123") == ("ac_test_999", "st_123")
    with pytest.raises(ProtocolError):
        extract_callback_params("http://localhost:1455/auth/callback?code=ac_1&state=wrong", expected_state="st_123")

    idt = _make_fake_jwt(
        {
            "email": "User@Example.com",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acc_org_1",
                "chatgpt_plan_type": "plus",
            },
        }
    )
    claims = parse_id_token(idt)
    assert claims == {"email": "user@example.com", "account_id": "acc_org_1", "plan_type": "plus"}

    assert normalize_totp_secret("jbsw y3dp ehp k3pxp") == "JBSWY3DPEHPK3PXP"
    assert len(current_totp("JBSWY3DPEHPK3PXP")) == 6
    assert parse_account_line("alice@example.com----pw1----JBSWY3DPEHPK3PXP----https://mail.test/c")[0] == "alice@example.com"


def test_oauth_protocol_sentinel_header_smoke(monkeypatch):
    from src.oauth_protocol import ProtocolSession

    sess = ProtocolSession()
    monkeypatch.setattr(
        sess,
        "sentinel_challenge",
        lambda flow: {
            "persona": "chatgpt-noauth",
            "token": "tok_test_123",
            "proofofwork": {"required": False},
        },
    )
    h, so = sess.sentinel_header("authorize_continue")
    parsed = json.loads(h)
    assert parsed["c"] == "tok_test_123"
    assert parsed["flow"] == "authorize_continue"
    assert so == ""


def test_local_oauth_refresh_phone_required_and_exports(tmp_path: Path):
    calls: list[dict] = []

    def fake_fetch(*, email, password, totp_secret, proxy="", **kwargs):
        calls.append({"kind": "local", "email": email, "proxy": proxy})
        if email == "plus@example.com" and len(calls) == 1:
            raise ProtocolError("CF 403", code="challenge_blocked", retryable=True)
        if email == "phone@example.com":
            raise ProtocolError("触发 add_phone", code="phone_required", retryable=False)
        plan = "plus" if email.startswith("plus") else "free"
        return CodexOAuthResult(
            email=email,
            access_token=f"at_{email}",
            refresh_token=f"rt_{email}",
            id_token=_make_fake_jwt({"email": email, "https://api.openai.com/auth": {"chatgpt_account_id": f"org_{plan}", "chatgpt_plan_type": plan}}),
            account_id=f"org_{plan}",
            plan_type=plan,
            expires_at="2099-01-01T00:00:00Z",
            last_refresh="2026-12-11T00:00:00Z",
        )

    def fake_refresh(*, refresh_token, fallback_email="", proxy="", **kwargs):
        calls.append({"kind": "refresh", "rt": refresh_token})
        return CodexOAuthResult(
            email=fallback_email,
            access_token=f"at_refreshed_{fallback_email}",
            refresh_token=f"rt_rotated_{fallback_email}",
            id_token="",
            account_id="org_plus",
            plan_type="plus",
            expires_at="2099-02-01T00:00:00Z",
            last_refresh="2026-12-11T01:00:00Z",
        )

    app, _settings, _db = _make_app(
        tmp_path,
        env_text='PROXY_POOL=["http://127.0.0.1:7897","http://127.0.0.1:7898"]\n',
        oauth_fetcher=fake_fetch,
        token_refresher=fake_refresh,
    )
    client = app.test_client()

    imp = client.post(
        "/api/accounts/import",
        json={
            "text": (
                "plus@example.com----pw1----JBSWY3DPEHPK3PXP\n"
                "free@example.com----pw2----JBSWY3DPEHPK3PXP\n"
                "phone@example.com----pw3----JBSWY3DPEHPK3PXP\n"
            )
        },
    ).get_json()
    assert imp["inserted"] == 3
    assert imp["counts"]["pending_oauth"] == 3

    client.post("/api/batch/start", json={"scope": "all", "mode": "local", "concurrency": 1, "retry_limit": 1})
    for _ in range(100):
        ov = client.get("/api/overview").get_json()
        if not ov["batch"]["active"]:
            break
        time.sleep(0.05)

    assert ov["counts"]["has_oauth"] == 2
    assert ov["counts"]["plus"] == 1
    assert ov["counts"]["free"] == 1
    assert ov["counts"]["phone_required"] == 1

    # 1s refresh updates rotated refresh_token
    plus_row = client.get("/api/accounts?filter=plus").get_json()["accounts"][0]
    client.post("/api/batch/start", json={"account_ids": [plus_row["id"]], "mode": "refresh", "concurrency": 1})
    for _ in range(80):
        ov = client.get("/api/overview").get_json()
        if not ov["batch"]["active"]:
            break
        time.sleep(0.05)

    tok_detail = client.get(f"/api/accounts/{plus_row['id']}/token").get_json()
    assert tok_detail["access_token"] == "at_refreshed_plus@example.com"
    assert tok_detail["refresh_token"] == "rt_rotated_plus@example.com"

    # Sub2API batch import JSON export
    exp = client.post(
        "/api/export",
        json={"format": "sub2api_json", "filter": "plus", "only_unexported": True, "only_oauth": True, "mark_exported": True, "note": "Sub2批次", "as_json": True},
    ).get_json()
    assert exp["count"] == 1
    parsed_sub2 = json.loads(exp["text"])
    assert parsed_sub2["type"] == "sub2api-data"
    assert parsed_sub2["accounts"][0]["credentials"]["refresh_token"] == "rt_rotated_plus@example.com"

    # Second unexported export excludes already exported plus
    exp2 = client.post(
        "/api/export",
        json={"format": "sub2api_json", "filter": "plus", "only_unexported": True, "only_oauth": True, "as_json": True},
    ).get_json()
    assert exp2["count"] == 0

    # Codex auth bundle + refresh_token txt + CSV ledger
    auth_exp = client.post("/api/export", json={"format": "codex_auth_json", "filter": "free", "as_json": True}).get_json()
    assert json.loads(auth_exp["text"])[0]["type"] == "codex"
    rt_exp = client.post("/api/export", json={"format": "refresh_token", "filter": "free", "as_json": True}).get_json()
    assert rt_exp["text"].strip() == "free@example.com----rt_free@example.com"
    csv_resp = client.post("/api/export", json={"format": "csv"})
    assert "plus@example.com" in csv_resp.get_data(as_text=True)


def test_sub2api_direct_push_and_rest_api(tmp_path: Path):
    posted_requests: list[tuple[str, str, dict | None]] = []

    class _FakeResp:
        def __init__(self, status_code: int, payload: dict):
            self.status_code = status_code
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    class _FakeSub2Http:
        def __init__(self):
            self.cb_calls = 0

        def request(self, method, url, headers=None, params=None, data=None, timeout=20, **kwargs):
            body = json.loads(data) if data else None
            posted_requests.append((method, url, body))
            if method == "GET" and "/api/v1/admin/accounts" in url:
                return _FakeResp(200, {"code": 0, "data": {"items": [], "total": 0}})
            if url.endswith("/generate-auth-url"):
                return _FakeResp(
                    200,
                    {
                        "data": {
                            "auth_url": "https://auth.openai.com/oauth/authorize?state=sub2_st_1&redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback",
                            "session_id": "sess_sub2_1",
                            "state": "sub2_st_1",
                        }
                    },
                )
            self.cb_calls += 1
            if self.cb_calls == 1:
                return _FakeResp(409, {"error": "temporary lock"})
            return _FakeResp(200, {"data": {"id": "sub2_999", "name": "push@example.com", "message": "created ok"}})

        def close(self):
            pass

    fake_http = _FakeSub2Http()

    def fake_cb_runner(*, authorize_url, expected_state, **kwargs):
        assert "sub2_st_1" in authorize_url
        return f"http://localhost:1455/auth/callback?code=ac_sub2_code&state={expected_state}", None

    app, _settings, db = _make_app(
        tmp_path,
        env_text=(
            "WEBUI_PASSWORD=admin123\n"
            "API_TOKEN=tok_sub2\n"
            "SUB2API_API_BASE=https://sub2.test\n"
            "SUB2API_API_KEY=key_abc\n"
            "SUB2_GROUP_IDS=2\n"
        ),
        callback_runner=fake_cb_runner,
        sub2_client_factory=lambda cfg: Sub2ApiClient(
            Sub2ApiConfig(**{**cfg.__dict__, "retry_delay": 0.05}),
            http_client=fake_http,
        ),
    )
    client = app.test_client()

    # Auth guard checks
    assert client.get("/api/overview").status_code == 401
    assert client.post("/api/v1/oauth", json={}).status_code == 401
    assert client.post("/login", data={"password": "admin123"}, follow_redirects=False).status_code == 302
    assert client.post("/api/sub2api/test", json={}).status_code == 200

    # REST API direct Sub2API push
    r = client.post(
        "/api/v1/oauth",
        headers={"Authorization": "Bearer tok_sub2"},
        json={"mode": "sub2", "line": "push@example.com----pw1----JBSWY3DPEHPK3PXP"},
    )
    assert r.status_code == 200
    body = r.get_json()
    assert body["sub2_account_id"] == "sub2_999"
    assert db.counts()["sub2_pushed"] == 1
    assert any(
        u.endswith("/create-from-oauth") and b["code"] == "ac_sub2_code" and b.get("group_ids") == [2]
        for _m, u, b in posted_requests
        if b
    )


def test_proxy_chain_and_router_cooldowns(tmp_path: Path):
    assert parse_proxy_pool('["http://127.0.0.1:7897"]') == ["http://127.0.0.1:7897"]
    assert _is_http_200("HTTP/1.1 200 Connection established\r\n\r\n") is True
    assert _is_http_200("HTTP/1.1 407 Proxy Auth Required\r\n\r\n") is False

    hop = ("127.0.0.1", 7897, "")
    _mark_hop_failed(hop)
    assert _is_hop_in_cooldown(hop) is True
    _mark_hop_ok(hop)
    assert _is_hop_in_cooldown(hop) is False

    chain = ProxyChainManager(tmp_path / "chain.json")
    st = chain.configure(
        enabled=True,
        first_hop="http://127.0.0.1:7897",
        upstreams="http://u1:p1@1.2.3.4:1001",
        base_port=39300,
    )
    try:
        assert st["running"] is True
        assert st["active_count"] == 1
    finally:
        chain.stop()

    now = [100.0]
    router = ProxyHealthRouter(clock=lambda: now[0])
    router.record_failure("http://p1", "HTTP 403 challenge")
    snap = {item["proxy"]: item for item in router.snapshot(["http://p1", "http://p2"])}
    assert snap["http://p1"]["cooldown_remaining"] == 120
    assert snap["http://p2"]["healthy"] is True


def test_pool_sync_heal_apply_credentials_and_auto_patrol(tmp_path: Path):
    sub2_calls: list[tuple[str, str, dict | None]] = []

    class _FakePoolResp:
        def __init__(self, status_code: int, payload=None, text: str = ""):
            self.status_code = status_code
            self._payload = payload
            self.text = text or (json.dumps(payload) if payload is not None else "")

        def json(self):
            return self._payload

    remote_pool = [
        {
            "id": 101,
            "name": "heal@example.com",
            "platform": "openai",
            "type": "oauth",
            "status": "error",
            "schedulable": False,
            "error_message": "401 invalid_grant: token revoked",
            "credentials": {"email": "heal@example.com", "chatgpt_account_id": "org_101"},
            "extra": {"plan_type": "plus"},
        },
        {
            "id": 102,
            "name": "rl@example.com",
            "platform": "openai",
            "type": "oauth",
            "status": "error",
            "schedulable": False,
            "rate_limit_reset_at": "2099-01-01T00:00:00Z",
            "error_message": "429 Too Many Requests",
            "credentials": {"email": "rl@example.com"},
        },
        {
            "id": 103,
            "name": "nomat@example.com",
            "platform": "openai",
            "type": "oauth",
            "status": "error",
            "schedulable": True,
            "error_message": "token_expired",
            "credentials": {"email": "nomat@example.com"},
        },
        {
            "id": 104,
            "name": "ok@example.com",
            "platform": "openai",
            "type": "oauth",
            "status": "active",
            "schedulable": True,
            "error_message": "",
            "credentials": {"email": "ok@example.com"},
        },
    ]

    class _FakePoolHttp:
        def request(self, method, url, headers=None, params=None, data=None, timeout=20, **kwargs):
            body = json.loads(data) if data else None
            sub2_calls.append((method, url, body))
            if method == "GET" and "/api/v1/admin/accounts" in url:
                return _FakePoolResp(200, {"code": 0, "data": {"items": remote_pool, "total": len(remote_pool), "page": 1, "pages": 1}})
            if method == "POST" and url.endswith("/api/v1/admin/accounts/101/apply-oauth-credentials"):
                remote_pool[0]["status"] = "active"
                remote_pool[0]["error_message"] = ""
                return _FakePoolResp(200, {"code": 0, "data": {"id": 101, "status": "active", "credentials_applied": True}})
            if method == "POST" and url.endswith("/api/v1/admin/accounts/101/schedulable"):
                remote_pool[0]["schedulable"] = bool(body and body.get("schedulable"))
                return _FakePoolResp(200, {"code": 0, "data": {"id": 101, "schedulable": remote_pool[0]["schedulable"]}})
            if method == "POST" and "/test" in url:
                sse_body = 'data: {"type":"test_start","message":"Starting"}\n\ndata: {"type":"test_complete","success":true}\n\n'
                return _FakePoolResp(200, None, text=sse_body)
            return _FakePoolResp(404, {"error": f"unexpected {method} {url}"})

        def close(self):
            pass

    def fake_fetch(*, email, password, totp_secret, proxy="", **kwargs):
        assert password == "pw1"
        assert totp_secret == "JBSWY3DPEHPK3PXP"
        return CodexOAuthResult(
            email=email,
            access_token="at_healed_101",
            refresh_token="rt_healed_101",
            id_token=_make_fake_jwt(
                {
                    "email": email,
                    "https://api.openai.com/auth": {
                        "chatgpt_account_id": "org_101",
                        "chatgpt_plan_type": "plus",
                    },
                }
            ),
            account_id="org_101",
            plan_type="plus",
            expires_at="2099-03-01T00:00:00Z",
            last_refresh="2026-12-11T05:00:00Z",
        )

    app, _settings, db = _make_app(
        tmp_path,
        env_text="SUB2API_API_BASE=https://sub2.test\nSUB2API_API_KEY=key_pool\n",
        oauth_fetcher=fake_fetch,
        sub2_client_factory=lambda cfg: Sub2ApiClient(
            Sub2ApiConfig(**{**cfg.__dict__, "retry_delay": 0.05}),
            http_client=_FakePoolHttp(),
        ),
    )
    client = app.test_client()

    # Import material for 101 (401) and 102 (429), leaving 103 & 104 without material
    imp = client.post(
        "/api/accounts/import",
        json={"text": "heal@example.com----pw1----JBSWY3DPEHPK3PXP\nrl@example.com----pw1----JBSWY3DPEHPK3PXP\n"},
    ).get_json()
    assert imp["inserted"] == 2

    sync_res = client.post("/api/sub2api/sync", json={"create_missing_shells": True}).get_json()
    assert sync_res["ok"] is True
    assert sync_res["remote_total"] == 4
    assert sync_res["matched"] == 2
    assert sync_res["created_shells"] == 2
    assert sync_res["counts"]["sub2_needs_relogin"] == 2
    assert sync_res["counts"]["sub2_healable"] == 1
    assert sync_res["counts"]["sub2_rate_limited"] == 1
    assert sync_res["counts"]["missing_material"] == 2
    assert sync_res["counts"]["sub2_healthy"] == 1

    # Patrol run_now must queue ONLY heal@example.com (101), skipping 429 (102) and missing-material (103)
    patrol_res = client.post("/api/sub2api/patrol", json={"run_now": True}).get_json()
    assert patrol_res["ok"] is True
    assert patrol_res["auto_queued"] == 1

    for _ in range(100):
        ov = client.get("/api/overview").get_json()
        if not ov["batch"]["active"]:
            break
        time.sleep(0.05)

    assert ov["counts"]["sub2_healable"] == 0
    assert ov["counts"]["sub2_healthy"] == 2

    healed_row = client.get("/api/accounts?q=heal@example.com").get_json()["accounts"][0]
    assert healed_row["sub2_health"] == "healthy"
    assert healed_row["sub2_schedulable"] is True
    assert healed_row["sub2_last_healed_at"]
    assert healed_row["has_material"] is True

    # Material password & 2FA preserved intact
    mat = client.get(f"/api/accounts/{healed_row['id']}/material").get_json()
    assert mat["password"] == "pw1"
    assert mat["totp_secret"] == "JBSWY3DPEHPK3PXP"

    assert any(
        u.endswith("/accounts/101/apply-oauth-credentials")
        and b.get("type") == "oauth"
        and b.get("credentials", {}).get("access_token") == "at_healed_101"
        for _m, u, b in sub2_calls
        if b
    )
    assert any(u.endswith("/accounts/101/schedulable") and b == {"schedulable": True} for _m, u, b in sub2_calls if b is not None)
    assert any(u.endswith("/accounts/101/test") for _m, u, _b in sub2_calls)

    # Single-account SSE probe endpoint works
    test_res = client.post(f"/api/accounts/{healed_row['id']}/sub2-test", json={}).get_json()
    assert test_res["ok"] is True


def test_sub2_test_account_model_fallback():
    calls: list[tuple[str, str, dict | None]] = []

    class _Resp:
        def __init__(self, payload=None, text: str = ""):
            self.status_code = 200
            self._payload = payload
            self.text = text or (json.dumps(payload) if payload is not None else "")

        def json(self):
            return self._payload

    class _Http:
        def request(self, method, url, headers=None, data=None, timeout=20, **kwargs):
            body = json.loads(data) if data else None
            calls.append((method, url, body))
            if method == "GET" and url.endswith("/models"):
                return _Resp({"code": 0, "data": [{"id": "gpt-image-1"}, {"id": "gpt-6.1-sol"}]})
            if body == {}:
                return _Resp(None, text='data: {"type":"error","error":"model_not_found: gpt-5.4"}\n\n')
            if body == {"model_id": "gpt-6.1-sol"}:
                return _Resp(None, text='data: {"type":"test_complete","success":true}\n\n')
            return _Resp(None, text='data: {"type":"error","error":"unexpected"}\n\n')

        def close(self):
            pass

    c = Sub2ApiClient(Sub2ApiConfig(api_base="https://sub2.test", api_key="k"), http_client=_Http())
    res = c.test_account("110")
    assert res["ok"] is True
    assert res["model_id"] == "gpt-6.1-sol"


def test_sub2_pool_only_and_multi_workspace_same_email(tmp_path: Path):
    remote_items = [
        {
            "id": 201,
            "name": "Workspace A",
            "platform": "openai",
            "type": "oauth",
            "status": "active",
            "schedulable": True,
            "credentials": {"email": "shared@example.com", "chatgpt_account_id": "ws_a"},
        },
        {
            "id": 202,
            "name": "Workspace B",
            "platform": "openai",
            "type": "oauth",
            "status": "error",
            "schedulable": False,
            "error_message": "401 token_expired",
            "credentials": {"email": "shared@example.com", "chatgpt_account_id": "ws_b"},
        },
    ]

    class _PoolOnlyResp:
        def __init__(self, payload):
            self.status_code = 200
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    class _PoolOnlyHttp:
        def request(self, method, url, **kwargs):
            return _PoolOnlyResp({"code": 0, "data": {"items": remote_items, "total": len(remote_items), "page": 1, "pages": 1}})

        def close(self):
            pass

    app, _settings, db = _make_app(
        tmp_path,
        env_text="SUB2API_API_BASE=https://sub2.test\nSUB2API_API_KEY=k\nSUB2_POOL_ONLY=true\n",
        sub2_client_factory=lambda cfg: Sub2ApiClient(cfg, http_client=_PoolOnlyHttp()),
    )
    client = app.test_client()

    # Import two materials: one for local-only account, one matching both workspaces
    imp = client.post(
        "/api/accounts/import",
        json={"text": "localonly@example.com----pw0----JBSWY3DPEHPK3PXP\n"},
    ).get_json()
    assert imp["cached_only"] == 1
    assert db.counts()["total"] == 0

    sync1 = client.post("/api/sub2api/sync", json={"create_missing_shells": True}).get_json()
    assert sync1["remote_total"] == 2
    assert db.counts()["total"] == 2
    assert db.counts()["sub2_pushed"] == 2

    rows = client.get("/api/accounts").get_json()["accounts"]
    assert {r["sub2_account_id"] for r in rows} == {"201", "202"}
    assert {r["sub2_name"] for r in rows} == {"Workspace A", "Workspace B"}

    # Importing material for shared@example.com fills BOTH #201 and #202
    imp2 = client.post(
        "/api/accounts/import",
        json={"text": "shared@example.com----pw_shared----JBSWY3DPEHPK3PXP\n"},
    ).get_json()
    assert imp2["updated"] == 2
    assert db.counts()["with_material"] == 2
    assert db.counts()["sub2_healable"] == 1

    # Later if localonly@example.com appears in Sub2API, material auto-matches from account_materials
    remote_items.append(
        {
            "id": 203,
            "name": "localonly@example.com",
            "platform": "openai",
            "type": "oauth",
            "status": "active",
            "schedulable": True,
            "credentials": {"email": "localonly@example.com", "chatgpt_account_id": "ws_203"},
        }
    )
    client.post("/api/sub2api/sync", json={"create_missing_shells": True})
    assert db.counts()["total"] == 3
    assert db.counts()["with_material"] == 3


def test_pick_workspace_from_json_auth_session_with_target():
    from src.oauth_protocol import ProtocolSession, _pick_workspace_id

    ps = ProtocolSession()
    try:
        ps._last_auth_session = {
            "workspaces": [
                {"id": "8259e8f2-e109-41f9-b798-73925898b825", "kind": "personal"},
                {"id": "1d66bd74-cd0d-4b0a-881b-a9f5182c4427", "kind": "organization", "name": "maile123的4号工作空间"},
            ]
        }
        # Without target prefers personal
        assert _pick_workspace_id(ps) == "8259e8f2-e109-41f9-b798-73925898b825"
        # With target selects exact organization workspace matching Sub2 account
        assert _pick_workspace_id(ps, target_workspace_id="1d66bd74-cd0d-4b0a-881b-a9f5182c4427") == "1d66bd74-cd0d-4b0a-881b-a9f5182c4427"
    finally:
        ps.close()


def test_challenge_blocked_rotates_extra_proxies_and_429_test_marks_rate_limited(tmp_path: Path):
    seen_proxies: list[str] = []

    def fake_fetch(*, email, password, totp_secret, proxy="", **kwargs):
        seen_proxies.append(proxy)
        if len(seen_proxies) < 4:
            raise ProtocolError("CF 403", code="challenge_blocked", retryable=True)
        return CodexOAuthResult(
            email=email,
            access_token="at_ok",
            refresh_token="rt_ok",
            id_token=_make_fake_jwt({"email": email, "https://api.openai.com/auth": {"chatgpt_account_id": "ws_1", "chatgpt_plan_type": "plus"}}),
            account_id="ws_1",
            plan_type="plus",
            expires_at="2099-01-01T00:00:00Z",
            last_refresh="2026-12-11T00:00:00Z",
        )

    class _Resp:
        def __init__(self, status_code: int, payload=None, text: str = ""):
            self.status_code = status_code
            self._payload = payload
            self.text = text or (json.dumps(payload) if payload is not None else "")

        def json(self):
            return self._payload

    class _Http:
        def request(self, method, url, **kwargs):
            if method == "GET" and "/api/v1/admin/accounts" in url:
                return _Resp(200, {"code": 0, "data": {"items": [{"id": 301, "name": "cf@example.com", "platform": "openai", "type": "oauth", "status": "error", "schedulable": True, "error_message": "401 expired", "credentials": {"email": "cf@example.com"}}], "total": 1, "page": 1, "pages": 1}})
            if "apply-oauth-credentials" in url:
                return _Resp(200, {"code": 0, "data": {"id": 301}})
            if "/test" in url:
                return _Resp(200, None, text='data: {"type":"error","error":"API returned 429: usage_limit_reached"}\n\n')
            return _Resp(404, {})

        def close(self):
            pass

    app, _s, db = _make_app(
        tmp_path,
        env_text=(
            "SUB2API_API_BASE=https://sub2.test\n"
            "SUB2API_API_KEY=k\n"
            'PROXY_POOL=["http://p1:1","http://p2:2","http://p3:3","http://p4:4","http://p5:5"]\n'
        ),
        oauth_fetcher=fake_fetch,
        sub2_client_factory=lambda cfg: Sub2ApiClient(cfg, http_client=_Http()),
    )
    client = app.test_client()
    client.post("/api/accounts/import", json={"text": "cf@example.com----pw----JBSWY3DPEHPK3PXP\n"})
    client.post("/api/sub2api/sync", json={"create_missing_shells": True})
    acc = db.get_by_email("cf@example.com")
    assert acc is not None

    # retry_limit=1 normally gives 2 attempts, but challenge_blocked auto-extends across pool
    client.post("/api/batch/start", json={"account_ids": [acc["id"]], "mode": "heal_sub2", "retry_limit": 1, "concurrency": 1})
    for _ in range(100):
        ov = client.get("/api/overview").get_json()
        if not ov["batch"]["active"]:
            break
        time.sleep(0.05)

    assert len(seen_proxies) == 4
    updated = db.get_account(acc["id"])
    assert updated is not None
    assert updated["status"] == "success"
    assert updated["sub2_health"] == "rate_limited"


def test_legacy_sqlite_schema_migration(tmp_path: Path):
    import sqlite3

    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    conn.executescript(
        """
        CREATE TABLE accounts (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL DEFAULT '',
            totp_secret TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending',
            stage TEXT NOT NULL DEFAULT '',
            message TEXT NOT NULL DEFAULT '',
            error_code TEXT NOT NULL DEFAULT '',
            access_token TEXT NOT NULL DEFAULT '',
            refresh_token TEXT NOT NULL DEFAULT '',
            id_token TEXT NOT NULL DEFAULT '',
            token_json TEXT NOT NULL DEFAULT '',
            expires_at TEXT NOT NULL DEFAULT '',
            last_refresh TEXT NOT NULL DEFAULT '',
            plan_type TEXT NOT NULL DEFAULT '',
            chatgpt_account_id TEXT NOT NULL DEFAULT '',
            sub2_pushed_at TEXT NOT NULL DEFAULT '',
            sub2_account_id TEXT NOT NULL DEFAULT '',
            sub2_message TEXT NOT NULL DEFAULT '',
            raw_material TEXT NOT NULL DEFAULT '',
            extra_url TEXT NOT NULL DEFAULT '',
            exported_at TEXT NOT NULL DEFAULT '',
            export_count INTEGER NOT NULL DEFAULT 0,
            note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
    )
    conn.close()

    migrated = AccountDB(legacy_db)
    counts = migrated.counts()
    assert counts["total"] == 0


def test_onboard_all_workspaces_creates_multi_sub2_rows(tmp_path: Path):
    def fake_all_ws(**kwargs):
        em = kwargs["email"]
        return [
            CodexOAuthResult(
                email=em,
                access_token="at-ws-a",
                refresh_token="rt-ws-a",
                id_token="id-ws-a",
                account_id="ws-aaaa-1111",
                plan_type="team",
                expires_at="2027-01-01T00:00:00Z",
                last_refresh="2026-12-13T00:00:00Z",
            ),
            CodexOAuthResult(
                email=em,
                access_token="at-ws-b",
                refresh_token="rt-ws-b",
                id_token="id-ws-b",
                account_id="ws-bbbb-2222",
                plan_type="team",
                expires_at="2027-01-01T00:00:00Z",
                last_refresh="2026-12-13T00:00:00Z",
            ),
        ]

    created_names: list[str] = []

    class FakeSub2:
        def create_account_from_oauth_result(self, oauth_res, *, name="", extra_notes=""):
            created_names.append(name)
            sid = "201" if oauth_res.account_id == "ws-aaaa-1111" else "202"
            return {"id": sid, "created": True, "message": f"已入池 Sub2API #{sid}"}

    app, _s, db = _make_app(
        tmp_path,
        env_text=(
            "SUB2API_API_BASE=https://sub2.example.test\n"
            "SUB2API_API_KEY=test-key\n"
            "SUB2_GROUP_IDS=2,10\n"
            "SUB2_POOL_ONLY=1\n"
            "SUB2_VERIFY_AFTER_HEAL=0\n"
        ),
        all_workspace_fetcher=fake_all_ws,
        sub2_client_factory=lambda _cfg: FakeSub2(),
    )
    client = app.test_client()

    resp = client.post(
        "/api/accounts/onboard",
        json={"text": "multi@example.com----Pass123!----JBSWY3DPEHPK3PXP"},
    )
    assert resp.status_code == 200, resp.get_json()
    body = resp.get_json()
    assert body["ok"] is True
    assert body["inserted"] == 1

    for _ in range(80):
        ov = client.get("/api/overview").get_json()
        if not ov["batch"]["active"]:
            break
        time.sleep(0.05)

    rows = db.list_accounts(include_secrets=True)
    assert len(rows) == 2
    assert {r["chatgpt_account_id"] for r in rows} == {"ws-aaaa-1111", "ws-bbbb-2222"}
    assert {r["sub2_account_id"] for r in rows} == {"201", "202"}
    assert all(r["has_material"] and r["status"] == "success" for r in rows)
    assert created_names == ["multi@example.com (ws-aaaa-)", "multi@example.com (ws-bbbb-)"]
