"""Sub2API admin client: pool sync, in-place OAuth credential update (apply-oauth-credentials), test & export."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from curl_cffi import requests as cffi_requests

from .oauth_protocol import CODEX_CLIENT_ID, CodexOAuthResult, ProtocolError, extract_callback_params


@dataclass
class Sub2ApiConfig:
    api_base: str = ""
    api_key: str = ""
    auth_header: str = "x-api-key"
    auth_prefix: str = ""
    auth_url_path: str = "/api/v1/admin/openai/generate-auth-url"
    callback_path: str = "/api/v1/admin/openai/create-from-oauth"
    payload_mode: str = "create_from_oauth"
    concurrency: int = 3
    priority: int = 50
    proxy_key: str = ""
    group_ids: tuple[int, ...] = ()
    timeout: float = 20.0
    retries: int = 4
    retry_delay: float = 3.0


def parse_group_ids(raw: Any) -> list[int]:
    if raw is None:
        return []
    tokens: list[Any]
    if isinstance(raw, (list, tuple)):
        tokens = list(raw)
    else:
        tokens = str(raw).replace("，", ",").split(",")
    out: list[int] = []
    for tok in tokens:
        s = str(tok or "").strip()
        if not s:
            continue
        try:
            gid = int(s)
        except ValueError:
            continue
        if gid > 0 and gid not in out:
            out.append(gid)
    return out


def _first_non_empty(*vals: Any) -> str:
    for v in vals:
        s = str(v or "").strip()
        if s:
            return s
    return ""


def _extract_state_from_auth_url(auth_url: str) -> str:
    try:
        qs = parse_qs(urlparse(str(auth_url or "")).query)
        return str((qs.get("state") or [""])[0] or "").strip()
    except Exception:
        return ""


def _extract_redirect_uri_from_auth_url(auth_url: str) -> str:
    try:
        qs = parse_qs(urlparse(str(auth_url or "")).query)
        return str((qs.get("redirect_uri") or [""])[0] or "").strip()
    except Exception:
        return ""


def _is_retryable_sub2_error(status: int, text: str) -> bool:
    if status in {408, 409, 425, 429, 500, 502, 503, 504}:
        return True
    low = str(text or "").lower()
    return any(k in low for k in ("timeout", "timed out", "connection", "waiting for oauth callback"))


_RELOGIN_MARKERS = (
    "401",
    "unauthorized",
    "unauthenticated",
    "invalid_grant",
    "refresh_token",
    "refresh token",
    "revoked",
    "token_expired",
    "token expired",
    "invalid_token",
    "re-auth",
    "reauth",
    "expired",
    "authentication failed",
)
_DEACTIVATED_MARKERS = ("account_deactivated", "account_deleted", "account_banned", "account_suspended", "banned")
_RATE_LIMIT_MARKERS = ("429", "rate limit", "rate_limit", "usage limit", "usage_limit", "too many requests", "overload")


def _is_future_iso_timestamp(value: Any) -> bool:
    """Return True only if value is a parseable timestamp strictly in the future."""
    raw = str(value or "").strip()
    if not raw:
        return False
    try:
        from datetime import datetime, timezone

        norm = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt > datetime.now(timezone.utc)
    except Exception:
        return False


def classify_sub2_account(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize one Sub2API GET /api/v1/admin/accounts item and classify whether 2FA relogin is needed."""
    creds = raw.get("credentials") if isinstance(raw.get("credentials"), dict) else {}
    sub2_id = str(raw.get("id") or "").strip()
    name = str(raw.get("name") or "").strip()
    cred_email = str(creds.get("email") or "").strip()
    email = cred_email or (name if "@" in name and " " not in name else "")
    account_id = str(creds.get("chatgpt_account_id") or creds.get("account_id") or "").strip()
    plan_type = str(creds.get("plan_type") or "").strip().lower()
    status = str(raw.get("status") or "").strip().lower() or "active"
    schedulable = bool(raw.get("schedulable", True))
    err_msg = str(raw.get("error_message") or "").strip()
    temp_reason = str(raw.get("temp_unschedulable_reason") or "").strip()
    combined_err = " | ".join(p for p in (err_msg, temp_reason) if p)
    low = combined_err.lower()

    has_active_rate_limit = _is_future_iso_timestamp(raw.get("rate_limit_reset_at")) or _is_future_iso_timestamp(
        raw.get("overload_until")
    )
    if any(k in low for k in _DEACTIVATED_MARKERS):
        health = "deactivated"
    elif any(k in low for k in _RELOGIN_MARKERS):
        health = "needs_relogin"
    elif any(k in low for k in _RATE_LIMIT_MARKERS) or (has_active_rate_limit and status != "error"):
        health = "rate_limited"
    elif status == "error" or not schedulable or err_msg:
        health = "error"
    else:
        health = "healthy"

    return {
        "sub2_account_id": sub2_id,
        "name": name,
        "email": email.lower(),
        "chatgpt_account_id": account_id,
        "plan_type": plan_type,
        "sub2_status": status,
        "sub2_schedulable": schedulable,
        "sub2_error": combined_err[:480],
        "sub2_health": health,
    }


def build_apply_oauth_payload(res: CodexOAuthResult) -> dict[str, Any]:
    """Build payload matching Sub2API v0.2.27 ApplyOAuthCredentialsRequest."""
    creds: dict[str, Any] = {
        "access_token": res.access_token,
        "client_id": CODEX_CLIENT_ID,
    }
    if res.expires_at:
        creds["expires_at"] = res.expires_at
    if res.refresh_token:
        creds["refresh_token"] = res.refresh_token
    if res.id_token:
        creds["id_token"] = res.id_token
    if res.email:
        creds["email"] = res.email
    if res.account_id:
        creds["chatgpt_account_id"] = res.account_id
    if res.plan_type:
        creds["plan_type"] = res.plan_type
    return {"type": "oauth", "credentials": creds}


class Sub2ApiClient:
    """Client for Sub2API OpenAI OAuth creation, pool listing, in-place credential healing, and testing."""

    def __init__(self, cfg: Sub2ApiConfig, *, http_client: Any = None):
        self.cfg = cfg
        self._http = http_client

    def _base(self) -> str:
        raw = str(self.cfg.api_base or "").strip().rstrip("/")
        if not raw:
            raise ProtocolError("尚未配置 Sub2API 服务地址 (SUB2API_API_BASE)", code="sub2_unconfigured", retryable=False)
        parsed = urlparse(raw)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ProtocolError(f"Sub2API 服务地址格式无效: {raw}", code="sub2_invalid_url", retryable=False)
        return raw

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "sub2api-pool-healer/1.0",
        }
        key = str(self.cfg.api_key or "").strip()
        auth_header = str(self.cfg.auth_header or "x-api-key").strip() or "x-api-key"
        prefix = str(self.cfg.auth_prefix or "").strip()
        if key:
            headers[auth_header] = f"{prefix} {key}".strip() if prefix else key
        return headers

    def _request_raw(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        accept: str = "application/json",
        timeout_override: float | None = None,
    ) -> tuple[int, str, dict[str, Any]]:
        base = self._base()
        norm_path = "/" + str(path or "").lstrip("/")
        url = f"{base}{norm_path}"
        headers = self._headers()
        if accept:
            headers["Accept"] = accept
        owns_session = self._http is None
        sess = self._http or cffi_requests.Session()
        eff_timeout = float(timeout_override) if timeout_override is not None else float(self.cfg.timeout or 20.0)
        try:
            try:
                resp = sess.request(
                    method.upper(),
                    url,
                    headers=headers,
                    data=None if body is None else json.dumps(body, ensure_ascii=False),
                    timeout=eff_timeout,
                )
            except Exception as exc:
                raise ProtocolError(
                    f"Sub2API 请求异常 {method.upper()} {norm_path}: {type(exc).__name__}: {exc}",
                    code="sub2_network_error",
                    retryable=True,
                ) from exc

            status = int(getattr(resp, "status_code", 0) or 0)
            raw_text = str(getattr(resp, "text", "") or "")
            try:
                payload = resp.json()
            except Exception:
                payload = {}
            if status < 200 or status >= 300:
                msg = ""
                if isinstance(payload, dict):
                    msg = _first_non_empty(
                        payload.get("error"),
                        payload.get("message"),
                        payload.get("detail"),
                        payload.get("reason"),
                    )
                text_snip = msg or raw_text[:300]
                retryable = _is_retryable_sub2_error(status, text_snip)
                raise ProtocolError(
                    f"Sub2API {method.upper()} {norm_path} 失败 HTTP {status}: {text_snip}",
                    code=f"sub2_http_{status}",
                    status=status,
                    retryable=retryable,
                )
            return status, raw_text, payload if isinstance(payload, dict) else {}
        finally:
            if owns_session:
                try:
                    sess.close()
                except Exception:
                    pass

    def _request_json(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        _, _, payload = self._request_raw(method, path, body)
        return payload

    def list_openai_accounts(self, *, page_size: int = 100, status_filter: str = "") -> list[dict[str, Any]]:
        """Pull all OpenAI OAuth accounts from GET /api/v1/admin/accounts."""
        items_out: list[dict[str, Any]] = []
        page = 1
        psize = max(10, min(200, int(page_size or 100)))
        while True:
            q = f"/api/v1/admin/accounts?platform=openai&type=oauth&page={page}&page_size={psize}&sort_by=id&sort_order=asc"
            if status_filter:
                q += f"&status={status_filter}"
            payload = self._request_json("GET", q)
            data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
            raw_items = data.get("items") if isinstance(data, dict) else None
            if raw_items is None and isinstance(data, list):
                raw_items = data
            if not isinstance(raw_items, list) or not raw_items:
                break
            for item in raw_items:
                if isinstance(item, dict):
                    items_out.append(classify_sub2_account(item))
            total_pages = int(data.get("pages") or 1) if isinstance(data, dict) else 1
            if page >= total_pages or len(raw_items) < psize:
                break
            page += 1
        return items_out

    def probe_pool_access(self) -> dict[str, Any]:
        payload = self._request_json("GET", "/api/v1/admin/accounts?platform=openai&type=oauth&page=1&page_size=5")
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        total = int(data.get("total") or 0) if isinstance(data, dict) else 0
        return {"ok": True, "pool_total": total}

    def apply_oauth_credentials(self, sub2_account_id: str | int, oauth_res: CodexOAuthResult) -> dict[str, Any]:
        """Atomically overwrite OAuth credentials on an existing Sub2API account (preserves settings & invalidates cache)."""
        aid = str(sub2_account_id or "").strip()
        if not aid:
            raise ProtocolError("缺少 Sub2API 账号 ID", code="sub2_account_id_missing", retryable=False)
        body = build_apply_oauth_payload(oauth_res)
        return self._request_json("POST", f"/api/v1/admin/accounts/{aid}/apply-oauth-credentials", body)

    def set_schedulable(self, sub2_account_id: str | int, schedulable: bool = True) -> dict[str, Any]:
        aid = str(sub2_account_id or "").strip()
        if not aid:
            raise ProtocolError("缺少 Sub2API 账号 ID", code="sub2_account_id_missing", retryable=False)
        return self._request_json("POST", f"/api/v1/admin/accounts/{aid}/schedulable", {"schedulable": bool(schedulable)})

    def clear_error(self, sub2_account_id: str | int) -> dict[str, Any]:
        aid = str(sub2_account_id or "").strip()
        if not aid:
            raise ProtocolError("缺少 Sub2API 账号 ID", code="sub2_account_id_missing", retryable=False)
        return self._request_json("POST", f"/api/v1/admin/accounts/{aid}/clear-error", {})

    def _parse_test_sse(self, raw_text: str, payload: dict[str, Any]) -> dict[str, Any]:
        if payload and "code" in payload and int(payload.get("code") or 0) == 0:
            return {"ok": True, "message": "Sub2API 连通测试通过"}

        last_err = ""
        completed_ok: bool | None = None
        for line in raw_text.splitlines():
            s = line.strip()
            if not s.startswith("data:"):
                continue
            chunk = s[5:].strip()
            if not chunk:
                continue
            try:
                ev = json.loads(chunk)
            except Exception:
                continue
            if not isinstance(ev, dict):
                continue
            ev_type = str(ev.get("type") or "").lower()
            if ev_type == "error":
                last_err = str(ev.get("error") or ev.get("message") or "test failed")
                completed_ok = False
            elif ev_type == "test_complete":
                completed_ok = bool(ev.get("success", True))
                if not completed_ok:
                    last_err = str(ev.get("error") or ev.get("message") or "test_complete failed")
        if completed_ok is True:
            return {"ok": True, "message": "Sub2API Test 验活绿灯通过"}
        if completed_ok is False:
            return {"ok": False, "error": last_err or "Sub2API Test 验活失败"}
        return {"ok": True, "message": "已提交 Sub2API Test"}

    def _candidate_test_models(self, aid: str) -> list[str]:
        try:
            payload = self._request_json("GET", f"/api/v1/admin/accounts/{aid}/models")
        except Exception:
            return []
        data = payload.get("data") if isinstance(payload.get("data"), list) else []
        ids = [
            str(m.get("id") or "").strip()
            for m in data
            if isinstance(m, dict)
            and str(m.get("id") or "").strip()
            and "image" not in str(m.get("id") or "").lower()
            and "auto-review" not in str(m.get("id") or "").lower()
        ]
        # Prefer stable chat/sol models first when default test model is unsupported
        preferred = [m for m in ids if "6.1-sol" in m or "gpt-5" in m]
        others = [m for m in ids if m not in preferred]
        return (preferred + others)[:3]

    def test_account(self, sub2_account_id: str | int, *, model_id: str = "") -> dict[str, Any]:
        """Run POST /api/v1/admin/accounts/:id/test and parse its SSE TestEvent stream."""
        aid = str(sub2_account_id or "").strip()
        if not aid:
            raise ProtocolError("缺少 Sub2API 账号 ID", code="sub2_account_id_missing", retryable=False)

        body = {"model_id": model_id} if model_id else {}
        test_timeout = max(60.0, float(self.cfg.timeout or 20.0))
        _, raw_text, payload = self._request_raw(
            "POST",
            f"/api/v1/admin/accounts/{aid}/test",
            body,
            accept="text/event-stream, application/json",
            timeout_override=test_timeout,
        )
        res = self._parse_test_sse(raw_text, payload)
        if res.get("ok") or model_id:
            return res

        err_low = str(res.get("error") or "").lower()
        if any(k in err_low for k in ("model_not_found", "not supported", "unsupported", "overloaded")):
            for cand in self._candidate_test_models(aid):
                _, r2, p2 = self._request_raw(
                    "POST",
                    f"/api/v1/admin/accounts/{aid}/test",
                    {"model_id": cand},
                    accept="text/event-stream, application/json",
                    timeout_override=test_timeout,
                )
                res2 = self._parse_test_sse(r2, p2)
                if res2.get("ok"):
                    res2["model_id"] = cand
                    res2["message"] = f"Sub2API Test ({cand}) 验活绿灯通过"
                    return res2
                res = res2
        return res

    def list_groups(self) -> list[dict[str, Any]]:
        """Pull all groups from GET /api/v1/admin/groups."""
        payload = self._request_json("GET", "/api/v1/admin/groups?page=1&page_size=100")
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        raw_items = data.get("items") if isinstance(data, dict) else None
        if raw_items is None and isinstance(data, list):
            raw_items = data
        return [dict(item) for item in (raw_items or []) if isinstance(item, dict)]

    def find_existing_account_id(self, *, email: str = "", account_id: str = "") -> str:
        em = str(email or "").strip().casefold()
        wid = str(account_id or "").strip().casefold()
        if not em and not wid:
            return ""
        for it in self.list_openai_accounts(page_size=100):
            creds = it.get("credentials") if isinstance(it.get("credentials"), dict) else {}
            it_wid = str(creds.get("chatgpt_account_id") or creds.get("account_id") or "").strip().casefold()
            it_em = str(creds.get("email") or "").strip().casefold()
            it_name = str(it.get("name") or "").strip().casefold()
            if wid and it_wid == wid:
                if not em or it_em == em or (em in it_name):
                    return str(it.get("id") or "").strip()
        return ""

    def update_account_groups(self, sub2_account_id: str | int, group_ids: tuple[int, ...] | list[int]) -> dict[str, Any]:
        aid = str(sub2_account_id or "").strip()
        gids = [int(g) for g in group_ids if int(g) > 0]
        if not aid or not gids:
            return {}
        return self._request_json("PUT", f"/api/v1/admin/accounts/{aid}", {"group_ids": gids})

    def create_account_from_oauth_result(
        self,
        oauth_res: CodexOAuthResult,
        *,
        name: str = "",
        extra_notes: str = "",
    ) -> dict[str, Any]:
        """Directly create an OpenAI OAuth account in Sub2API; auto-link & update on HTTP 409."""
        creds: dict[str, Any] = {
            "client_id": CODEX_CLIENT_ID,
            "access_token": oauth_res.access_token,
            "refresh_token": oauth_res.refresh_token,
        }
        if oauth_res.id_token:
            creds["id_token"] = oauth_res.id_token
        if oauth_res.account_id:
            creds["chatgpt_account_id"] = oauth_res.account_id
            creds["account_id"] = oauth_res.account_id
        if oauth_res.expires_at:
            creds["expires_at"] = oauth_res.expires_at
        if oauth_res.plan_type:
            creds["plan_type"] = oauth_res.plan_type
        if oauth_res.email:
            creds["email"] = oauth_res.email

        body: dict[str, Any] = {
            "name": name or oauth_res.email or "codex-oauth",
            "platform": "openai",
            "type": "oauth",
            "credentials": creds,
            "concurrency": max(1, int(self.cfg.concurrency or 3)),
            "priority": max(0, int(self.cfg.priority if self.cfg.priority is not None else 50)),
        }
        if extra_notes:
            body["notes"] = extra_notes
        if self.cfg.group_ids:
            body["group_ids"] = [int(g) for g in self.cfg.group_ids if int(g) > 0]
        if str(self.cfg.proxy_key or "").strip():
            body["proxy_key"] = str(self.cfg.proxy_key).strip()
        try:
            payload = self._request_json("POST", "/api/v1/admin/accounts", body)
            data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
            sub2_id = _first_non_empty(data.get("id"), data.get("account_id"), payload.get("id"))
            return {"id": sub2_id, "created": True, "message": f"已入池 Sub2API #{sub2_id}", "raw": payload}
        except ProtocolError as exc:
            if exc.status == 409:
                existing_id = self.find_existing_account_id(email=oauth_res.email, account_id=oauth_res.account_id)
                if existing_id:
                    self.apply_oauth_credentials(existing_id, oauth_res)
                    if self.cfg.group_ids:
                        try:
                            self.update_account_groups(existing_id, self.cfg.group_ids)
                        except Exception:
                            pass
                    return {"id": existing_id, "updated": True, "message": f"已自动关联并更新 Sub2API #{existing_id}"}
            raise

    def generate_auth_url(self) -> dict[str, Any]:
        path = str(self.cfg.auth_url_path or "/api/v1/admin/openai/generate-auth-url").strip()
        payload = self._request_json("POST", path, {})
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        auth_url = _first_non_empty(
            payload.get("url"),
            payload.get("auth_url"),
            payload.get("authUrl"),
            data.get("url"),
            data.get("auth_url"),
            data.get("authUrl"),
        )
        session_id = _first_non_empty(
            payload.get("session_id"),
            payload.get("sessionId"),
            data.get("session_id"),
            data.get("sessionId"),
        )
        state = _first_non_empty(
            payload.get("state"),
            payload.get("auth_state"),
            payload.get("authState"),
            data.get("state"),
            data.get("auth_state"),
            data.get("authState"),
            _extract_state_from_auth_url(auth_url),
        )
        if not auth_url.startswith("http"):
            raise ProtocolError(f"Sub2API 未返回有效 auth_url: {payload}", code="sub2_auth_url_missing")
        if not state:
            raise ProtocolError("Sub2API 授权地址缺少 state", code="sub2_state_missing")
        redirect_uri = _extract_redirect_uri_from_auth_url(auth_url)
        return {
            "auth_url": auth_url,
            "state": state,
            "session_id": session_id,
            "redirect_uri": redirect_uri,
            "raw": payload,
        }

    def submit_oauth_callback(
        self,
        callback_url: str,
        *,
        session_id: str = "",
        expected_state: str = "",
        redirect_uri: str = "",
        name: str = "",
        log: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        emit = log or (lambda _m: None)
        path = str(self.cfg.callback_path or "/api/v1/admin/openai/create-from-oauth").strip()
        mode = str(self.cfg.payload_mode or "create_from_oauth").strip().lower()

        if mode == "callback_url":
            body: dict[str, Any] = {"callback_url": str(callback_url or "").strip()}
        elif mode == "redirect_url":
            body = {"redirect_url": str(callback_url or "").strip()}
        else:
            code, state = extract_callback_params(callback_url, expected_state=expected_state)
            if not session_id:
                raise ProtocolError("Sub2API 回调上传缺少 session_id", code="sub2_session_id_missing")
            body = {
                "session_id": session_id,
                "code": code,
                "state": state,
            }
            if redirect_uri:
                body["redirect_uri"] = redirect_uri
            if mode in {"create_from_oauth", "create-from-oauth", "create_oauth_account"}:
                if name:
                    body["name"] = name
                body["concurrency"] = max(1, int(self.cfg.concurrency or 3))
                body["priority"] = max(0, int(self.cfg.priority if self.cfg.priority is not None else 50))
                if self.cfg.group_ids:
                    body["group_ids"] = [int(g) for g in self.cfg.group_ids if int(g) > 0]
                if str(self.cfg.proxy_key or "").strip():
                    body["proxy_key"] = str(self.cfg.proxy_key).strip()

        max_attempts = max(1, int(self.cfg.retries or 4))
        base_delay = max(0.5, float(self.cfg.retry_delay or 3.0))
        last_exc: Exception | None = None
        for attempt in range(1, max_attempts + 1):
            try:
                emit(f"正在上传 OAuth 回调到 Sub2API（第 {attempt}/{max_attempts} 次）")
                payload = self._request_json("POST", path, body)
                data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
                sub2_id = _first_non_empty(data.get("id"), data.get("account_id"), payload.get("id"))
                msg = _first_non_empty(
                    payload.get("message"),
                    data.get("message"),
                    data.get("name"),
                    f"已入池 (id={sub2_id})" if sub2_id else "Sub2API 创建成功",
                )
                emit(f"Sub2API 回调入池成功: {msg}")
                return {"id": sub2_id, "message": msg, "raw": payload}
            except ProtocolError as exc:
                last_exc = exc
                if attempt >= max_attempts or not exc.retryable:
                    raise
                delay = base_delay * attempt
                emit(f"Sub2API 回调上传暂失败（{exc.code}），{delay:.1f}s 后重试...")
                time.sleep(delay)
        raise last_exc or ProtocolError("Sub2API 回调上传失败", code="sub2_failed")


def build_sub2api_export_payload(
    accounts: list[dict[str, Any]],
    *,
    concurrency: int = 3,
    priority: int = 50,
    proxy_key: str = "",
    group_ids: tuple[int, ...] | list[int] = (),
) -> dict[str, Any]:
    """Build a Sub2API-compatible JSON import bundle from locally fetched OAuth credentials."""
    items: list[dict[str, Any]] = []
    for acc in accounts:
        if not (acc.get("access_token") and acc.get("refresh_token")):
            continue
        creds: dict[str, Any] = {
            "client_id": CODEX_CLIENT_ID,
            "access_token": acc.get("access_token") or "",
            "refresh_token": acc.get("refresh_token") or "",
        }
        if acc.get("id_token"):
            creds["id_token"] = acc["id_token"]
        if acc.get("chatgpt_account_id"):
            creds["account_id"] = acc["chatgpt_account_id"]
        if acc.get("expires_at"):
            creds["expires_at"] = acc["expires_at"]
        entry: dict[str, Any] = {
            "email": acc.get("email") or "",
            "name": acc.get("email") or "",
            "platform": "openai",
            "type": "oauth",
            "concurrency": max(1, int(concurrency or 3)),
            "priority": max(0, int(priority if priority is not None else 50)),
            "credentials": creds,
        }
        if group_ids:
            entry["group_ids"] = [int(g) for g in group_ids if int(g) > 0]
        if str(proxy_key or "").strip():
            entry["proxy_key"] = str(proxy_key).strip()
        items.append(entry)
    return {"type": "sub2api-data", "accounts": items}


def build_codex_auth_bundle(accounts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build standard CLIProxyAPI / auth.json records from locally fetched OAuth tokens."""
    out: list[dict[str, Any]] = []
    for acc in accounts:
        if not acc.get("access_token"):
            continue
        out.append(
            {
                "type": "codex",
                "email": acc.get("email") or "",
                "account_id": acc.get("chatgpt_account_id") or "",
                "plan_type": acc.get("plan_type") or "",
                "access_token": acc.get("access_token") or "",
                "refresh_token": acc.get("refresh_token") or "",
                "id_token": acc.get("id_token") or "",
                "expired": acc.get("expires_at") or "",
                "last_refresh": acc.get("last_refresh") or "",
            }
        )
    return out
