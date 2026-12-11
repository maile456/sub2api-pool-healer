"""Sub2API admin OAuth client and export format builders."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from curl_cffi import requests as cffi_requests

from .oauth_protocol import CODEX_CLIENT_ID, ProtocolError, extract_callback_params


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
    timeout: float = 20.0
    retries: int = 4
    retry_delay: float = 3.0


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


class Sub2ApiClient:
    """Thin, testable client for Sub2API OpenAI OAuth endpoints."""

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
            "User-Agent": "codex-oauth-porter/1.0",
        }
        key = str(self.cfg.api_key or "").strip()
        auth_header = str(self.cfg.auth_header or "x-api-key").strip() or "x-api-key"
        prefix = str(self.cfg.auth_prefix or "").strip()
        if key:
            headers[auth_header] = f"{prefix} {key}".strip() if prefix else key
        return headers

    def _request_json(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        base = self._base()
        norm_path = "/" + str(path or "").lstrip("/")
        url = f"{base}{norm_path}"
        owns_session = self._http is None
        sess = self._http or cffi_requests.Session()
        try:
            try:
                resp = sess.request(
                    method.upper(),
                    url,
                    headers=self._headers(),
                    data=None if body is None else json.dumps(body, ensure_ascii=False),
                    timeout=float(self.cfg.timeout or 20.0),
                )
            except Exception as exc:
                raise ProtocolError(
                    f"Sub2API 请求异常 {method.upper()} {norm_path}: {type(exc).__name__}: {exc}",
                    code="sub2_network_error",
                    retryable=True,
                ) from exc

            status = int(getattr(resp, "status_code", 0) or 0)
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
                text_snip = msg or str(getattr(resp, "text", "") or "")[:300]
                retryable = _is_retryable_sub2_error(status, text_snip)
                raise ProtocolError(
                    f"Sub2API {method.upper()} {norm_path} 失败 HTTP {status}: {text_snip}",
                    code=f"sub2_http_{status}",
                    status=status,
                    retryable=retryable,
                )
            return payload if isinstance(payload, dict) else {}
        finally:
            if owns_session:
                try:
                    sess.close()
                except Exception:
                    pass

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
