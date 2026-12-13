"""Pure-protocol OpenAI Codex OAuth login, callback capture, PKCE exchange, and refresh_token renewal."""
from __future__ import annotations

import base64
import hashlib
import json
import random
import secrets
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from curl_cffi import requests as cffi_requests

from .fingerprint import IMPERSONATE, build_profile, validate_profile
from .sentinel import (
    DEFAULT_SENTINEL_SV,
    FLOW_AUTHORIZE_CONTINUE,
    FLOW_MFA_VERIFY,
    FLOW_PASSWORD_VERIFY,
    SENTINEL_REQ_URL,
    build_requirements_body,
    build_sentinel_headers,
    challenge_requirements,
    digest,
    requirements_token,
    turnstile_wall,
)
from .totp import current_totp

AUTH_ORIGIN = "https://auth.openai.com"
CHATGPT_ORIGIN = "https://chatgpt.com"
SENTINEL_ORIGIN = "https://sentinel.openai.com"

CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
CODEX_AUTH_URL = f"{AUTH_ORIGIN}/oauth/authorize"
CODEX_TOKEN_URL = f"{AUTH_ORIGIN}/oauth/token"
CODEX_REDIRECT_URI = "http://localhost:1455/auth/callback"
CODEX_SCOPE = "openid email profile offline_access"

AUTHORIZE_CONTINUE_URL = f"{AUTH_ORIGIN}/api/accounts/authorize/continue"
PASSWORD_VERIFY_URL = f"{AUTH_ORIGIN}/api/accounts/password/verify"
MFA_ISSUE_CHALLENGE_URL = f"{AUTH_ORIGIN}/api/accounts/mfa/issue_challenge"
MFA_VERIFY_URL = f"{AUTH_ORIGIN}/api/accounts/mfa/verify"
WORKSPACE_SELECT_URL = f"{AUTH_ORIGIN}/api/accounts/workspace/select"

LOGIN_PAGE_URL = f"{AUTH_ORIGIN}/log-in"
PASSWORD_PAGE_URL = f"{AUTH_ORIGIN}/log-in/password"
MFA_PAGE_URL = f"{AUTH_ORIGIN}/mfa"
CONSENT_PAGE_URL = f"{AUTH_ORIGIN}/sign-in-with-chatgpt/codex/consent"
AUTH_SESSION_COOKIE_NAME = "oai-client-auth-session"

_PASSKEY_CLIENT_CAPABILITIES = "11111"
_MAX_REDIRECTS = 15
_CLOUDFLARE_MARKERS = ("just a moment", "cf-chl", "verify you are human", "attention required")
_RETRYABLE_STATUS = {403, 408, 425, 429, 500, 502, 503, 504}


class ProtocolError(RuntimeError):
    """Structured protocol failure with retry classification."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "protocol_failed",
        status: int | None = None,
        retryable: bool = False,
    ):
        super().__init__(message)
        self.code = code
        self.status = status
        self.retryable = bool(retryable)


@dataclass
class CodexOAuthResult:
    email: str
    access_token: str
    refresh_token: str
    id_token: str
    account_id: str
    plan_type: str
    expires_at: str
    last_refresh: str
    callback_url: str = ""
    raw_token: dict[str, Any] = field(default_factory=dict)

    def as_storage(self) -> dict[str, Any]:
        return {
            "type": "codex",
            "email": self.email,
            "account_id": self.account_id,
            "plan_type": self.plan_type,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "id_token": self.id_token,
            "expired": self.expires_at,
            "last_refresh": self.last_refresh,
        }


def protocol_ready() -> tuple[bool, str]:
    try:
        import curl_cffi  # noqa: F401
    except Exception as exc:
        return False, f"curl_cffi 不可用: {type(exc).__name__}: {exc}"
    return True, ""


def generate_pkce() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(96)).rstrip(b"=").decode("ascii")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


def generate_state() -> str:
    return secrets.token_urlsafe(32)


def build_codex_authorize_url(
    state: str,
    code_challenge: str,
    *,
    client_id: str = CODEX_CLIENT_ID,
    redirect_uri: str = CODEX_REDIRECT_URI,
    scope: str = CODEX_SCOPE,
    prompt: str = "login",
) -> str:
    params = {
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "prompt": prompt,
        "id_token_add_organizations": "true",
        "codex_cli_simplified_flow": "true",
    }
    return f"{CODEX_AUTH_URL}?{urlencode(params)}"


def is_codex_redirect_uri(location: str, *, expected_redirect_uri: str = CODEX_REDIRECT_URI) -> bool:
    try:
        parsed = urlparse(str(location or "").strip())
        exp = urlparse(expected_redirect_uri or CODEX_REDIRECT_URI)
    except Exception:
        return False
    if parsed.scheme not in {"http", "https"}:
        return False
    exp_hosts = {"localhost", "127.0.0.1"}
    if exp.hostname:
        exp_hosts.add(exp.hostname.lower())
    exp_port = exp.port or 1455
    exp_path = exp.path or "/auth/callback"
    return (
        (parsed.hostname or "").lower() in exp_hosts
        and parsed.port == exp_port
        and parsed.path == exp_path
    )


def extract_callback_params(callback_url: str, *, expected_state: str = "") -> tuple[str, str]:
    parsed = urlparse(str(callback_url or "").strip())
    qs = parse_qs(parsed.query)
    err = (qs.get("error") or [""])[0]
    if err:
        desc = (qs.get("error_description") or [""])[0]
        raise ProtocolError(
            f"OAuth 授权返回错误: {err}" + (f" ({desc})" if desc else ""),
            code="oauth_callback_error",
            retryable=False,
        )
    code = str((qs.get("code") or [""])[0] or "").strip()
    state = str((qs.get("state") or [""])[0] or "").strip()
    if not code:
        raise ProtocolError("OAuth 回调地址缺少 authorization code", code="oauth_code_missing", retryable=False)
    if expected_state and state and state != expected_state:
        raise ProtocolError(
            f"OAuth state 不匹配（预期 {expected_state[:8]}…，收到 {state[:8]}…）",
            code="oauth_state_mismatch",
            retryable=False,
        )
    return code, state or expected_state


def decode_jwt_segment(seg: str) -> dict[str, Any]:
    try:
        padded = seg + "=" * (-len(seg) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def parse_id_token(id_token: str) -> dict[str, str]:
    if not id_token or "." not in id_token:
        return {"email": "", "account_id": "", "plan_type": ""}
    parts = id_token.split(".")
    if len(parts) < 2:
        return {"email": "", "account_id": "", "plan_type": ""}
    claims = decode_jwt_segment(parts[1])
    auth_claim = claims.get("https://api.openai.com/auth")
    profile_claim = claims.get("https://api.openai.com/profile")
    if not isinstance(auth_claim, dict):
        auth_claim = {}
    if not isinstance(profile_claim, dict):
        profile_claim = {}
    email = str(claims.get("email") or profile_claim.get("email") or "").strip().lower()
    account_id = str(auth_claim.get("chatgpt_account_id") or "").strip()
    plan_type = str(auth_claim.get("chatgpt_plan_type") or "").strip().lower()
    return {"email": email, "account_id": account_id, "plan_type": plan_type}


def _is_cloudflare_page(text: str) -> bool:
    low = str(text or "")[:4000].lower()
    return any(marker in low for marker in _CLOUDFLARE_MARKERS)


def _normalize_page_type(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace("/", "_").replace(" ", "_")


def flow_page_type(payload: dict[str, Any] | None) -> str:
    if not isinstance(payload, dict):
        return ""
    containers: list[dict[str, Any]] = [payload]
    nested = payload.get("data")
    if isinstance(nested, dict):
        containers.append(nested)

    urls: list[str] = []
    for container in containers:
        page = container.get("page")
        if isinstance(page, dict):
            page_type = _normalize_page_type(page.get("type"))
            if page_type:
                return page_type
            page_payload = page.get("payload")
            if isinstance(page_payload, dict):
                urls.append(str(page_payload.get("url") or ""))
            if isinstance(page.get("url"), str):
                urls.append(str(page.get("url")))
        page_type = _normalize_page_type(container.get("page_type"))
        if page_type:
            return page_type
        for key in ("continue_url", "redirect_url", "url", "next", "location"):
            value = container.get(key)
            if isinstance(value, str):
                urls.append(value)

    target = " ".join(u.lower() for u in urls if u)
    if "log-in/password" in target or "login/password" in target:
        return "login_password"
    if "email-verification" in target or "email-otp" in target:
        return "email_otp_verification"
    if "add-phone" in target:
        return "add_phone"
    if "mfa" in target or "2fa" in target:
        return "mfa_challenge"
    if "workspace" in target:
        return "workspace_select"
    if "/auth/callback" in target:
        return "callback"
    return ""


def next_hop_url(*payloads: dict[str, Any] | None) -> str:
    for payload in payloads:
        if not isinstance(payload, dict):
            continue
        for container in (payload, payload.get("data")):
            if not isinstance(container, dict):
                continue
            for key in ("continue_url", "redirect_url", "url", "next", "location"):
                value = container.get(key)
                if isinstance(value, str) and value.startswith(("http://", "https://", "/")):
                    return value
            page = container.get("page")
            if isinstance(page, dict):
                page_payload = page.get("payload")
                if isinstance(page_payload, dict):
                    url = page_payload.get("url")
                    if isinstance(url, str) and url.startswith(("http://", "https://", "/")):
                        return url
    return ""


def extract_totp_factor_id(*payloads: dict[str, Any] | None) -> str:
    for payload in payloads:
        if not isinstance(payload, dict):
            continue
        page = payload.get("page")
        if not isinstance(page, dict):
            continue
        page_payload = page.get("payload")
        if not isinstance(page_payload, dict):
            continue
        designated = str(page_payload.get("factor_id") or "").strip()
        if designated:
            return designated
        for item in page_payload.get("factors") or []:
            if isinstance(item, dict) and str(item.get("factor_type") or item.get("type") or "").lower() == "totp":
                fid = str(item.get("id") or item.get("factor_id") or "").strip()
                if fid:
                    return fid

    for payload in payloads:
        if not isinstance(payload, (dict, list)):
            continue
        pending: list[Any] = [payload]
        idx = 0
        while idx < len(pending):
            value = pending[idx]
            idx += 1
            if isinstance(value, dict):
                if str(value.get("factor_type") or value.get("type") or "").lower() == "totp":
                    fid = str(value.get("factor_id") or value.get("id") or "").strip()
                    if fid:
                        return fid
                pending.extend(v for v in value.values() if isinstance(v, (dict, list)))
            elif isinstance(value, list):
                pending.extend(v for v in value if isinstance(v, (dict, list)))
    return ""


def _extract_error_code(body: str) -> str:
    try:
        payload = json.loads(body or "")
    except Exception:
        return ""
    if not isinstance(payload, dict):
        return ""
    error = payload.get("error")
    if isinstance(error, dict):
        return str(error.get("code") or "")
    return str(payload.get("code") or payload.get("error_code") or "")


def _json_of(resp: Any) -> dict[str, Any]:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _resolve(url: str, base: str = AUTH_ORIGIN) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    if text.startswith("/"):
        return base + text
    return text


def _login_methods(payload: dict[str, Any] | None) -> dict[str, bool]:
    out: dict[str, bool] = {}
    page = (payload or {}).get("page")
    if isinstance(page, dict):
        page_payload = page.get("payload")
        if isinstance(page_payload, dict):
            for item in page_payload.get("login_methods") or []:
                if isinstance(item, dict):
                    kind = str(item.get("type") or "").strip().lower()
                    if kind:
                        out[kind] = True
    return out


class ProtocolSession:
    """curl_cffi session with aligned fingerprint, RUM trace headers, and Sentinel PoW."""

    def __init__(
        self,
        *,
        proxy: str = "",
        timeout: float = 30,
        locale: str = "",
        user_agent: str = "",
        sentinel_sv: str = DEFAULT_SENTINEL_SV,
        log: Callable[[str], None] | None = None,
        cancel_event: Any = None,
        http_session: Any = None,
    ):
        self.proxy = str(proxy or "").strip()
        self.timeout = float(timeout or 30)
        self.sentinel_sv = str(sentinel_sv or DEFAULT_SENTINEL_SV)
        self.log = log or (lambda _m: None)
        self.cancel_event = cancel_event

        self.device_id = str(uuid.uuid4())
        self.auth_session_logging_id = str(uuid.uuid4())
        self.sentinel_sid = str(uuid.uuid4())
        self.datadog_trace_id = str(random.getrandbits(63))
        self.datadog_parent_id = str(random.getrandbits(63))

        self.profile = build_profile(locale=locale, user_agent=user_agent, build_version=self.sentinel_sv)
        self.profile_issues = validate_profile(self.profile)
        self._last_auth_session: dict[str, Any] = {}

        if http_session is not None:
            self.session = http_session
        else:
            self.session = cffi_requests.Session(impersonate=IMPERSONATE)
            self.session.timeout = self.timeout
            if self.proxy:
                self.session.proxies = {"http": self.proxy, "https": self.proxy}

        for domain in ("chatgpt.com", "auth.openai.com", "sentinel.openai.com"):
            try:
                self.session.cookies.set("oai-did", self.device_id, domain=domain, path="/")
            except Exception:
                pass

    def close(self) -> None:
        try:
            self.session.close()
        except Exception:
            pass

    def _common_headers(self) -> dict[str, str]:
        p = self.profile
        return {
            "user-agent": str(p.get("user_agent") or ""),
            "accept-language": str(p.get("accept_language") or "en-US,en;q=0.9"),
            "sec-ch-ua": str(p.get("sec_ch_ua") or ""),
            "sec-ch-ua-mobile": str(p.get("sec_ch_ua_mobile") or "?0"),
            "sec-ch-ua-platform": str(p.get("sec_ch_ua_platform") or '"macOS"'),
        }

    def _rum_headers(self) -> dict[str, str]:
        trace_hex = format(int(self.datadog_trace_id), "032x")[-32:]
        parent_hex = format(int(self.datadog_parent_id), "016x")[-16:]
        return {
            "traceparent": f"00-{trace_hex}-{parent_hex}-01",
            "tracestate": "dd=s:1;o:rum",
            "x-datadog-origin": "rum",
            "x-datadog-sampling-priority": "1",
            "x-datadog-trace-id": self.datadog_trace_id,
            "x-datadog-parent-id": self.datadog_parent_id,
            "x-access-flow-invocation-id": str(uuid.uuid4()),
        }

    def auth_headers(self, referer: str = LOGIN_PAGE_URL) -> dict[str, str]:
        headers = self._common_headers()
        headers.update({
            "accept": "application/json",
            "content-type": "application/json",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "referer": referer,
            "origin": AUTH_ORIGIN,
            "priority": "u=1, i",
        })
        headers.update(self._rum_headers())
        return headers

    def navigate_headers(self, *, referer: str, same_origin: bool) -> dict[str, str]:
        headers = self._common_headers()
        headers.update({
            "accept": (
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,"
                "image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
            ),
            "sec-fetch-site": "same-origin" if same_origin else "cross-site",
            "sec-fetch-mode": "navigate",
            "sec-fetch-dest": "document",
            "sec-fetch-user": "?1",
            "referer": referer,
            "priority": "u=0, i",
            "upgrade-insecure-requests": "1",
        })
        return headers

    def sentinel_headers(self) -> dict[str, str]:
        headers = self._common_headers()
        headers.update({
            "accept": "*/*",
            "content-type": "text/plain;charset=UTF-8",
            "origin": SENTINEL_ORIGIN,
            "referer": f"{SENTINEL_ORIGIN}/backend-api/sentinel/frame.html?sv={self.sentinel_sv}",
            "sec-fetch-site": "same-origin",
            "sec-fetch-mode": "cors",
            "sec-fetch-dest": "empty",
            "priority": "u=1, i",
        })
        return headers

    def cancelled(self) -> bool:
        return bool(self.cancel_event is not None and self.cancel_event.is_set())

    def _check_cancel(self) -> None:
        if self.cancelled():
            raise ProtocolError("任务已手动取消", code="cancelled", retryable=False)

    def request(self, method: str, url: str, *, headers: dict[str, str] | None = None, **kwargs: Any) -> Any:
        self._check_cancel()
        kwargs.setdefault("timeout", self.timeout)
        try:
            return self.session.request(method.upper(), url, headers=headers, **kwargs)
        except Exception as exc:
            text = f"{type(exc).__name__}: {exc}"
            low = text.lower()
            retryable = any(
                k in low
                for k in ("timeout", "timed out", "proxy", "connection", "ssl", "tls", "reset", "refused", "curl: (")
            )
            raise ProtocolError(f"网络/代理请求失败: {text}", code="proxy_error", retryable=retryable) from exc

    def get(self, url: str, *, headers: dict[str, str] | None = None, **kwargs: Any) -> Any:
        return self.request("GET", url, headers=headers, **kwargs)

    def post(self, url: str, *, headers: dict[str, str] | None = None, **kwargs: Any) -> Any:
        return self.request("POST", url, headers=headers, **kwargs)

    def _raise_for_status(self, resp: Any, *, step: str, extra_retry: bool = False) -> None:
        status = int(getattr(resp, "status_code", 0) or 0)
        if status in (200, 201, 204):
            return
        body = ""
        try:
            body = str(getattr(resp, "text", "") or "")
        except Exception:
            body = ""
        if _is_cloudflare_page(body):
            raise ProtocolError(
                f"{step} 被 Cloudflare 安全校验拦截 (HTTP {status})",
                code="challenge_blocked",
                status=status,
                retryable=True,
            )
        error_code = _extract_error_code(body)
        retryable = status in _RETRYABLE_STATUS or extra_retry
        detail = f"{step} 失败 HTTP {status}"
        if error_code:
            detail += f" error={error_code}"
        snippet = " ".join(body.split())[:240]
        if error_code == "invalid_state":
            raise ProtocolError(f"{detail}: {snippet}" if snippet else detail, code="invalid_state", status=status, retryable=True)
        if error_code in {"invalid_credentials", "wrong_password", "incorrect_password", "invalid_password"}:
            raise ProtocolError(
                f"{detail}: {snippet}" if snippet else detail,
                code="password_incorrect",
                status=status,
                retryable=False,
            )
        if error_code in {"account_deactivated", "account_deleted", "account_banned"}:
            raise ProtocolError(
                f"账号不可用 ({error_code})",
                code="account_deactivated",
                status=status,
                retryable=False,
            )
        if error_code in {"rate_limit_exceeded", "too_many_requests"}:
            raise ProtocolError(f"{detail}: {snippet}" if snippet else detail, code="rate_limited", status=status, retryable=True)
        raise ProtocolError(
            f"{detail}: {snippet}" if snippet else detail,
            code=f"http_{status}",
            status=status,
            retryable=retryable,
        )

    def sentinel_challenge(self, flow: str) -> dict[str, Any]:
        from .sentinel import requirements_token

        p = requirements_token(self.profile, device_id=self.device_id, sentinel_sid=self.sentinel_sid)
        body = build_requirements_body(p=p, device_id=self.device_id, flow=flow)
        resp = self.post(SENTINEL_REQ_URL, headers=self.sentinel_headers(), data=body)
        self._raise_for_status(resp, step=f"sentinel/{flow}", extra_retry=True)
        data = _json_of(resp)
        if not data:
            raise ProtocolError(f"sentinel/{flow} 响应异常", code="invalid_json", retryable=True)
        requires = challenge_requirements(data)
        self.log(f"sentinel({flow}) 挑战 persona={data.get('persona') or '?'} 要求={','.join(requires) or '无'}")
        if turnstile_wall(data):
            raise ProtocolError(
                f"sentinel({flow}) 要求交互式 Turnstile 校验，协议通道无法完成",
                code="turnstile_required",
                retryable=False,
            )
        return data

    def sentinel_header(self, flow: str, max_pow_attempts: int = 500_000) -> tuple[str, str]:
        challenge = self.sentinel_challenge(flow)
        header, so_header = build_sentinel_headers(
            challenge,
            flow=flow,
            device_id=self.device_id,
            profile=self.profile,
            sentinel_sid=self.sentinel_sid,
            max_pow_attempts=max_pow_attempts,
            cancel_check=self.cancelled,
        )
        self.log(f"sentinel({flow}) token 已生成 p={digest(header)}")
        return header, so_header

    def post_auth_json(
        self,
        url: str,
        payload: dict[str, Any] | str,
        *,
        referer: str,
        flow: str | None = None,
        max_pow_attempts: int = 500_000,
        step: str = "",
    ) -> Any:
        headers = self.auth_headers(referer=referer)
        if flow:
            header, so_header = self.sentinel_header(flow, max_pow_attempts=max_pow_attempts)
            headers["openai-sentinel-token"] = header
            if so_header:
                headers["openai-sentinel-so-token"] = so_header
        body = payload if isinstance(payload, str) else json.dumps(payload, separators=(",", ":"))
        resp = self.post(url, headers=headers, data=body, allow_redirects=False)
        self._raise_for_status(resp, step=step or url)
        try:
            parsed = resp.json()
            if isinstance(parsed, dict) and isinstance(parsed.get("oai-client-auth-session"), dict):
                self._last_auth_session.update(parsed["oai-client-auth-session"])
        except Exception:
            pass
        return resp

    def auth_session_cookie_payload(self) -> dict[str, Any]:
        merged: dict[str, Any] = dict(self._last_auth_session)
        raw = ""
        try:
            for cookie in self.session.cookies.jar:
                if str(getattr(cookie, "name", "") or "") == AUTH_SESSION_COOKIE_NAME:
                    raw = str(getattr(cookie, "value", "") or "")
                    break
        except Exception:
            raw = ""
        if not raw:
            try:
                raw = str(self.session.cookies.get(AUTH_SESSION_COOKIE_NAME) or "")
            except Exception:
                raw = ""
        if raw:
            for part in raw.split(".")[:2]:
                seg = decode_jwt_segment(part)
                if seg:
                    merged.update(seg)
        return merged


def _with_authorize_context(authorize_url: str, *, device_id: str, logging_id: str, email: str) -> str:
    try:
        parsed = urlparse(authorize_url)
    except Exception:
        return authorize_url
    if not parsed.netloc.endswith("auth.openai.com"):
        return authorize_url
    params = parse_qs(parsed.query, keep_blank_values=True)
    required = {
        "ext-oai-did": device_id,
        "auth_session_logging_id": logging_id,
        "ext-passkey-client-capabilities": _PASSKEY_CLIENT_CAPABILITIES,
        "screen_hint": "login_or_signup",
        "login_hint": email,
    }
    changed = False
    for key, value in required.items():
        if not params.get(key):
            params[key] = [value]
            changed = True
    if not changed:
        return authorize_url
    return urlunparse(parsed._replace(query=urlencode(params, doseq=True)))


def _follow_authorize(
    ps: ProtocolSession,
    authorize_url: str,
    emit: Callable[[str], None],
    *,
    attempts: int = 2,
) -> tuple[str, Any]:
    resp = None
    for attempt in range(1, attempts + 1):
        resp = ps.get(
            authorize_url,
            headers=ps.navigate_headers(referer=f"{CHATGPT_ORIGIN}/", same_origin=False),
            allow_redirects=False,
        )
        status = int(getattr(resp, "status_code", 0) or 0)
        location = str(resp.headers.get("location") or resp.headers.get("Location") or "")
        if status in (301, 302, 303, 307, 308) and location:
            emit(f"授权重定向 status={status} → {urlparse(_resolve(location, AUTH_ORIGIN)).path or '/'}")
            return _resolve(location, AUTH_ORIGIN), resp
        if status in (200, 201, 204):
            emit(f"授权端点返回 {status}，已建立会话")
            return str(getattr(resp, "url", "") or authorize_url), resp
        if attempt < attempts and status in _RETRYABLE_STATUS:
            emit(f"授权导航 HTTP {status}，{attempt}/{attempts} 次重试")
            time.sleep(0.9 * attempt)
            continue
        ps._raise_for_status(resp, step="跟随 Codex authorize", extra_retry=True)
        break
    return authorize_url, resp


def _pick_workspace_id(ps: ProtocolSession, *, target_workspace_id: str = "", html_text: str = "") -> str:
    cookie_payload = ps.auth_session_cookie_payload()
    workspaces = cookie_payload.get("workspaces") if isinstance(cookie_payload, dict) else None
    want = str(target_workspace_id or "").strip().lower()
    if isinstance(workspaces, list) and workspaces:
        if want:
            matched = next(
                (w for w in workspaces if isinstance(w, dict) and str(w.get("id") or "").strip().lower() == want),
                None,
            )
            if matched:
                return str(matched.get("id") or "")
        active = [
            w
            for w in workspaces
            if isinstance(w, dict) and w.get("id") and not w.get("is_deactivated") and not w.get("disabled")
        ]
        pool_ws = active or [w for w in workspaces if isinstance(w, dict) and w.get("id")]
        personal = next(
            (w for w in pool_ws if str(w.get("structure") or w.get("kind") or "").lower() == "personal"),
            None,
        )
        picked = personal or (pool_ws[0] if pool_ws else None)
        if picked:
            return str(picked.get("id") or "")

    direct_wid = str((cookie_payload or {}).get("workspace_id") or "").strip()
    if direct_wid:
        return direct_wid
    if html_text:
        import re as _re

        clean = html_text.replace('\\"', '"')
        for pat in (
            r'"workspaces"\s*:\s*\[.*?"id"\s*:\s*"([0-9a-fA-F-]{36})"',
            r'"workspace_id"\s*:\s*"([0-9a-fA-F-]{36})"',
            r'"workspaceId"\s*:\s*"([0-9a-fA-F-]{36})"',
        ):
            m = _re.search(pat, clean, flags=_re.DOTALL | _re.IGNORECASE)
            if m:
                return str(m.group(1) or "").strip()
    return want


def _workspace_select(
    ps: ProtocolSession,
    emit: Callable[[str], None],
    *,
    target_workspace_id: str = "",
    html_text: str = "",
) -> tuple[str, dict[str, Any]]:
    wid = _pick_workspace_id(ps, target_workspace_id=target_workspace_id, html_text=html_text)
    if not wid:
        raise ProtocolError("需要选择 workspace，但 oai-client-auth-session 缺少 workspace id", code="workspace_missing")
    emit(f"选择 workspace={wid[:8]}…")
    resp = ps.post_auth_json(
        WORKSPACE_SELECT_URL,
        {"workspace_id": wid},
        referer=CONSENT_PAGE_URL,
        step="workspace/select",
    )
    data = _json_of(resp)
    loc = str(resp.headers.get("location") or resp.headers.get("Location") or "")
    nxt = _resolve(loc or next_hop_url(data), AUTH_ORIGIN)
    return nxt, data


def _follow_until_codex_callback(
    ps: ProtocolSession,
    start_url: str,
    *,
    expected_redirect_uri: str,
    emit: Callable[[str], None],
    target_workspace_id: str = "",
) -> str:
    current = _resolve(start_url, AUTH_ORIGIN)
    if current.startswith("https://chatgpt.com") and "codex" not in current:
        current = current.replace("https://chatgpt.com", AUTH_ORIGIN, 1)
    used_ws_fallback = False

    for hop in range(_MAX_REDIRECTS):
        ps._check_cancel()
        if is_codex_redirect_uri(current, expected_redirect_uri=expected_redirect_uri):
            return current
        host = urlparse(current).netloc.lower()
        headers = ps.navigate_headers(referer=f"{AUTH_ORIGIN}/", same_origin=host.endswith("auth.openai.com"))
        resp = ps.get(current, headers=headers, allow_redirects=False)
        status = int(getattr(resp, "status_code", 0) or 0)
        location = str(resp.headers.get("location") or resp.headers.get("Location") or "")
        emit(f"回调跟随 hop={hop} status={status} 落点={urlparse(current).path}")
        if location:
            if is_codex_redirect_uri(location, expected_redirect_uri=expected_redirect_uri):
                return location
            current = _resolve(location, AUTH_ORIGIN)
            continue
        if status in (200, 201, 204):
            path_low = urlparse(current).path.lower()
            html_body = str(getattr(resp, "text", "") or "")
            if (
                not used_ws_fallback
                and ("consent" in path_low or "workspace" in path_low)
                and _pick_workspace_id(ps, target_workspace_id=target_workspace_id, html_text=html_body)
            ):
                used_ws_fallback = True
                nxt, _ = _workspace_select(ps, emit, target_workspace_id=target_workspace_id, html_text=html_body)
                if nxt:
                    if is_codex_redirect_uri(nxt, expected_redirect_uri=expected_redirect_uri):
                        return nxt
                    current = nxt
                    continue
            page_type = flow_page_type({"url": current})
            if page_type == "add_phone":
                raise ProtocolError(
                    "该账号触发手机号验证（add_phone），纯协议通道无法完成",
                    code="phone_required",
                    retryable=False,
                )
            raise ProtocolError(
                f"回调跟随中断：{page_type or urlparse(current).path} 返回 HTTP {status} 且无下一跳",
                code="callback_interrupted",
                retryable=False,
            )
        ps._raise_for_status(resp, step="Codex 回调跟随", extra_retry=status in _RETRYABLE_STATUS)
        raise ProtocolError(f"Codex 回调跟随中断 status={status}", code="callback_interrupted", retryable=False)

    raise ProtocolError(f"Codex 回调跟随超过 {_MAX_REDIRECTS} 跳", code="callback_interrupted", retryable=False)


def _safe_totp_code(totp_secret: str, *, min_remaining: int = 4, cancel_event: Any = None) -> str:
    rem = 30 - (int(time.time()) % 30)
    if rem < min_remaining:
        wait_sec = min(6.0, rem + 1.5)
        if cancel_event is not None and hasattr(cancel_event, "wait"):
            cancel_event.wait(wait_sec)
        else:
            time.sleep(wait_sec)
    elif rem >= 29:
        if cancel_event is not None and hasattr(cancel_event, "wait"):
            cancel_event.wait(1.5)
        else:
            time.sleep(1.5)
    return str(current_totp(totp_secret) or "").strip()


def obtain_codex_callback(
    *,
    email: str,
    password: str,
    totp_secret: str,
    authorize_url: str,
    expected_state: str = "",
    expected_redirect_uri: str = CODEX_REDIRECT_URI,
    proxy: str = "",
    timeout: float = 30,
    locale: str = "",
    user_agent: str = "",
    sentinel_sv: str = DEFAULT_SENTINEL_SV,
    max_pow_attempts: int = 500_000,
    stage_cb: Callable[[str], None] | None = None,
    log: Callable[[str], None] | None = None,
    cancel_event: Any = None,
    session: ProtocolSession | None = None,
    target_workspace_id: str = "",
) -> tuple[str, ProtocolSession]:
    """Run pure-protocol login against a Codex OAuth authorize_url and capture localhost:1455 callback URL."""
    emit = log or (lambda _m: None)

    def stage(name: str) -> None:
        if stage_cb:
            stage_cb(name)
        emit(name)

    ps = session or ProtocolSession(
        proxy=proxy,
        timeout=timeout,
        locale=locale,
        user_agent=user_agent,
        sentinel_sv=sentinel_sv,
        log=emit,
        cancel_event=cancel_event,
    )
    if session is not None:
        ps.log = emit
        ps.cancel_event = cancel_event

    emit(f"OAuth 协议会话 device_id={ps.device_id[:8]}… proxy={proxy or 'direct'}")
    full_auth_url = _with_authorize_context(
        authorize_url,
        device_id=ps.device_id,
        logging_id=ps.auth_session_logging_id,
        email=email,
    )

    stage("建立 OAuth 会话")
    landing, _ = _follow_authorize(ps, full_auth_url, emit)
    emit(f"授权落点 {urlparse(landing).path or '/'}")

    stage("提交邮箱")
    resp = ps.post_auth_json(
        AUTHORIZE_CONTINUE_URL,
        {"username": {"kind": "email", "value": email}},
        referer=LOGIN_PAGE_URL,
        flow=FLOW_AUTHORIZE_CONTINUE,
        max_pow_attempts=max_pow_attempts,
        step="authorize/continue",
    )
    email_payload = _json_of(resp)
    page_type = flow_page_type(email_payload) or flow_page_type({"url": landing})
    emit(f"邮箱已提交，下一步={page_type or 'unknown'}")
    if page_type in {"add_phone", "add_phone_required"}:
        raise ProtocolError("该账号要求手机号验证（add_phone），纯协议通道无法完成", code="phone_required", retryable=False)
    if page_type == "email_otp_verification" and not _login_methods(email_payload).get("password"):
        raise ProtocolError("该账号仅提供邮箱验证码登录，未开放密码通道", code="password_flow_unavailable", retryable=False)

    stage("提交密码")
    if not str(password or "").strip():
        raise ProtocolError("登录密码为空", code="password_missing", retryable=False)
    resp = ps.post_auth_json(
        PASSWORD_VERIFY_URL,
        {"password": password},
        referer=PASSWORD_PAGE_URL,
        flow=FLOW_PASSWORD_VERIFY,
        max_pow_attempts=max_pow_attempts,
        step="password/verify",
    )
    password_payload = _json_of(resp)
    password_page = flow_page_type(password_payload)
    emit(f"密码已通过，下一步={password_page or 'unknown'}")
    if password_page in {"add_phone", "add_phone_required"}:
        raise ProtocolError("该账号要求手机号验证（add_phone），纯协议通道无法完成", code="phone_required", retryable=False)

    factor_id = extract_totp_factor_id(password_payload, ps.auth_session_cookie_payload())
    verified_payload: dict[str, Any] = password_payload
    if factor_id:
        stage("提交 2FA")
        code = _safe_totp_code(totp_secret, min_remaining=4, cancel_event=cancel_event)
        if len(code) != 6 or not code.isdigit():
            raise ProtocolError("TOTP 验证码生成异常", code="totp_invalid", retryable=False)
        try:
            ps.post_auth_json(
                MFA_ISSUE_CHALLENGE_URL,
                {"id": factor_id, "type": "totp", "force_fresh_challenge": False},
                referer=f"{AUTH_ORIGIN}/",
                flow=None,
                step="mfa/issue_challenge",
            )
        except ProtocolError as exc:
            emit(f"mfa/issue_challenge 跳过: {exc.code}")
        resp = ps.post_auth_json(
            MFA_VERIFY_URL,
            {"id": factor_id, "type": "totp", "code": code},
            referer=MFA_PAGE_URL,
            flow=FLOW_MFA_VERIFY,
            max_pow_attempts=max_pow_attempts,
            step="mfa/verify",
        )
        verified_payload = _json_of(resp)
        emit(f"2FA 已通过，下一步={flow_page_type(verified_payload) or 'unknown'}")
    elif password_page in {"mfa_challenge", "mfa_verify", "2fa"}:
        raise ProtocolError("服务端要求 2FA，但未返回 TOTP factor id", code="totp_factor_missing", retryable=False)
    else:
        emit("账号未启用 TOTP 二次验证，跳过 2FA")

    post_mfa_page = flow_page_type(verified_payload)
    if post_mfa_page in {"add_phone", "add_phone_required"}:
        raise ProtocolError(
            "该账号尚未完成 Codex 手机验证（触发 add_phone），需要接码后才可授权",
            code="phone_required",
            retryable=False,
        )
    if post_mfa_page == "email_otp_verification":
        raise ProtocolError(
            "OpenAI 要求邮箱验证码（email_otp_verification），该账号当前未在 OpenAI 开启 2FA 或本次登录强制走邮箱验证码",
            code="email_otp_required",
            retryable=False,
        )

    stage("选择 Workspace 并捕获回调")
    hop = next_hop_url(verified_payload, password_payload)
    if is_codex_redirect_uri(hop, expected_redirect_uri=expected_redirect_uri):
        extract_callback_params(hop, expected_state=expected_state)
        emit("直接命中 OAuth callback")
        return hop, ps

    needs_ws = (
        post_mfa_page in {"workspace_select", "sign_in_with_chatgpt_codex_consent", "codex_consent", "consent"}
        or "workspace/select" in hop
        or "codex/consent" in hop
        or not hop
    )
    if needs_ws and (_pick_workspace_id(ps, target_workspace_id=target_workspace_id) or post_mfa_page == "workspace_select" or not hop):
        nxt, _ = _workspace_select(ps, emit, target_workspace_id=target_workspace_id)
        if nxt:
            hop = nxt
    if not hop:
        raise ProtocolError("授权完成但未返回下一步回调地址", code="next_hop_missing", retryable=False)

    callback_url = _follow_until_codex_callback(
        ps,
        hop,
        expected_redirect_uri=expected_redirect_uri,
        emit=emit,
        target_workspace_id=target_workspace_id,
    )
    extract_callback_params(callback_url, expected_state=expected_state)
    emit(f"已捕获 Codex OAuth 回调 code={digest(callback_url)}")
    return callback_url, ps


def _token_response_to_result(
    token_resp: dict[str, Any],
    *,
    fallback_email: str = "",
    fallback_refresh_token: str = "",
    callback_url: str = "",
) -> CodexOAuthResult:
    access_token = str(token_resp.get("access_token") or "").strip()
    if not access_token:
        raise ProtocolError("OAuth token 响应缺少 access_token", code="token_missing", retryable=False)
    refresh_token = str(token_resp.get("refresh_token") or fallback_refresh_token or "").strip()
    id_token = str(token_resp.get("id_token") or "").strip()
    claims = parse_id_token(id_token)
    expires_in = int(token_resp.get("expires_in") or 0)
    now_utc = datetime.now(timezone.utc)
    expires_dt = now_utc + timedelta(seconds=max(0, expires_in))
    return CodexOAuthResult(
        email=claims.get("email") or fallback_email,
        access_token=access_token,
        refresh_token=refresh_token,
        id_token=id_token,
        account_id=claims.get("account_id") or "",
        plan_type=claims.get("plan_type") or "",
        expires_at=expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        last_refresh=now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        callback_url=callback_url,
        raw_token=token_resp,
    )


def exchange_code_for_tokens(
    ps: ProtocolSession,
    *,
    code: str,
    code_verifier: str,
    client_id: str = CODEX_CLIENT_ID,
    redirect_uri: str = CODEX_REDIRECT_URI,
    fallback_email: str = "",
    callback_url: str = "",
) -> CodexOAuthResult:
    data = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }
    headers = ps._common_headers()
    headers.update({"content-type": "application/x-www-form-urlencoded", "accept": "application/json"})
    resp = ps.post(CODEX_TOKEN_URL, headers=headers, data=urlencode(data))
    ps._raise_for_status(resp, step="oauth/token 换取凭证", extra_retry=True)
    token_resp = _json_of(resp)
    return _token_response_to_result(token_resp, fallback_email=fallback_email, callback_url=callback_url)


def list_session_workspaces(ps: ProtocolSession, *, exclude_free: bool = True) -> list[dict[str, Any]]:
    """Extract all active workspaces from the current auth session cookie."""
    cookie_payload = ps.auth_session_cookie_payload()
    workspaces = cookie_payload.get("workspaces") if isinstance(cookie_payload, dict) else None
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    if isinstance(workspaces, list):
        for w in workspaces:
            if not isinstance(w, dict):
                continue
            wid = str(w.get("id") or "").strip()
            if not wid or wid.lower() in seen:
                continue
            if w.get("is_deactivated") or w.get("disabled"):
                continue
            plan = str(w.get("plan_type") or w.get("plan") or "").strip().lower()
            struct = str(w.get("structure") or w.get("kind") or "").strip().lower()
            if exclude_free and plan == "free":
                continue
            seen.add(wid.lower())
            out.append({"id": wid, "plan_type": plan, "structure": struct, "name": str(w.get("name") or "").strip()})
    if not out:
        direct_wid = str((cookie_payload or {}).get("workspace_id") or "").strip()
        if direct_wid:
            out.append({"id": direct_wid, "plan_type": "", "structure": "", "name": ""})
    # If paid/team workspaces exist and exclude_free is enabled, drop personal workspaces with unknown plan
    if exclude_free and len(out) > 1:
        non_personal = [w for w in out if w.get("structure") != "personal"]
        if non_personal:
            out = non_personal
    return out


def fetch_all_workspace_codex_oauth(
    *,
    email: str,
    password: str,
    totp_secret: str,
    proxy: str = "",
    timeout: float = 30,
    locale: str = "",
    user_agent: str = "",
    sentinel_sv: str = DEFAULT_SENTINEL_SV,
    max_pow_attempts: int = 500_000,
    exclude_free: bool = True,
    stage_cb: Callable[[str], None] | None = None,
    log: Callable[[str], None] | None = None,
    cancel_event: Any = None,
) -> list[CodexOAuthResult]:
    """Login once to discover all workspaces under an account, then harvest Codex OAuth for every paid workspace."""
    emit = log or (lambda _m: None)
    verifier, challenge = generate_pkce()
    state = generate_state()
    authorize_url = build_codex_authorize_url(state, challenge)
    ps = ProtocolSession(
        proxy=proxy,
        timeout=timeout,
        locale=locale,
        user_agent=user_agent,
        sentinel_sv=sentinel_sv,
        log=emit,
        cancel_event=cancel_event,
    )
    discovered_wids: list[str] = []
    results: list[CodexOAuthResult] = []
    fetched_wids: set[str] = set()
    try:
        callback_url, _ = obtain_codex_callback(
            email=email,
            password=password,
            totp_secret=totp_secret,
            authorize_url=authorize_url,
            expected_state=state,
            expected_redirect_uri=CODEX_REDIRECT_URI,
            proxy=proxy,
            timeout=timeout,
            locale=locale,
            user_agent=user_agent,
            sentinel_sv=sentinel_sv,
            max_pow_attempts=max_pow_attempts,
            stage_cb=stage_cb,
            log=emit,
            cancel_event=cancel_event,
            session=ps,
        )
        ws_list = list_session_workspaces(ps, exclude_free=exclude_free)
        discovered_wids = [str(w["id"]).strip() for w in ws_list if str(w.get("id") or "").strip()]
        emit(f"发现 {len(discovered_wids)} 个候选工作空间: {', '.join(w[:8] for w in discovered_wids) or '默认空间'}")

        code, _ = extract_callback_params(callback_url, expected_state=state)
        if stage_cb:
            stage_cb("换取首个空间 OAuth")
        first = exchange_code_for_tokens(
            ps,
            code=code,
            code_verifier=verifier,
            fallback_email=email,
            callback_url=callback_url,
        )
        first_wid = str(first.account_id or "").strip()
        if first_wid:
            fetched_wids.add(first_wid.lower())
        if not (exclude_free and str(first.plan_type or "").strip().lower() == "free"):
            results.append(first)
            emit(f"空间 [{first_wid[:8] or 'default'}] 取证成功 plan={first.plan_type or 'unknown'}")
        else:
            emit(f"跳过 Free 个人空间 [{first_wid[:8]}]")
    finally:
        ps.close()

    remaining = [w for w in discovered_wids if w.lower() not in fetched_wids]
    for idx, wid in enumerate(remaining, start=1):
        if cancel_event is not None and cancel_event.is_set():
            break
        if stage_cb:
            stage_cb(f"获取空间 {idx + 1}/{len(remaining) + 1} ({wid[:8]})")
        try:
            res = fetch_codex_oauth(
                email=email,
                password=password,
                totp_secret=totp_secret,
                proxy=proxy,
                timeout=timeout,
                locale=locale,
                user_agent=user_agent,
                sentinel_sv=sentinel_sv,
                max_pow_attempts=max_pow_attempts,
                log=emit,
                cancel_event=cancel_event,
                target_workspace_id=wid,
            )
            r_wid = str(res.account_id or wid).strip()
            if r_wid.lower() in fetched_wids:
                continue
            fetched_wids.add(r_wid.lower())
            if exclude_free and str(res.plan_type or "").strip().lower() == "free":
                emit(f"跳过 Free 个人空间 [{r_wid[:8]}]")
                continue
            results.append(res)
            emit(f"空间 [{r_wid[:8]}] 取证成功 plan={res.plan_type or 'unknown'}")
        except ProtocolError as exc:
            emit(f"空间 [{wid[:8]}] 取证失败 [{exc.code}]: {exc}")
            if exc.code in {"cancelled", "phone_required", "email_otp_required"}:
                if not results:
                    raise
                break
        except Exception as exc:
            emit(f"空间 [{wid[:8]}] 取证异常: {exc}")

    return results


def fetch_codex_oauth(
    *,
    email: str,
    password: str,
    totp_secret: str,
    proxy: str = "",
    timeout: float = 30,
    locale: str = "",
    user_agent: str = "",
    sentinel_sv: str = DEFAULT_SENTINEL_SV,
    max_pow_attempts: int = 500_000,
    stage_cb: Callable[[str], None] | None = None,
    log: Callable[[str], None] | None = None,
    cancel_event: Any = None,
    target_workspace_id: str = "",
) -> CodexOAuthResult:
    """Full local PKCE Codex OAuth login returning access_token + refresh_token + id_token."""
    emit = log or (lambda _m: None)
    verifier, challenge = generate_pkce()
    state = generate_state()
    authorize_url = build_codex_authorize_url(state, challenge)
    ps = ProtocolSession(
        proxy=proxy,
        timeout=timeout,
        locale=locale,
        user_agent=user_agent,
        sentinel_sv=sentinel_sv,
        log=emit,
        cancel_event=cancel_event,
    )
    try:
        callback_url, _ = obtain_codex_callback(
            email=email,
            password=password,
            totp_secret=totp_secret,
            authorize_url=authorize_url,
            expected_state=state,
            expected_redirect_uri=CODEX_REDIRECT_URI,
            proxy=proxy,
            timeout=timeout,
            locale=locale,
            user_agent=user_agent,
            sentinel_sv=sentinel_sv,
            max_pow_attempts=max_pow_attempts,
            stage_cb=stage_cb,
            log=emit,
            cancel_event=cancel_event,
            session=ps,
            target_workspace_id=target_workspace_id,
        )
        code, _ = extract_callback_params(callback_url, expected_state=state)
        if stage_cb:
            stage_cb("换取 OAuth Token")
        emit("使用 PKCE code_verifier 换取 access_token + refresh_token")
        result = exchange_code_for_tokens(
            ps,
            code=code,
            code_verifier=verifier,
            fallback_email=email,
            callback_url=callback_url,
        )
        emit(
            f"OAuth Token 获取成功 plan={result.plan_type or 'unknown'} "
            f"refresh_token={'有' if result.refresh_token else '无'}"
        )
        return result
    finally:
        ps.close()


def refresh_oauth_token(
    *,
    refresh_token: str,
    fallback_email: str = "",
    proxy: str = "",
    timeout: float = 30,
    locale: str = "",
    user_agent: str = "",
    sentinel_sv: str = DEFAULT_SENTINEL_SV,
    log: Callable[[str], None] | None = None,
    cancel_event: Any = None,
) -> CodexOAuthResult:
    """Refresh Codex access_token / id_token / refresh_token via /oauth/token."""
    token = str(refresh_token or "").strip()
    if not token:
        raise ProtocolError("缺少 refresh_token，请先执行一次 OAuth 获取", code="refresh_token_missing", retryable=False)
    emit = log or (lambda _m: None)
    ps = ProtocolSession(
        proxy=proxy,
        timeout=timeout,
        locale=locale,
        user_agent=user_agent,
        sentinel_sv=sentinel_sv,
        log=emit,
        cancel_event=cancel_event,
    )
    try:
        headers = ps._common_headers()
        headers.update({"content-type": "application/x-www-form-urlencoded", "accept": "application/json"})
        data = {
            "grant_type": "refresh_token",
            "client_id": CODEX_CLIENT_ID,
            "refresh_token": token,
            "scope": CODEX_SCOPE,
        }
        emit("使用 refresh_token 极速刷新 OAuth Token")
        resp = ps.post(CODEX_TOKEN_URL, headers=headers, data=urlencode(data))
        status = int(getattr(resp, "status_code", 0) or 0)
        if status in (400, 401, 403):
            err_code = _extract_error_code(str(getattr(resp, "text", "") or ""))
            if err_code in {"invalid_grant", "refresh_token_expired", "token_revoked", "invalid_token"}:
                raise ProtocolError(
                    f"refresh_token 已失效 ({err_code})，请重新执行 OAuth 登录",
                    code="refresh_token_invalid",
                    status=status,
                    retryable=False,
                )
        ps._raise_for_status(resp, step="oauth/token 刷新凭证", extra_retry=True)
        token_resp = _json_of(resp)
        result = _token_response_to_result(
            token_resp,
            fallback_email=fallback_email,
            fallback_refresh_token=token,
        )
        emit(f"Token 刷新成功 plan={result.plan_type or 'unknown'}")
        return result
    finally:
        ps.close()
