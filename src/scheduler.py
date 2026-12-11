"""Multi-threaded Codex OAuth batch scheduler (local PKCE, Sub2API direct push, and 1s refresh)."""
from __future__ import annotations

import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from typing import Any, Callable

from .config import Settings
from .db import AccountDB, utc_now
from .oauth_protocol import (
    CodexOAuthResult,
    ProtocolError,
    fetch_codex_oauth,
    obtain_codex_callback,
    refresh_oauth_token,
)
from .proxy_router import ProxyHealthRouter
from .sentinel import DEFAULT_SENTINEL_SV
from .sub2api_client import Sub2ApiClient, Sub2ApiConfig


class OAuthBatchScheduler:
    """Concurrent OAuth job scheduler supporting local PKCE, Sub2API push, and token refresh."""

    VALID_MODES = {"local", "sub2", "refresh"}

    def __init__(
        self,
        settings: Settings,
        db: AccountDB,
        *,
        proxy_router: ProxyHealthRouter | None = None,
        oauth_fetcher: Callable[..., CodexOAuthResult] | None = None,
        token_refresher: Callable[..., CodexOAuthResult] | None = None,
        callback_runner: Callable[..., tuple[str, Any]] | None = None,
        sub2_client_factory: Callable[[Sub2ApiConfig], Sub2ApiClient] | None = None,
    ):
        self.settings = settings
        self.db = db
        self.proxy_router = proxy_router or ProxyHealthRouter()
        self._oauth_fetcher = oauth_fetcher or fetch_codex_oauth
        self._token_refresher = token_refresher or refresh_oauth_token
        self._callback_runner = callback_runner or obtain_codex_callback
        self._sub2_client_factory = sub2_client_factory or (lambda cfg: Sub2ApiClient(cfg))

        self._lock = threading.RLock()
        self._active = False
        self._stop_event = threading.Event()
        self._pending_items: list[tuple[str, str, int]] = []
        self._queued_ids: set[str] = set()
        self._state: dict[str, Any] = {
            "active": False,
            "status": "idle",
            "mode": "local",
            "total": 0,
            "completed": 0,
            "succeeded": 0,
            "failed": 0,
            "concurrency": 3,
            "retry_limit": 2,
            "started_at": "",
            "finished_at": "",
        }
        self._thread: threading.Thread | None = None

    def sub2_config(self) -> Sub2ApiConfig:
        return Sub2ApiConfig(
            api_base=self.settings.get("SUB2API_API_BASE", ""),
            api_key=self.settings.get("SUB2API_API_KEY", ""),
            auth_header=self.settings.get("SUB2API_AUTH_HEADER", "x-api-key"),
            auth_prefix=self.settings.get("SUB2API_AUTH_PREFIX", ""),
            auth_url_path=self.settings.get("SUB2_CODEX_AUTH_URL_PATH", "/api/v1/admin/openai/generate-auth-url"),
            callback_path=self.settings.get("SUB2_CODEX_CALLBACK_PATH", "/api/v1/admin/openai/create-from-oauth"),
            payload_mode=self.settings.get("SUB2_CALLBACK_PAYLOAD_MODE", "create_from_oauth"),
            concurrency=self.settings.get_int("SUB2_CONCURRENCY", 3, minimum=1, maximum=20),
            priority=self.settings.get_int("SUB2_PRIORITY", 50, minimum=0, maximum=1000),
            proxy_key=self.settings.get("SUB2API_PROXY_KEY", ""),
            timeout=float(self.settings.get_int("SUB2API_TIMEOUT", 20, minimum=5, maximum=120)),
        )

    def make_sub2_client(self) -> Sub2ApiClient:
        return self._sub2_client_factory(self.sub2_config())

    def overview(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def start_batch(
        self,
        account_ids: list[str],
        *,
        mode: str = "local",
        concurrency: int | None = None,
        retry_limit: int | None = None,
        append: bool = False,
    ) -> dict[str, Any]:
        unique_ids = list(dict.fromkeys(str(x).strip() for x in account_ids if str(x).strip()))
        if not unique_ids:
            raise ValueError("没有可执行的目标账号")
        eff_mode = str(mode or "local").strip().lower()
        if eff_mode not in self.VALID_MODES:
            raise ValueError(f"不支持的执行模式: {eff_mode}")
        if eff_mode == "sub2" and not self.sub2_config().api_base.strip():
            raise ValueError("尚未配置 Sub2API 服务地址，请先前往「Sub2API 与代理配置」填写并保存")

        max_conc = self.settings.get_int("MAX_CONCURRENCY", 5, minimum=1, maximum=20)
        eff_conc = max(1, min(max_conc, int(concurrency or max_conc)))
        eff_retries = max(
            0,
            min(
                5,
                int(retry_limit if retry_limit is not None else self.settings.get_int("DEFAULT_RETRY_LIMIT", 2, minimum=0, maximum=5)),
            ),
        )

        with self._lock:
            if self._active:
                if not append:
                    raise RuntimeError("当前已有批次正在运行，请先停止或等待完成")
                new_ids = [aid for aid in unique_ids if aid not in self._queued_ids]
                if not new_ids:
                    raise ValueError("目标账号已在当前执行队列中")
                for aid in new_ids:
                    self._pending_items.append((aid, eff_mode, eff_retries))
                    self._queued_ids.add(aid)
                    self.db.update_status(aid, status="queued", stage="排队中", message="已追加至当前执行队列")
                self._state["total"] += len(new_ids)
                snap = dict(self._state)
                snap["appended"] = len(new_ids)
                self.db._bump()
                return snap

            self._active = True
            self._stop_event.clear()
            self._pending_items = [(aid, eff_mode, eff_retries) for aid in unique_ids]
            self._queued_ids = set(unique_ids)
            self._state = {
                "active": True,
                "status": "running",
                "mode": eff_mode,
                "total": len(unique_ids),
                "completed": 0,
                "succeeded": 0,
                "failed": 0,
                "concurrency": eff_conc,
                "retry_limit": eff_retries,
                "started_at": utc_now(),
                "finished_at": "",
            }
            for aid in unique_ids:
                self.db.update_status(aid, status="queued", stage="排队中", message="等待执行槽位")

            self._thread = threading.Thread(
                target=self._run_batch,
                args=(eff_conc,),
                name="oauth-batch-runner",
                daemon=True,
            )
            self._thread.start()
            return dict(self._state)

    def stop_batch(self) -> dict[str, Any]:
        with self._lock:
            if not self._active:
                return dict(self._state)
            self._stop_event.set()
            self._state["status"] = "stopping"
            return dict(self._state)

    def run_one_sync(self, account_id: str, *, mode: str = "local", retry_limit: int = 1) -> dict[str, Any]:
        ok = self._process_account(account_id, mode=mode, retry_limit=retry_limit, cancel_event=None)
        acc = self.db.get_account(account_id, include_secrets=True)
        return {"ok": ok, "account": acc}

    def _run_batch(self, concurrency: int) -> None:
        try:
            with ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="oauth-worker") as executor:
                inflight: dict[Any, str] = {}
                while True:
                    while not self._stop_event.is_set() and len(inflight) < concurrency:
                        with self._lock:
                            if not self._pending_items:
                                break
                            aid, mode, retries = self._pending_items.pop(0)
                        fut = executor.submit(
                            self._process_account,
                            aid,
                            mode=mode,
                            retry_limit=retries,
                            cancel_event=self._stop_event,
                        )
                        inflight[fut] = aid

                    if not inflight:
                        break
                    done, _ = wait(list(inflight.keys()), timeout=0.3, return_when=FIRST_COMPLETED)
                    for fut in done:
                        aid = inflight.pop(fut)
                        try:
                            ok = bool(fut.result())
                        except Exception as exc:
                            ok = False
                            self.db.append_log(aid, f"任务线程异常: {exc}", level="ERROR")
                        with self._lock:
                            self._state["completed"] += 1
                            if ok:
                                self._state["succeeded"] += 1
                            else:
                                self._state["failed"] += 1

                    if self._stop_event.is_set():
                        with self._lock:
                            rem = list(self._pending_items)
                            self._pending_items.clear()
                        for r_aid, _m, _r in rem:
                            self.db.update_status(r_aid, status="pending", stage="已取消", message="任务已手动停止")
        finally:
            with self._lock:
                self._active = False
                self._queued_ids.clear()
                self._pending_items.clear()
                self._state["active"] = False
                self._state["status"] = "stopped" if self._stop_event.is_set() else "completed"
                self._state["finished_at"] = utc_now()
            self.db._bump()

    def _protocol_kwargs(self) -> dict[str, Any]:
        return {
            "timeout": self.settings.get_int("REQUEST_TIMEOUT", 30, minimum=10, maximum=180),
            "locale": self.settings.get("BROWSER_LOCALE", ""),
            "user_agent": self.settings.get("FINGERPRINT_UA", ""),
            "sentinel_sv": self.settings.get("SENTINEL_SV", DEFAULT_SENTINEL_SV),
            "max_pow_attempts": self.settings.get_int("SENTINEL_MAX_POW_ATTEMPTS", 500_000, minimum=1_000, maximum=5_000_000),
        }

    def _process_account(
        self,
        account_id: str,
        *,
        mode: str,
        retry_limit: int,
        cancel_event: threading.Event | None,
    ) -> bool:
        with self.db.try_lock_account(account_id) as locked:
            if not locked:
                self.db.append_log(account_id, "该账号正在另一任务中执行，已跳过并发重复", level="WARNING")
                return False

            acc = self.db.get_account(account_id, include_secrets=True)
            if not acc:
                return False

            email = acc["email"]
            pool = self.settings.proxy_pool()
            used_proxies: set[str] = set()
            max_attempts = 1 + max(0, int(retry_limit))
            last_error = ""
            last_code = ""
            sub2_client = self.make_sub2_client() if mode == "sub2" else None
            pk_args = self._protocol_kwargs()

            for attempt in range(1, max_attempts + 1):
                if cancel_event is not None and cancel_event.is_set():
                    self.db.update_status(account_id, status="pending", stage="已取消", message="任务已手动停止")
                    return False

                proxy = self.proxy_router.pick(pool, exclude=used_proxies) if pool else ""
                if not proxy and pool:
                    proxy = self.proxy_router.pick(pool)
                if proxy:
                    used_proxies.add(proxy)

                self.db.update_status(
                    account_id,
                    status="running",
                    stage="准备执行" if attempt == 1 else f"第 {attempt}/{max_attempts} 次重试",
                    message=f"mode={mode} · proxy={proxy or 'direct'}",
                )
                self.db.append_log(account_id, f"开始第 {attempt}/{max_attempts} 次任务 mode={mode} proxy={proxy or 'direct'}")

                def _stage(st: str) -> None:
                    self.db.update_status(account_id, status="running", stage=st, message=f"{st} ({mode})")

                try:
                    if mode == "refresh":
                        rt = str(acc.get("refresh_token") or "").strip()
                        if not rt:
                            raise ProtocolError("尚未保存 refresh_token，请先拿一次本地 OAuth", code="refresh_token_missing", retryable=False)
                        _stage("1s 刷新 Token")
                        res = self._token_refresher(
                            refresh_token=rt,
                            fallback_email=email,
                            proxy=proxy,
                            log=lambda m: self.db.append_log(account_id, m),
                            cancel_event=cancel_event,
                            **pk_args,
                        )
                        if proxy:
                            self.proxy_router.record_success(proxy)
                        self.db.save_oauth_result(account_id, res, message="1s 刷新 Token 成功")
                        return True

                    if mode == "sub2":
                        assert sub2_client is not None
                        _stage("请求 Sub2API 授权")
                        self.db.append_log(account_id, "请求 Sub2API 生成 Codex OAuth 授权地址...")
                        auth_meta = sub2_client.generate_auth_url()
                        callback_url, _ps = self._callback_runner(
                            email=email,
                            password=acc["password"],
                            totp_secret=acc["totp_secret"],
                            authorize_url=auth_meta["auth_url"],
                            expected_state=auth_meta["state"],
                            expected_redirect_uri=auth_meta.get("redirect_uri") or "http://localhost:1455/auth/callback",
                            proxy=proxy,
                            stage_cb=_stage,
                            log=lambda m: self.db.append_log(account_id, m),
                            cancel_event=cancel_event,
                            **pk_args,
                        )
                        _stage("推入 Sub2API")
                        push_res = sub2_client.submit_oauth_callback(
                            callback_url,
                            session_id=auth_meta.get("session_id") or "",
                            expected_state=auth_meta["state"],
                            redirect_uri=auth_meta.get("redirect_uri") or "",
                            name=email,
                            log=lambda m: self.db.append_log(account_id, m),
                        )
                        if proxy:
                            self.proxy_router.record_success(proxy)
                        self.db.save_sub2_pushed(
                            account_id,
                            sub2_account_id=str(push_res.get("id") or ""),
                            message=str(push_res.get("message") or "已推入 Sub2API"),
                        )
                        return True

                    # mode == "local"
                    res = self._oauth_fetcher(
                        email=email,
                        password=acc["password"],
                        totp_secret=acc["totp_secret"],
                        proxy=proxy,
                        stage_cb=_stage,
                        log=lambda m: self.db.append_log(account_id, m),
                        cancel_event=cancel_event,
                        **pk_args,
                    )
                    if proxy:
                        self.proxy_router.record_success(proxy)
                    self.db.save_oauth_result(
                        account_id,
                        res,
                        message=f"已拿本地 OAuth (plan={res.plan_type or 'unknown'})",
                    )
                    return True

                except ProtocolError as exc:
                    last_error = str(exc)
                    last_code = exc.code or "protocol_failed"
                    if exc.code == "cancelled":
                        self.db.update_status(account_id, status="pending", stage="已取消", message="任务已手动停止")
                        return False
                    if proxy and exc.code in {"challenge_blocked", "proxy_error", "http_403", "http_429", "invalid_state"}:
                        self.proxy_router.record_failure(proxy, reason=last_error)
                    self.db.append_log(account_id, f"失败 [{last_code}]: {last_error}", level="WARNING" if exc.retryable else "ERROR")
                    if not exc.retryable or attempt >= max_attempts:
                        break
                    backoff = min(3.0, 0.8 * attempt)
                    self.db.update_status(account_id, status="retry_wait", stage="重试等待", message=f"换出口重试中: {last_error[:120]}", error_code=last_code)
                    if cancel_event is not None:
                        cancel_event.wait(backoff)
                    else:
                        time.sleep(backoff)
                except Exception as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    last_code = "unexpected_error"
                    self.db.append_log(account_id, f"异常 [{last_code}]: {last_error}", level="ERROR")
                    break

            final_status = "phone_required" if last_code == "phone_required" else "failed"
            final_stage = "需手机验证" if last_code == "phone_required" else "执行失败"
            self.db.update_status(account_id, status=final_status, stage=final_stage, message=last_error, error_code=last_code)
            return False
