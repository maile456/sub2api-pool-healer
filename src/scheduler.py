"""Multi-threaded Codex OAuth & Sub2API pool healing scheduler with auto-patrol."""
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
    fetch_all_workspace_codex_oauth,
    fetch_codex_oauth,
    obtain_codex_callback,
    refresh_oauth_token,
)
from .proxy_router import ProxyHealthRouter
from .sentinel import DEFAULT_SENTINEL_SV
from .sub2api_client import Sub2ApiClient, Sub2ApiConfig, parse_group_ids


class OAuthBatchScheduler:
    """Concurrent OAuth + Sub2API pool maintenance scheduler (local, sub2, heal_sub2, onboard_all, refresh)."""

    VALID_MODES = {"local", "sub2", "heal_sub2", "onboard_all", "refresh"}

    def __init__(
        self,
        settings: Settings,
        db: AccountDB,
        *,
        proxy_router: ProxyHealthRouter | None = None,
        oauth_fetcher: Callable[..., CodexOAuthResult] | None = None,
        all_workspace_fetcher: Callable[..., list[CodexOAuthResult]] | None = None,
        token_refresher: Callable[..., CodexOAuthResult] | None = None,
        callback_runner: Callable[..., tuple[str, Any]] | None = None,
        sub2_client_factory: Callable[[Sub2ApiConfig], Sub2ApiClient] | None = None,
        start_patrol_thread: bool = False,
    ):
        self.settings = settings
        self.db = db
        self.proxy_router = proxy_router or ProxyHealthRouter()
        self._oauth_fetcher = oauth_fetcher or fetch_codex_oauth
        self._all_workspace_fetcher = all_workspace_fetcher or fetch_all_workspace_codex_oauth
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
            "mode": "heal_sub2",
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

        self._patrol_stop = threading.Event()
        self._patrol_wake = threading.Event()
        self._patrol_cooldowns: dict[str, float] = {}
        self._patrol_state: dict[str, Any] = {
            "enabled": self.settings.get_bool("SUB2_AUTO_PATROL", False),
            "interval_seconds": self.settings.get_int("SUB2_PATROL_INTERVAL", 300, minimum=30, maximum=3600),
            "last_sync_at": "",
            "last_summary": None,
            "last_error": "",
        }
        self._patrol_thread: threading.Thread | None = None
        if start_patrol_thread:
            self.start_patrol_loop()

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
            group_ids=tuple(parse_group_ids(self.settings.get("SUB2_GROUP_IDS", ""))),
            timeout=float(self.settings.get_int("SUB2API_TIMEOUT", 20, minimum=5, maximum=120)),
        )

    def make_sub2_client(self) -> Sub2ApiClient:
        return self._sub2_client_factory(self.sub2_config())

    def overview(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def patrol_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.settings.get_bool("SUB2_AUTO_PATROL", bool(self._patrol_state["enabled"])),
                "interval_seconds": self.settings.get_int(
                    "SUB2_PATROL_INTERVAL",
                    int(self._patrol_state["interval_seconds"]),
                    minimum=30,
                    maximum=3600,
                ),
                "last_sync_at": self._patrol_state["last_sync_at"],
                "last_summary": self._patrol_state["last_summary"],
                "last_error": self._patrol_state["last_error"],
            }

    def configure_patrol(self, *, enabled: bool | None = None, interval_seconds: int | None = None) -> dict[str, Any]:
        updates: dict[str, str] = {}
        if enabled is not None:
            updates["SUB2_AUTO_PATROL"] = "true" if enabled else "false"
            with self._lock:
                self._patrol_state["enabled"] = bool(enabled)
        if interval_seconds is not None:
            iv = max(30, min(3600, int(interval_seconds)))
            updates["SUB2_PATROL_INTERVAL"] = str(iv)
            with self._lock:
                self._patrol_state["interval_seconds"] = iv
        if updates:
            self.settings.update_env(updates)
            self._patrol_wake.set()
            self.db._bump()
        return self.patrol_status()

    def start_patrol_loop(self) -> None:
        with self._lock:
            if self._patrol_thread is not None and self._patrol_thread.is_alive():
                return
            self._patrol_stop.clear()
            self._patrol_thread = threading.Thread(
                target=self._patrol_worker,
                name="sub2-auto-patrol",
                daemon=True,
            )
            self._patrol_thread.start()

    def stop_patrol_loop(self) -> None:
        self._patrol_stop.set()
        self._patrol_wake.set()

    def _patrol_worker(self) -> None:
        while not self._patrol_stop.is_set():
            st = self.patrol_status()
            if st["enabled"] and self.sub2_config().api_base.strip():
                try:
                    self.patrol_once()
                except Exception as exc:
                    with self._lock:
                        self._patrol_state["last_error"] = str(exc)[:300]
            self._patrol_wake.clear()
            self._patrol_wake.wait(timeout=float(st["interval_seconds"]))

    def sync_pool(self, *, create_missing_shells: bool = True) -> dict[str, Any]:
        """Pull Sub2API OpenAI OAuth pool and match with local accounts."""
        client = self.make_sub2_client()
        remote = client.list_openai_accounts(page_size=100)
        pool_only = self.settings.get_bool("SUB2_POOL_ONLY", False)
        summary = self.db.sync_sub2_pool(
            remote,
            create_missing_shells=create_missing_shells,
            prune_non_sub2=pool_only,
        )
        now = utc_now()
        with self._lock:
            self._patrol_state["last_sync_at"] = now
            self._patrol_state["last_summary"] = summary
            self._patrol_state["last_error"] = ""
        return summary

    def patrol_once(self) -> dict[str, Any]:
        """Sync Sub2API pool and automatically enqueue 401/token-expired accounts that have local 2FA."""
        summary = self.sync_pool(create_missing_shells=True)
        now_mono = time.monotonic()
        candidates = self.db.list_accounts(status_filter="sub2_needs_relogin", include_secrets=False)
        ready_ids: list[str] = []
        for acc in candidates:
            if not acc.get("has_material"):
                continue
            if acc.get("status") in {"queued", "running", "retry_wait", "phone_required"}:
                continue
            last_try = self._patrol_cooldowns.get(acc["id"], 0.0)
            if now_mono - last_try < 900.0:
                continue
            self._patrol_cooldowns[acc["id"]] = now_mono
            ready_ids.append(acc["id"])

        queued = 0
        if ready_ids:
            try:
                self.start_batch(ready_ids, mode="heal_sub2", append=True)
                queued = len(ready_ids)
            except Exception:
                queued = 0
        return {**summary, "auto_queued": queued}

    def start_batch(
        self,
        account_ids: list[str],
        *,
        mode: str = "heal_sub2",
        concurrency: int | None = None,
        retry_limit: int | None = None,
        append: bool = False,
    ) -> dict[str, Any]:
        unique_ids = list(dict.fromkeys(str(x).strip() for x in account_ids if str(x).strip()))
        if not unique_ids:
            raise ValueError("没有可执行的目标账号")
        eff_mode = str(mode or "heal_sub2").strip().lower()
        if eff_mode not in self.VALID_MODES:
            raise ValueError(f"不支持的执行模式: {eff_mode}")
        if eff_mode in {"sub2", "heal_sub2", "onboard_all"} and not self.sub2_config().api_base.strip():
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

    def run_one_sync(self, account_id: str, *, mode: str = "heal_sub2", retry_limit: int = 1) -> dict[str, Any]:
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
            max_cf_attempts = max(max_attempts, min(len(pool), 8)) if (retry_limit > 0 and len(pool) > 1) else max_attempts
            last_error = ""
            last_code = ""
            needs_sub2 = mode in {"sub2", "heal_sub2", "onboard_all"}
            sub2_client = self.make_sub2_client() if needs_sub2 else None
            pk_args = self._protocol_kwargs()
            verify_after_heal = self.settings.get_bool("SUB2_VERIFY_AFTER_HEAL", True)

            attempt = 0
            while attempt < max_attempts:
                attempt += 1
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
                            raise ProtocolError("尚未保存 refresh_token，请先拿一次 OAuth", code="refresh_token_missing", retryable=False)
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

                    if not acc.get("has_material"):
                        raise ProtocolError("缺少本地账密或 2FA 密钥，请先导入对应账密2FA底料", code="missing_material", retryable=False)

                    if mode == "onboard_all":
                        assert sub2_client is not None
                        _stage("枚举全部付费空间并取证")
                        ws_results = self._all_workspace_fetcher(
                            email=email,
                            password=acc["password"],
                            totp_secret=acc["totp_secret"],
                            proxy=proxy,
                            exclude_free=True,
                            stage_cb=_stage,
                            log=lambda m: self.db.append_log(account_id, m),
                            cancel_event=cancel_event,
                            **pk_args,
                        )
                        if proxy:
                            self.proxy_router.record_success(proxy)
                        if not ws_results:
                            raise ProtocolError(
                                "未在该账号下发现可用的付费工作空间凭证（已排除 Free 空间）",
                                code="no_paid_workspaces",
                                retryable=False,
                            )

                        pushed_cnt = 0
                        push_errs: list[str] = []
                        for idx, res in enumerate(ws_results, start=1):
                            wid_short = str(res.account_id or "")[:8]
                            disp_name = f"{email} ({wid_short})" if wid_short else email
                            _stage(f"入池 Sub2 ({idx}/{len(ws_results)} · {wid_short or 'default'})")
                            try:
                                push_res = sub2_client.create_account_from_oauth_result(res, name=disp_name)
                                s2_id = str(push_res.get("id") or "").strip()
                                verified_ok: bool | None = None
                                done_msg = str(push_res.get("message") or f"已入池 Sub2 #{s2_id}")
                                if verify_after_heal and s2_id:
                                    try:
                                        t_res = sub2_client.test_account(s2_id)
                                        verified_ok = bool(t_res.get("ok"))
                                        if verified_ok:
                                            done_msg = f"Sub2 #{s2_id} ({wid_short}) 入池 + 验活通过"
                                        else:
                                            done_msg = f"Sub2 #{s2_id} ({wid_short}) 已入池，Test 未过: {t_res.get('error') or 'unknown'}"
                                    except Exception as t_exc:
                                        verified_ok = None
                                        done_msg = f"Sub2 #{s2_id} ({wid_short}) 已入池（Test 验活超时，已跳过）"
                                        self.db.append_log(account_id, f"{done_msg}: {t_exc}", level="WARNING")
                                self.db.upsert_onboarded_workspace_account(
                                    seed_account_id=account_id,
                                    email=email,
                                    password=acc.get("password") or "",
                                    totp_secret=acc.get("totp_secret") or "",
                                    raw_material=acc.get("raw_material") or "",
                                    extra_url=acc.get("extra_url") or "",
                                    oauth_res=res,
                                    sub2_account_id=s2_id,
                                    sub2_name=disp_name,
                                    message=done_msg,
                                    verified_ok=verified_ok,
                                )
                                self.db.append_log(account_id, f"空间 [{wid_short or 'default'}] 入池成功: {done_msg}")
                                pushed_cnt += 1
                            except Exception as p_exc:
                                err_str = f"{wid_short or 'default'}: {p_exc}"
                                push_errs.append(err_str)
                                self.db.append_log(account_id, f"空间 [{wid_short or 'default'}] 入池失败: {p_exc}", level="WARNING")

                        if pushed_cnt == 0:
                            raise ProtocolError(
                                f"枚举到 {len(ws_results)} 个空间，但推入 Sub2API 全部失败: {'; '.join(push_errs[:2])}",
                                code="onboard_sub2_failed",
                                retryable=False,
                            )
                        summary_msg = f"枚举 {len(ws_results)} 个付费空间，成功入池 Sub2API {pushed_cnt}/{len(ws_results)}"
                        if push_errs:
                            summary_msg += f"（部分失败: {push_errs[0][:80]}）"
                        self.db.update_status(account_id, status="success", stage="已枚举入池 Sub2", message=summary_msg)
                        self.db.append_log(account_id, summary_msg)
                        return True

                    if mode == "heal_sub2" and acc.get("sub2_account_id"):
                        assert sub2_client is not None
                        sub2_id = str(acc["sub2_account_id"])
                        res = self._oauth_fetcher(
                            email=email,
                            password=acc["password"],
                            totp_secret=acc["totp_secret"],
                            proxy=proxy,
                            stage_cb=_stage,
                            log=lambda m: self.db.append_log(account_id, m),
                            cancel_event=cancel_event,
                            target_workspace_id=str(acc.get("chatgpt_account_id") or ""),
                            **pk_args,
                        )
                        if proxy:
                            self.proxy_router.record_success(proxy)
                        self.db.save_oauth_result(account_id, res, mark_status=False)

                        _stage("回写 Sub2API 原账号")
                        self.db.append_log(account_id, f"调用 apply-oauth-credentials 原地更新 Sub2 #{sub2_id}...")
                        sub2_client.apply_oauth_credentials(sub2_id, res)
                        if not acc.get("sub2_schedulable", True):
                            self.db.append_log(account_id, f"恢复 Sub2 #{sub2_id} schedulable=true")
                            sub2_client.set_schedulable(sub2_id, True)

                        verified_ok: bool | None = None
                        done_msg = f"Sub2 #{sub2_id} 已重登回写凭证"
                        if verify_after_heal:
                            _stage("Sub2 Test 验活")
                            try:
                                test_res = sub2_client.test_account(sub2_id)
                                verified_ok = bool(test_res.get("ok"))
                                if verified_ok:
                                    done_msg = f"Sub2 #{sub2_id} 重登回写 + Test 验活通过"
                                    self.db.append_log(account_id, done_msg)
                                else:
                                    done_msg = f"凭证已回写 Sub2 #{sub2_id}，但 Test 未过: {test_res.get('error') or 'unknown'}"
                                    self.db.append_log(account_id, done_msg, level="WARNING")
                            except Exception as test_exc:
                                # Credentials were already applied to Sub2API; never redo the whole 2FA relogin on /test timeout
                                verified_ok = None
                                done_msg = f"Sub2 #{sub2_id} 凭证已回写（Test 验活超时/波动，已跳过重登）"
                                self.db.append_log(account_id, f"{done_msg}: {test_exc}", level="WARNING")

                        self.db.save_sub2_pushed(
                            account_id,
                            sub2_account_id=sub2_id,
                            message=done_msg,
                            healed=True,
                            verified_ok=verified_ok,
                        )
                        return bool(verified_ok is not False)

                    if mode in {"sub2", "heal_sub2"}:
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
                        _stage("新建入池 Sub2API")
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
                            healed=False,
                            verified_ok=True,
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
                    if exc.code in {"challenge_blocked", "proxy_error"} and max_attempts < max_cf_attempts:
                        max_attempts += 1
                    self.db.append_log(account_id, f"失败 [{last_code}]: {last_error}", level="WARNING" if exc.retryable else "ERROR")
                    if not exc.retryable or attempt >= max_attempts:
                        break
                    backoff = 0.5 if exc.code in {"challenge_blocked", "proxy_error"} else min(3.0, 0.8 * attempt)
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
