"""Flask WebUI + REST API + SSE application for Sub2API Pool Healer."""
from __future__ import annotations

import csv
import hmac
import io
import json
import threading
import time
from typing import Any

from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    stream_with_context,
    url_for,
)

from .config import Settings, parse_proxy_pool
from .db import AccountDB, parse_account_line
from .oauth_protocol import protocol_ready
from .proxy_chain import ProxyChainManager
from .scheduler import OAuthBatchScheduler
from .sentinel import DEFAULT_SENTINEL_SV
from .sub2api_client import build_codex_auth_bundle, build_sub2api_export_payload, parse_group_ids
from .totp import current_totp

_MAX_SSE_CLIENTS = 6
_SSE_MAX_SECONDS = 45.0


def create_app(
    settings: Settings,
    *,
    db: AccountDB | None = None,
    scheduler: OAuthBatchScheduler | None = None,
    proxy_chain: ProxyChainManager | None = None,
) -> Flask:
    pkg_root = settings.project_root
    app = Flask(
        __name__,
        template_folder=str(pkg_root / "templates"),
        static_folder=str(pkg_root / "static"),
    )
    secret_key = settings.get("FLASK_SECRET_KEY", "").strip()
    if not secret_key:
        sk_file = settings.data_dir / ".flask_secret"
        try:
            sk_file.parent.mkdir(parents=True, exist_ok=True)
            if sk_file.exists():
                secret_key = sk_file.read_text(encoding="utf-8").strip()
            if not secret_key:
                import secrets as _sec

                secret_key = _sec.token_hex(32)
                sk_file.write_text(secret_key, encoding="utf-8")
        except Exception:
            import secrets as _sec

            secret_key = _sec.token_hex(32)
    app.secret_key = secret_key
    app.config["JSON_AS_ASCII"] = False

    @app.errorhandler(Exception)
    def _handle_unexpected_error(exc: Exception):
        from werkzeug.exceptions import HTTPException

        if isinstance(exc, HTTPException):
            if (request.path or "").startswith("/api/"):
                return jsonify({"ok": False, "error": exc.description or exc.name}), exc.code or 500
            return exc
        if (request.path or "").startswith("/api/"):
            return jsonify({"ok": False, "error": f"服务器内部异常: {type(exc).__name__}: {exc}"}), 500
        raise exc

    store = db or AccountDB(settings.db_path)
    store.recover_interrupted_state()
    chain = proxy_chain or ProxyChainManager(settings.proxy_chain_path)
    try:
        chain.start_from_config()
    except Exception:
        pass
    runner = scheduler or OAuthBatchScheduler(settings, store, start_patrol_thread=True)
    sse_lock = threading.Lock()
    sse_active = {"count": 0}

    def _is_api_token_valid() -> bool:
        configured = settings.get("API_TOKEN", "").strip()
        if not configured:
            return False
        auth = str(request.headers.get("Authorization") or "").strip()
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else str(request.headers.get("X-API-Key") or "").strip()
        return bool(token) and hmac.compare_digest(token, configured)

    @app.before_request
    def _auth_guard():
        path = request.path or "/"
        if path in {"/health", "/login", "/logout"} or path.startswith("/static/"):
            return None
        webui_pwd = settings.get("WEBUI_PASSWORD", "").strip()
        api_token = settings.get("API_TOKEN", "").strip()
        if path.startswith("/api/v1/"):
            if api_token:
                if _is_api_token_valid() or session.get("authenticated") is True:
                    return None
                return jsonify({"ok": False, "error": "Invalid or missing API token"}), 401
            if webui_pwd and session.get("authenticated") is not True:
                return jsonify({"ok": False, "error": "Authentication required"}), 401
            return None
        if not webui_pwd:
            return None
        if session.get("authenticated") is True or _is_api_token_valid():
            return None
        if path.startswith("/api/"):
            return jsonify({"ok": False, "error": "请先登录控制台"}), 401
        return redirect(url_for("login_view"))

    @app.after_request
    def _headers(resp: Response) -> Response:
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.get("/health")
    def health():
        ok, reason = protocol_ready()
        return jsonify(
            {
                "ok": True,
                "service": "sub2api-pool-healer",
                "engine": "protocol" if ok else "",
                "engine_reason": reason,
            }
        )

    @app.route("/login", methods=["GET", "POST"])
    def login_view():
        webui_pwd = settings.get("WEBUI_PASSWORD", "").strip()
        if not webui_pwd:
            return redirect(url_for("index"))
        if request.method == "GET":
            return render_template("login.html", error="")
        submitted = str(request.form.get("password") or "")
        if submitted and hmac.compare_digest(submitted, webui_pwd):
            session["authenticated"] = True
            return redirect(url_for("index"))
        return render_template("login.html", error="密码错误"), 401

    @app.post("/logout")
    def logout_view():
        session.clear()
        return redirect(url_for("login_view"))

    @app.get("/")
    def index():
        return render_template("index.html", auth_enabled=bool(settings.get("WEBUI_PASSWORD", "").strip()))

    def _overview_dict() -> dict[str, Any]:
        ok, reason = protocol_ready()
        pool = settings.proxy_pool()
        sub2_cfg = runner.sub2_config()
        return {
            "ok": True,
            "version": store.version,
            "counts": store.counts(),
            "batch": runner.overview(),
            "protocol": {"available": ok, "engine": "protocol" if ok else "", "reason": reason},
            "sub2api": {"configured": bool(sub2_cfg.api_base.strip()), "api_base": sub2_cfg.api_base},
            "patrol": runner.patrol_status(),
            "proxies": runner.proxy_router.snapshot(pool),
            "proxy_chain": chain.status(),
        }

    @app.get("/api/overview")
    def api_overview():
        return jsonify(_overview_dict())

    @app.get("/api/events")
    def api_events():
        once = str(request.args.get("once") or "").strip().lower() in {"1", "true", "yes"}
        with sse_lock:
            if not once and sse_active["count"] >= _MAX_SSE_CLIENTS:
                return Response(
                    'retry: 5000\nevent: busy\ndata: {"ok":false}\n\n',
                    mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
                )
            if not once:
                sse_active["count"] += 1

        def _gen():
            started = time.monotonic()
            last_sent_ver = -1
            last_sent_ts = 0.0
            try:
                while True:
                    ov = _overview_dict()
                    active_now = bool(ov["batch"]["active"])
                    now_ts = time.monotonic()
                    if ov["version"] != last_sent_ver or (active_now and now_ts - last_sent_ts >= 0.45):
                        yield f"event: status\ndata: {json.dumps(ov, ensure_ascii=False)}\n\n"
                        last_sent_ver = ov["version"]
                        last_sent_ts = now_ts
                    if once:
                        return
                    remaining = _SSE_MAX_SECONDS - (time.monotonic() - started)
                    if remaining <= 0:
                        return
                    wait_sec = min(remaining, 1.5 if active_now else 15.0)
                    store.wait_for_change(ov["version"], timeout=wait_sec)
            finally:
                if not once:
                    with sse_lock:
                        sse_active["count"] = max(0, sse_active["count"] - 1)

        return Response(
            stream_with_context(_gen()),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/accounts")
    def api_accounts():
        flt = str(request.args.get("filter") or "all")
        q = str(request.args.get("q") or "")
        only_oauth = str(request.args.get("only_oauth") or "").strip().lower() in {"1", "true", "yes"}
        only_unexp = str(request.args.get("only_unexported") or "").strip().lower() in {"1", "true", "yes"}
        rows = store.list_accounts(
            status_filter=flt,
            query=q,
            only_oauth=only_oauth,
            only_unexported=only_unexp,
            include_secrets=False,
        )
        return jsonify({"ok": True, "counts": store.counts(), "accounts": rows})

    @app.post("/api/accounts/import")
    def api_accounts_import():
        data = request.get_json(silent=True) or {}
        text = str(data.get("text") or "")
        if not text.strip():
            return jsonify({"ok": False, "error": "请粘贴至少一行账号（email----password----2fa）"}), 400
        pool_only = bool(data["pool_only"]) if "pool_only" in data else settings.get_bool("SUB2_POOL_ONLY", False)
        result = store.import_text(text, pool_only=pool_only)
        return jsonify({"ok": True, **result, "counts": store.counts()})

    @app.post("/api/accounts/onboard")
    def api_accounts_onboard():
        """Import new accounts (bypassing pool_only) and immediately enumerate all paid workspaces into Sub2API."""
        data = request.get_json(silent=True) or {}
        text = str(data.get("text") or "")
        if not text.strip():
            return jsonify({"ok": False, "error": "请粘贴至少一行账号（email----password----2fa）"}), 400
        result = store.import_text(text, pool_only=False)
        imported_ids = list(result.get("imported_ids") or [])
        if not imported_ids:
            return jsonify({"ok": False, "error": "未识别到有效的账号行", **result}), 400
        # Deduplicate by email so each newly imported email runs multi-workspace discovery once
        seen_emails: set[str] = set()
        dedup_ids: list[str] = []
        for aid in imported_ids:
            acc = store.get_account(aid, include_secrets=False)
            em = str((acc or {}).get("email") or "").strip().casefold()
            if em and em in seen_emails:
                continue
            if em:
                seen_emails.add(em)
            dedup_ids.append(aid)
        try:
            state = runner.start_batch(
                dedup_ids,
                mode="onboard_all",
                concurrency=data.get("concurrency"),
                retry_limit=data.get("retry_limit"),
                append=bool(data.get("append", True)),
            )
        except (RuntimeError, ValueError) as exc:
            return jsonify({"ok": False, "error": str(exc), **result}), 400
        return jsonify({"ok": True, **result, "batch": state, "counts": store.counts()})

    @app.delete("/api/accounts/<account_id>")
    def api_account_delete(account_id: str):
        deleted = store.delete_accounts([account_id])
        if not deleted:
            return jsonify({"ok": False, "error": "account not found"}), 404
        return jsonify({"ok": True, "deleted": deleted})

    @app.post("/api/accounts/bulk-delete")
    def api_accounts_bulk_delete():
        data = request.get_json(silent=True) or {}
        ids = data.get("account_ids") if isinstance(data.get("account_ids"), list) else []
        deleted = store.delete_accounts([str(x) for x in ids])
        return jsonify({"ok": True, "deleted": deleted})

    @app.get("/api/accounts/<account_id>/token")
    def api_account_token(account_id: str):
        acc = store.get_account(account_id, include_secrets=True)
        if not acc:
            return jsonify({"ok": False, "error": "account not found"}), 404
        if not (acc.get("access_token") or acc.get("refresh_token")):
            return jsonify({"ok": False, "error": "该账号尚未获取 Codex OAuth 凭证"}), 404
        return jsonify(
            {
                "ok": True,
                "id": acc["id"],
                "email": acc["email"],
                "plan_type": acc["plan_type"],
                "account_id": acc["chatgpt_account_id"],
                "expires_at": acc["expires_at"],
                "last_refresh": acc["last_refresh"],
                "access_token": acc["access_token"],
                "refresh_token": acc["refresh_token"],
                "id_token": acc["id_token"],
                "token_json": acc["token_json"],
            }
        )

    @app.get("/api/accounts/<account_id>/material")
    def api_account_material(account_id: str):
        acc = store.get_account(account_id, include_secrets=True)
        if not acc:
            return jsonify({"ok": False, "error": "account not found"}), 404
        try:
            totp_code = current_totp(acc["totp_secret"]) if acc.get("totp_secret") else ""
        except Exception:
            totp_code = ""
        return jsonify(
            {
                "ok": True,
                "id": acc["id"],
                "email": acc["email"],
                "password": acc["password"],
                "totp_secret": acc["totp_secret"],
                "totp_code": totp_code,
                "extra_url": acc.get("extra_url") or "",
                "raw_material": acc.get("raw_material") or (
                    f"{acc['email']}----{acc['password']}----{acc['totp_secret']}" if acc.get("has_material") else acc["email"]
                ),
                "line_3part": f"{acc['email']}----{acc['password']}----{acc['totp_secret']}" if acc.get("has_material") else "",
            }
        )

    @app.get("/api/accounts/<account_id>/logs")
    def api_account_logs(account_id: str):
        acc = store.get_account(account_id, include_secrets=False)
        if not acc:
            return jsonify({"ok": False, "error": "account not found"}), 404
        return jsonify({"ok": True, "email": acc["email"], "logs": store.get_logs(account_id, limit=200)})

    @app.post("/api/accounts/<account_id>/sub2-test")
    def api_account_sub2_test(account_id: str):
        acc = store.get_account(account_id, include_secrets=False)
        if not acc:
            return jsonify({"ok": False, "error": "account not found"}), 404
        sub2_id = str(acc.get("sub2_account_id") or "").strip()
        if not sub2_id:
            return jsonify({"ok": False, "error": "该账号尚未关联 Sub2API ID"}), 400
        client = runner.make_sub2_client()
        try:
            res = client.test_account(sub2_id)
            ok = bool(res.get("ok"))
            msg = str(res.get("message") or res.get("error") or ("测试通过" if ok else "测试失败"))
            store.append_log(account_id, f"Sub2 #{sub2_id} Test 验活: {msg}", level="INFO" if ok else "WARNING")
            store.save_sub2_pushed(account_id, sub2_account_id=sub2_id, message=msg, healed=False, verified_ok=ok)
            return jsonify({"ok": ok, "message": msg, "error": "" if ok else msg})
        except Exception as exc:
            store.append_log(account_id, f"Sub2 #{sub2_id} Test 调用失败: {exc}", level="ERROR")
            return jsonify({"ok": False, "error": str(exc)}), 502

    @app.post("/api/accounts/mark-exported")
    def api_accounts_mark_exported():
        data = request.get_json(silent=True) or {}
        ids = data.get("account_ids") if isinstance(data.get("account_ids"), list) else []
        if not ids:
            return jsonify({"ok": False, "error": "缺少 account_ids"}), 400
        exported = bool(data.get("exported", True))
        note = str(data.get("note")).strip() if data.get("note") is not None else None
        marked = store.mark_exported([str(x) for x in ids], exported=exported, note=note)
        return jsonify({"ok": True, "marked": marked, "exported": exported})

    @app.post("/api/accounts/<account_id>/note")
    def api_account_note(account_id: str):
        data = request.get_json(silent=True) or {}
        note = str(data.get("note") or "").strip()
        if not store.update_note(account_id, note):
            return jsonify({"ok": False, "error": "account not found"}), 404
        return jsonify({"ok": True, "id": account_id, "note": note})

    @app.post("/api/sub2api/sync")
    def api_sub2api_sync():
        data = request.get_json(silent=True) or {}
        create_shells = bool(data.get("create_missing_shells", True))
        try:
            summary = runner.sync_pool(create_missing_shells=create_shells)
            return jsonify({"ok": True, **summary, "counts": store.counts()})
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 502

    @app.get("/api/sub2api/groups")
    def api_sub2api_groups():
        try:
            groups = runner.make_sub2_client().list_groups()
            return jsonify({"ok": True, "groups": groups})
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc), "groups": []}), 400

    @app.post("/api/sub2api/patrol")
    def api_sub2api_patrol():
        data = request.get_json(silent=True) or {}
        if bool(data.get("run_now")):
            try:
                res = runner.patrol_once()
                return jsonify({"ok": True, **res, "patrol": runner.patrol_status(), "counts": store.counts()})
            except Exception as exc:
                return jsonify({"ok": False, "error": str(exc)}), 502
        enabled = data.get("enabled") if "enabled" in data else None
        interval = data.get("interval_seconds") if "interval_seconds" in data else None
        st = runner.configure_patrol(
            enabled=bool(enabled) if enabled is not None else None,
            interval_seconds=int(interval) if interval is not None else None,
        )
        return jsonify({"ok": True, "patrol": st})

    @app.post("/api/batch/start")
    def api_batch_start():
        data = request.get_json(silent=True) or {}
        mode = str(data.get("mode") or "heal_sub2").strip().lower()
        ids = data.get("account_ids") if isinstance(data.get("account_ids"), list) else None
        scope = str(data.get("scope") or "all").strip().lower()
        only_unfinished = bool(data.get("only_unfinished", False))

        if ids:
            target_ids = [str(x) for x in ids]
        else:
            rows = store.list_accounts(status_filter=scope, include_secrets=False)
            if mode == "refresh":
                rows = [r for r in rows if r.get("has_refresh_token")]
            elif mode == "heal_sub2":
                rows = [r for r in rows if r.get("has_material")]
                if only_unfinished:
                    if scope == "sub2_needs_relogin":
                        rows = [r for r in rows if r.get("sub2_health") == "needs_relogin"]
                    else:
                        rows = [
                            r
                            for r in rows
                            if r.get("sub2_health") in {"needs_relogin", "error"} or not r.get("sub2_account_id")
                        ]
            elif mode == "onboard_all":
                seen_em: set[str] = set()
                uniq_rows: list[dict[str, Any]] = []
                for r in rows:
                    if not r.get("has_material"):
                        continue
                    em = str(r.get("email") or "").strip().casefold()
                    if em in seen_em:
                        continue
                    seen_em.add(em)
                    uniq_rows.append(r)
                rows = uniq_rows
            elif only_unfinished:
                rows = [r for r in rows if r.get("has_material")]
                if mode == "sub2":
                    rows = [r for r in rows if not r.get("sub2_account_id")]
                else:
                    rows = [r for r in rows if not r.get("has_oauth")]
            else:
                rows = [r for r in rows if r.get("has_material")]
            target_ids = [r["id"] for r in rows]

        try:
            state = runner.start_batch(
                target_ids,
                mode=mode,
                concurrency=data.get("concurrency"),
                retry_limit=data.get("retry_limit"),
                append=bool(data.get("append", False)),
            )
        except (RuntimeError, ValueError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "batch": state})

    @app.post("/api/batch/stop")
    def api_batch_stop():
        return jsonify({"ok": True, "batch": runner.stop_batch()})

    @app.post("/api/export")
    def api_export():
        data = request.get_json(silent=True) or {}
        fmt = str(data.get("format") or "sub2api_json").strip().lower()
        ids = data.get("account_ids") if isinstance(data.get("account_ids"), list) else []
        only_unexported = bool(data.get("only_unexported", False))
        only_oauth = bool(data.get("only_oauth", False))
        mark_exported = bool(data.get("mark_exported", False))
        as_json = bool(data.get("as_json", False))
        status_filter = str(data.get("filter") or "all").strip().lower()
        note = str(data.get("note")).strip() if data.get("note") is not None else None
        try:
            limit = max(0, int(data.get("limit") or 0))
        except (TypeError, ValueError):
            limit = 0

        rows = store.list_accounts(status_filter=status_filter, include_secrets=True)
        if ids:
            want = {str(x) for x in ids}
            rows = [r for r in rows if r["id"] in want]
        if only_unexported:
            rows = [r for r in rows if int(r.get("export_count") or 0) == 0]
        if only_oauth:
            rows = [r for r in rows if r.get("access_token") or r.get("refresh_token")]

        if fmt == "csv":
            if limit > 0 and not ids:
                rows = rows[:limit]
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                ["email", "plan_type", "sub2_account_id", "sub2_health", "has_oauth", "expires_at", "export_count", "note", "status"]
            )
            for r in rows:
                writer.writerow(
                    [
                        r.get("email", ""),
                        r.get("plan_type", ""),
                        r.get("sub2_account_id", ""),
                        r.get("sub2_health", ""),
                        "yes" if r.get("has_oauth") else "no",
                        r.get("expires_at", ""),
                        r.get("export_count", 0),
                        r.get("note", ""),
                        r.get("status", ""),
                    ]
                )
            return Response(
                "\ufeff" + buf.getvalue(),
                mimetype="text/csv; charset=utf-8",
                headers={"Content-Disposition": "attachment; filename=codex-oauth-ledger.csv"},
            )

        if fmt in {"sub2api_json", "codex_auth_json"}:
            valid_rows = [r for r in rows if r.get("access_token") and r.get("refresh_token")] if fmt == "sub2api_json" else [r for r in rows if r.get("access_token")]
            if limit > 0 and not ids:
                valid_rows = valid_rows[:limit]
            exported_ids = [r["id"] for r in valid_rows]
            if mark_exported and exported_ids:
                store.mark_exported(exported_ids, note=note)
            if fmt == "sub2api_json":
                sub2_cfg = runner.sub2_config()
                payload_obj = build_sub2api_export_payload(
                    valid_rows,
                    concurrency=sub2_cfg.concurrency,
                    priority=sub2_cfg.priority,
                    proxy_key=sub2_cfg.proxy_key,
                    group_ids=sub2_cfg.group_ids,
                )
                fname = "sub2api-accounts.json"
            else:
                payload_obj = build_codex_auth_bundle(valid_rows)
                fname = "codex-auth-bundle.json"
            text = json.dumps(payload_obj, ensure_ascii=False, indent=2) + ("\n" if valid_rows else "")
            if not valid_rows:
                text = ""
            if as_json:
                return jsonify({"ok": True, "count": len(valid_rows), "text": text, "account_ids": exported_ids})
            return Response(
                text or ("[]\n" if fmt == "codex_auth_json" else "{}\n"),
                mimetype="application/json; charset=utf-8",
                headers={"Content-Disposition": f"attachment; filename={fname}"},
            )

        if fmt == "refresh_token":
            valid_rows = [r for r in rows if r.get("refresh_token")]
            selected_rows = valid_rows[:limit] if (limit > 0 and not ids) else valid_rows
            lines = [f"{r['email']}----{r['refresh_token']}" for r in selected_rows]
        elif fmt == "access_token":
            valid_rows = [r for r in rows if r.get("access_token")]
            selected_rows = valid_rows[:limit] if (limit > 0 and not ids) else valid_rows
            lines = [f"{r['email']}----{r['access_token']}" for r in selected_rows]
        elif fmt == "accounts_2fa_plan":
            valid_rows = [r for r in rows if r.get("email") and r.get("password") and r.get("totp_secret")]
            selected_rows = valid_rows[:limit] if (limit > 0 and not ids) else valid_rows
            lines = [f"{r['email']}----{r['password']}----{r['totp_secret']}----{str(r.get('plan_type') or 'unknown').lower()}" for r in selected_rows]
        elif fmt == "raw":
            valid_rows = [r for r in rows if r.get("raw_material") or (r.get("email") and r.get("password") and r.get("totp_secret"))]
            selected_rows = valid_rows[:limit] if (limit > 0 and not ids) else valid_rows
            lines = [str(r.get("raw_material") or f"{r['email']}----{r['password']}----{r['totp_secret']}") for r in selected_rows]
        else:
            valid_rows = [r for r in rows if r.get("email") and r.get("password") and r.get("totp_secret")]
            selected_rows = valid_rows[:limit] if (limit > 0 and not ids) else valid_rows
            lines = [f"{r['email']}----{r['password']}----{r['totp_secret']}" for r in selected_rows]

        exported_ids = [r["id"] for r in selected_rows]
        if mark_exported and exported_ids:
            store.mark_exported(exported_ids, note=note)
        text = "\n".join(lines) + ("\n" if lines else "")
        if as_json:
            return jsonify({"ok": True, "count": len(lines), "text": text, "account_ids": exported_ids})
        return Response(
            text,
            mimetype="text/plain; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=codex-{fmt}.txt"},
        )

    @app.get("/api/settings")
    def api_get_settings():
        sub2 = runner.sub2_config()
        patrol = runner.patrol_status()
        return jsonify(
            {
                "ok": True,
                "settings": {
                    "sub2_api_base": sub2.api_base,
                    "sub2_api_key_configured": bool(sub2.api_key),
                    "sub2_auth_header": sub2.auth_header,
                    "sub2_auth_prefix": sub2.auth_prefix,
                    "sub2_auth_url_path": sub2.auth_url_path,
                    "sub2_callback_path": sub2.callback_path,
                    "sub2_payload_mode": sub2.payload_mode,
                    "sub2_concurrency": sub2.concurrency,
                    "sub2_priority": sub2.priority,
                    "sub2_proxy_key": sub2.proxy_key,
                    "sub2_group_ids": ",".join(str(g) for g in sub2.group_ids),
                    "sub2_verify_after_heal": settings.get_bool("SUB2_VERIFY_AFTER_HEAL", True),
                    "sub2_pool_only": settings.get_bool("SUB2_POOL_ONLY", False),
                    "sub2_auto_patrol": patrol["enabled"],
                    "sub2_patrol_interval": patrol["interval_seconds"],
                    "browser_locale": settings.get("BROWSER_LOCALE", ""),
                    "fingerprint_ua": settings.get("FINGERPRINT_UA", ""),
                    "sentinel_sv": settings.get("SENTINEL_SV", DEFAULT_SENTINEL_SV),
                    "sentinel_max_pow_attempts": settings.get_int("SENTINEL_MAX_POW_ATTEMPTS", 500_000, minimum=1_000, maximum=5_000_000),
                    "max_concurrency": settings.get_int("MAX_CONCURRENCY", 5, minimum=1, maximum=20),
                    "default_retry_limit": settings.get_int("DEFAULT_RETRY_LIMIT", 2, minimum=0, maximum=5),
                    "request_timeout": settings.get_int("REQUEST_TIMEOUT", 30, minimum=10, maximum=180),
                    "proxy_pool": "\n".join(settings.proxy_pool()),
                    "api_token_configured": bool(settings.get("API_TOKEN", "").strip()),
                    "webui_password_configured": bool(settings.get("WEBUI_PASSWORD", "").strip()),
                },
            }
        )

    @app.post("/api/settings")
    def api_save_settings():
        data = request.get_json(silent=True) or {}
        updates: dict[str, str] = {}
        str_map = {
            "sub2_api_base": "SUB2API_API_BASE",
            "sub2_auth_header": "SUB2API_AUTH_HEADER",
            "sub2_auth_prefix": "SUB2API_AUTH_PREFIX",
            "sub2_auth_url_path": "SUB2_CODEX_AUTH_URL_PATH",
            "sub2_callback_path": "SUB2_CODEX_CALLBACK_PATH",
            "sub2_payload_mode": "SUB2_CALLBACK_PAYLOAD_MODE",
            "sub2_proxy_key": "SUB2API_PROXY_KEY",
            "fingerprint_ua": "FINGERPRINT_UA",
        }
        for key, env_key in str_map.items():
            if key in data:
                updates[env_key] = str(data.get(key) or "").strip()
        if "sub2_concurrency" in data:
            updates["SUB2_CONCURRENCY"] = str(max(1, min(20, int(data["sub2_concurrency"] or 3))))
        if "sub2_priority" in data:
            updates["SUB2_PRIORITY"] = str(max(0, min(1000, int(data.get("sub2_priority", 50) or 0))))
        if "sub2_group_ids" in data:
            updates["SUB2_GROUP_IDS"] = ",".join(str(g) for g in parse_group_ids(data.get("sub2_group_ids")))
        if "sub2_verify_after_heal" in data:
            updates["SUB2_VERIFY_AFTER_HEAL"] = "true" if data.get("sub2_verify_after_heal") else "false"
        if "sub2_pool_only" in data:
            pool_only = bool(data.get("sub2_pool_only"))
            updates["SUB2_POOL_ONLY"] = "true" if pool_only else "false"
            if pool_only:
                store.prune_non_sub2_accounts()
        if "sub2_auto_patrol" in data or "sub2_patrol_interval" in data:
            runner.configure_patrol(
                enabled=bool(data["sub2_auto_patrol"]) if "sub2_auto_patrol" in data else None,
                interval_seconds=int(data["sub2_patrol_interval"]) if "sub2_patrol_interval" in data else None,
            )
        if str(data.get("sub2_api_key") or "").strip():
            updates["SUB2API_API_KEY"] = str(data["sub2_api_key"]).strip()
        if "browser_locale" in data:
            loc = str(data.get("browser_locale") or "").strip().lower()
            updates["BROWSER_LOCALE"] = loc if loc.isalpha() and len(loc) <= 8 else ""
        if "sentinel_sv" in data:
            sv = str(data.get("sentinel_sv") or "").strip()
            updates["SENTINEL_SV"] = sv if sv.isalnum() else DEFAULT_SENTINEL_SV
        if "sentinel_max_pow_attempts" in data:
            updates["SENTINEL_MAX_POW_ATTEMPTS"] = str(max(1_000, min(5_000_000, int(data["sentinel_max_pow_attempts"] or 500_000))))
        if "max_concurrency" in data:
            updates["MAX_CONCURRENCY"] = str(max(1, min(20, int(data["max_concurrency"] or 5))))
        if "default_retry_limit" in data:
            updates["DEFAULT_RETRY_LIMIT"] = str(max(0, min(5, int(data["default_retry_limit"] or 2))))
        if "request_timeout" in data:
            updates["REQUEST_TIMEOUT"] = str(max(10, min(180, int(data["request_timeout"] or 30))))
        if "proxy_pool" in data:
            updates["PROXY_POOL"] = json.dumps(parse_proxy_pool(data.get("proxy_pool")), ensure_ascii=False)
        if str(data.get("api_token") or "").strip():
            updates["API_TOKEN"] = str(data["api_token"]).strip()
        if str(data.get("webui_password") or "").strip():
            updates["WEBUI_PASSWORD"] = str(data["webui_password"]).strip()
        if updates:
            settings.update_env(updates)
        return jsonify({"ok": True, "proxy_count": len(settings.proxy_pool())})

    @app.post("/api/sub2api/test")
    def api_sub2api_test():
        client = runner.make_sub2_client()
        try:
            pool_res = client.probe_pool_access()
            return jsonify(
                {
                    "ok": True,
                    "message": f"Sub2API 管理接口连通正常（当前号池 OpenAI OAuth 账号共 {pool_res['pool_total']} 个）",
                    "pool_total": pool_res["pool_total"],
                }
            )
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 502

    @app.post("/api/proxies/probe")
    def api_probe_proxies():
        from concurrent.futures import ThreadPoolExecutor
        from curl_cffi import requests as cffi_requests
        from .fingerprint import IMPERSONATE

        pool = settings.proxy_pool()
        if not pool:
            return jsonify({"ok": True, "results": [], "healthy": 0, "total": 0})

        def _probe_one(proxy: str) -> dict[str, Any]:
            t0 = time.monotonic()
            try:
                resp = cffi_requests.get(
                    "https://auth.openai.com/oauth/authorize",
                    proxies={"http": proxy, "https": proxy},
                    impersonate=IMPERSONATE,
                    timeout=10,
                    allow_redirects=False,
                )
                ms = int((time.monotonic() - t0) * 1000)
                cf_mit = str(resp.headers.get("cf-mitigated") or "").lower()
                if resp.status_code in {200, 302, 400} and cf_mit != "challenge":
                    runner.proxy_router.record_success(proxy, latency_ms=ms)
                    return {"proxy": proxy, "ok": True, "status": resp.status_code, "latency_ms": ms, "reason": ""}
                reason = f"HTTP {resp.status_code} ({cf_mit or 'CF/拦截'})"
                runner.proxy_router.record_failure(proxy, reason=reason, cooldown_seconds=180)
                return {"proxy": proxy, "ok": False, "status": resp.status_code, "latency_ms": ms, "reason": reason}
            except Exception as exc:
                ms = int((time.monotonic() - t0) * 1000)
                reason = f"{type(exc).__name__}: {str(exc)[:80]}"
                runner.proxy_router.record_failure(proxy, reason=reason, cooldown_seconds=180)
                return {"proxy": proxy, "ok": False, "status": 0, "latency_ms": ms, "reason": reason}

        with ThreadPoolExecutor(max_workers=min(10, len(pool))) as tp:
            results = list(tp.map(_probe_one, pool))
        healthy = sum(1 for r in results if r["ok"])
        store._bump()
        return jsonify({"ok": True, "results": results, "healthy": healthy, "total": len(results)})

    @app.get("/api/proxy-chain")
    def api_get_proxy_chain():
        return jsonify({"ok": True, "chain": chain.status()})

    @app.post("/api/proxy-chain")
    def api_save_proxy_chain():
        data = request.get_json(silent=True) or {}
        try:
            st = chain.configure(
                enabled=bool(data.get("enabled", True)),
                first_hop=str(data.get("first_hop") or ""),
                base_port=data.get("base_port", 31300),
                upstreams=data.get("upstreams", ""),
            )
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if st.get("running") and bool(data.get("apply_to_pool", True)) and st.get("local_proxies"):
            settings.update_env({"PROXY_POOL": json.dumps(st["local_proxies"], ensure_ascii=False)})
        return jsonify({"ok": True, "chain": st})

    # ---------------- Programmatic REST API (/api/v1/*) ----------------

    @app.post("/api/v1/oauth")
    def api_v1_oauth():
        data = request.get_json(silent=True) or {}
        mode = str(data.get("mode") or "heal_sub2").strip().lower()
        if mode not in {"local", "sub2", "heal_sub2"}:
            return jsonify({"ok": False, "error": "mode 必须为 local / sub2 / heal_sub2"}), 400
        email = str(data.get("email") or "").strip()
        password = str(data.get("password") or "").strip()
        totp_secret = str(data.get("totp_secret") or data.get("totp") or "").strip()
        line = str(data.get("line") or "").strip()
        if line and not (email and password and totp_secret):
            try:
                parsed = parse_account_line(line)
            except ValueError as exc:
                return jsonify({"ok": False, "error": str(exc)}), 400
            if not parsed:
                return jsonify({"ok": False, "error": "line 格式应为 email----password----2fa"}), 400
            email, password, totp_secret = parsed
        if not (email and password and totp_secret):
            return jsonify({"ok": False, "error": "缺少 email / password / totp_secret"}), 400
        try:
            acc = store.upsert_single(email, password, totp_secret)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        retry_limit = max(0, min(3, int(data.get("retry_limit", 1))))
        res = runner.run_one_sync(acc["id"], mode=mode, retry_limit=retry_limit)
        out = res.get("account") or {}
        if not res.get("ok"):
            return jsonify({"ok": False, "email": email, "error": out.get("message") or "OAuth 执行失败"}), 502
        return jsonify(
            {
                "ok": True,
                "mode": mode,
                "email": out["email"],
                "plan_type": out.get("plan_type", ""),
                "account_id": out.get("chatgpt_account_id", ""),
                "expires_at": out.get("expires_at", ""),
                "access_token": out.get("access_token", ""),
                "refresh_token": out.get("refresh_token", ""),
                "id_token": out.get("id_token", ""),
                "sub2_account_id": out.get("sub2_account_id", ""),
                "sub2_health": out.get("sub2_health", ""),
                "sub2_message": out.get("sub2_message", ""),
            }
        )

    @app.post("/api/v1/refresh")
    def api_v1_refresh():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email") or "").strip()
        if not email:
            return jsonify({"ok": False, "error": "缺少 email"}), 400
        acc = store.get_by_email(email, include_secrets=True)
        if not acc:
            return jsonify({"ok": False, "error": "账号不存在"}), 404
        if not acc.get("refresh_token"):
            return jsonify({"ok": False, "error": "该账号尚未保存 refresh_token"}), 400
        res = runner.run_one_sync(acc["id"], mode="refresh", retry_limit=1)
        out = res.get("account") or {}
        if not res.get("ok"):
            return jsonify({"ok": False, "email": email, "error": out.get("message") or "刷新 Token 失败"}), 502
        return jsonify(
            {
                "ok": True,
                "email": out["email"],
                "plan_type": out.get("plan_type", ""),
                "expires_at": out.get("expires_at", ""),
                "access_token": out.get("access_token", ""),
                "refresh_token": out.get("refresh_token", ""),
                "id_token": out.get("id_token", ""),
            }
        )

    @app.get("/api/v1/token/<email>")
    def api_v1_get_token(email: str):
        acc = store.get_by_email(email, include_secrets=True)
        if not acc or not (acc.get("access_token") or acc.get("refresh_token")):
            return jsonify({"ok": False, "error": "未找到该账号的已保存 Codex OAuth 凭证"}), 404
        return jsonify(
            {
                "ok": True,
                "email": acc["email"],
                "plan_type": acc.get("plan_type", ""),
                "account_id": acc.get("chatgpt_account_id", ""),
                "expires_at": acc.get("expires_at", ""),
                "last_refresh": acc.get("last_refresh", ""),
                "access_token": acc.get("access_token", ""),
                "refresh_token": acc.get("refresh_token", ""),
                "id_token": acc.get("id_token", ""),
            }
        )

    return app
