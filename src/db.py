"""SQLite (WAL) store for accounts, Sub2API pool health sync, OAuth tokens, exports, and logs."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .oauth_protocol import CodexOAuthResult
from .totp import normalize_totp_secret


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def account_id_for_email(email: str) -> str:
    return hashlib.sha256(email.strip().casefold().encode("utf-8")).hexdigest()[:24]


def account_id_for_sub2(sub2_id: str) -> str:
    return hashlib.sha256(f"sub2:{str(sub2_id).strip()}".encode("utf-8")).hexdigest()[:24]


def _is_ignorable_import_line(line: str) -> bool:
    s = line.strip()
    if not s or s.startswith("#"):
        return True
    if (s.startswith("===") and s.endswith("===")) or (s.startswith("---") and s.endswith("---")):
        return True
    return any(s.startswith(prefix) for prefix in ("登录教程", "使用说明", "卡密内容", "注意事项", "发货内容"))


def parse_account_line_full(raw: str) -> tuple[str, str, str, str, str] | None:
    """Parse 3-part or 4-part account lines: email----password----totp[----extra_url]."""
    line = str(raw or "").strip()
    if _is_ignorable_import_line(line):
        return None
    for sep in ("----", "====", "|"):
        if sep not in line:
            continue
        parts = line.split(sep)
        if len(parts) < 3:
            continue
        email = parts[0].strip()
        if "@" not in email or " " in email:
            continue
        extra_url = ""
        last_part = parts[-1].strip()
        if len(parts) >= 4 and last_part.lower().startswith(("http://", "https://")):
            extra_url = last_part
            totp_raw = parts[-2].strip()
            password = sep.join(parts[1:-2]).strip()
        else:
            totp_raw = last_part
            password = sep.join(parts[1:-1]).strip()
        if password and totp_raw:
            totp = normalize_totp_secret(totp_raw)
            return email, password, totp, extra_url, line
    return None


def parse_account_line(raw: str) -> tuple[str, str, str] | None:
    parsed = parse_account_line_full(raw)
    return (parsed[0], parsed[1], parsed[2]) if parsed is not None else None


class AccountDB:
    """Thread-safe WAL-mode SQLite store for Sub2API Pool Healer."""

    _SQL_HAS_MATERIAL = "(password != '' AND totp_secret != '')"
    _SQL_HAS_OAUTH = "(access_token != '' OR refresh_token != '')"
    _SQL_HAS_SUB2 = "sub2_account_id != ''"
    _SQL_IS_PLUS = "LOWER(plan_type) LIKE '%plus%'"
    _SQL_IS_FREE = "(LOWER(TRIM(plan_type)) = 'free' OR (TRIM(plan_type) = '' AND (access_token != '' OR refresh_token != '')))"
    _SQL_IS_UNEXPORTED = "COALESCE(export_count, 0) = 0"

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self._local = threading.local()
        self._init_lock = threading.RLock()
        self._initialized = False
        self._version = 0
        self._change_cond = threading.Condition()
        self._acct_lock_guard = threading.Lock()
        self._acct_locks: dict[str, tuple[int, int]] = {}

    @contextmanager
    def try_lock_account(self, account_id: str) -> Iterator[bool]:
        aid = str(account_id or "").strip()
        if not aid:
            yield True
            return
        tid = threading.get_ident()
        acquired = False
        with self._acct_lock_guard:
            holder = self._acct_locks.get(aid)
            if holder is None:
                self._acct_locks[aid] = (tid, 1)
                acquired = True
            elif holder[0] == tid:
                self._acct_locks[aid] = (tid, holder[1] + 1)
                acquired = True
        if not acquired:
            yield False
            return
        try:
            yield True
        finally:
            with self._acct_lock_guard:
                cur = self._acct_locks.get(aid)
                if cur and cur[0] == tid:
                    if cur[1] <= 1:
                        self._acct_locks.pop(aid, None)
                    else:
                        self._acct_locks[aid] = (tid, cur[1] - 1)

    @property
    def version(self) -> int:
        return self._version

    def _bump(self) -> None:
        with self._change_cond:
            self._version += 1
            self._change_cond.notify_all()

    def wait_for_change(self, seen_version: int, *, timeout: float = 15.0) -> int:
        with self._change_cond:
            if self._version != seen_version:
                return self._version
            self._change_cond.wait(timeout=max(0.1, float(timeout)))
            return self._version

    def recover_interrupted_state(self) -> dict[str, int]:
        conn = self._connect()
        now = utc_now()
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                """
                UPDATE accounts
                   SET status = CASE WHEN (access_token != '' OR sub2_last_healed_at != '') THEN 'success' ELSE 'failed' END,
                       stage = CASE WHEN (access_token != '' OR sub2_last_healed_at != '') THEN '已完成' ELSE '服务已重启' END,
                       message = CASE WHEN (access_token != '' OR sub2_last_healed_at != '') THEN message ELSE '服务重启中断了上一次任务' END,
                       updated_at = ?
                 WHERE status IN ('queued', 'running', 'retry_wait')
                """,
                (now,),
            )
            conn.execute("COMMIT")
            recovered = {"accounts": cur.rowcount}
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if recovered["accounts"]:
            self._bump()
        return recovered

    def _connect(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        self._local.conn = conn
        if not self._initialized:
            with self._init_lock:
                if not self._initialized:
                    self._init_schema(conn)
                    self._initialized = True
        return conn

    def _init_schema(self, conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL,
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
                sub2_name TEXT NOT NULL DEFAULT '',
                sub2_message TEXT NOT NULL DEFAULT '',
                sub2_status TEXT NOT NULL DEFAULT '',
                sub2_health TEXT NOT NULL DEFAULT '',
                sub2_schedulable INTEGER NOT NULL DEFAULT 1,
                sub2_error TEXT NOT NULL DEFAULT '',
                sub2_synced_at TEXT NOT NULL DEFAULT '',
                sub2_last_healed_at TEXT NOT NULL DEFAULT '',
                raw_material TEXT NOT NULL DEFAULT '',
                extra_url TEXT NOT NULL DEFAULT '',
                exported_at TEXT NOT NULL DEFAULT '',
                export_count INTEGER NOT NULL DEFAULT 0,
                note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS account_materials (
                email TEXT PRIMARY KEY,
                password TEXT NOT NULL DEFAULT '',
                totp_secret TEXT NOT NULL DEFAULT '',
                raw_material TEXT NOT NULL DEFAULT '',
                extra_url TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS account_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL,
                level TEXT NOT NULL DEFAULT 'INFO',
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_logs_account ON account_logs(account_id, id DESC);
            """
        )
        existing_cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(accounts)").fetchall()
        }
        migrations = {
            "sub2_name": "TEXT NOT NULL DEFAULT ''",
            "sub2_status": "TEXT NOT NULL DEFAULT ''",
            "sub2_health": "TEXT NOT NULL DEFAULT ''",
            "sub2_schedulable": "INTEGER NOT NULL DEFAULT 1",
            "sub2_error": "TEXT NOT NULL DEFAULT ''",
            "sub2_synced_at": "TEXT NOT NULL DEFAULT ''",
            "sub2_last_healed_at": "TEXT NOT NULL DEFAULT ''",
        }
        for col, ddl in migrations.items():
            if col not in existing_cols:
                conn.execute(f"ALTER TABLE accounts ADD COLUMN {col} {ddl}")

        # Drop legacy UNIQUE constraint on accounts.email so multiple Sub2 workspaces with the same email coexist 1-to-1
        ddl_row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='accounts'").fetchone()
        ddl_sql = str(ddl_row["sql"] or "") if ddl_row else ""
        if "email TEXT NOT NULL UNIQUE" in ddl_sql:
            cols_ordered = [
                "id", "email", "password", "totp_secret", "status", "stage", "message", "error_code",
                "access_token", "refresh_token", "id_token", "token_json", "expires_at", "last_refresh",
                "plan_type", "chatgpt_account_id", "sub2_pushed_at", "sub2_account_id", "sub2_name",
                "sub2_message", "sub2_status", "sub2_health", "sub2_schedulable", "sub2_error",
                "sub2_synced_at", "sub2_last_healed_at", "raw_material", "extra_url",
                "exported_at", "export_count", "note", "created_at", "updated_at",
            ]
            col_csv = ", ".join(cols_ordered)
            conn.executescript(
                f"""
                BEGIN IMMEDIATE;
                CREATE TABLE accounts_v2 (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL,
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
                    sub2_name TEXT NOT NULL DEFAULT '',
                    sub2_message TEXT NOT NULL DEFAULT '',
                    sub2_status TEXT NOT NULL DEFAULT '',
                    sub2_health TEXT NOT NULL DEFAULT '',
                    sub2_schedulable INTEGER NOT NULL DEFAULT 1,
                    sub2_error TEXT NOT NULL DEFAULT '',
                    sub2_synced_at TEXT NOT NULL DEFAULT '',
                    sub2_last_healed_at TEXT NOT NULL DEFAULT '',
                    raw_material TEXT NOT NULL DEFAULT '',
                    extra_url TEXT NOT NULL DEFAULT '',
                    exported_at TEXT NOT NULL DEFAULT '',
                    export_count INTEGER NOT NULL DEFAULT 0,
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                INSERT INTO accounts_v2 ({col_csv}) SELECT {col_csv} FROM accounts;
                DROP TABLE accounts;
                ALTER TABLE accounts_v2 RENAME TO accounts;
                COMMIT;
                """
            )

        conn.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_accounts_email ON accounts(LOWER(email));
            CREATE INDEX IF NOT EXISTS idx_accounts_status ON accounts(status);
            CREATE INDEX IF NOT EXISTS idx_accounts_sub2_health ON accounts(sub2_health);
            CREATE INDEX IF NOT EXISTS idx_accounts_updated ON accounts(updated_at DESC);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_sub2_id ON accounts(sub2_account_id) WHERE sub2_account_id != '';
            INSERT OR IGNORE INTO account_materials (email, password, totp_secret, raw_material, extra_url, updated_at)
            SELECT LOWER(TRIM(email)), password, totp_secret, raw_material, extra_url, updated_at
              FROM accounts
             WHERE password != '' AND totp_secret != '';
            """
        )
        conn.commit()

    def import_text(self, text: str, *, pool_only: bool = False) -> dict[str, Any]:
        parsed: list[tuple[str, str, str, str, str]] = []
        invalid_lines: list[int] = []
        for lineno, raw in enumerate(str(text or "").splitlines(), start=1):
            stripped = raw.strip()
            if _is_ignorable_import_line(stripped):
                continue
            try:
                item = parse_account_line_full(stripped)
            except ValueError:
                item = None
            if item is None:
                if len(invalid_lines) < 30:
                    invalid_lines.append(lineno)
            else:
                parsed.append(item)

        inserted = 0
        updated = 0
        cached_only = 0
        imported_ids: list[str] = []
        now = utc_now()
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            for email, password, totp_secret, extra_url, raw_line in parsed:
                norm_email = email.strip().casefold()
                conn.execute(
                    """
                    INSERT INTO account_materials (email, password, totp_secret, raw_material, extra_url, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(email) DO UPDATE SET
                        password = excluded.password,
                        totp_secret = excluded.totp_secret,
                        raw_material = excluded.raw_material,
                        extra_url = CASE WHEN excluded.extra_url != '' THEN excluded.extra_url ELSE account_materials.extra_url END,
                        updated_at = excluded.updated_at
                    """,
                    (norm_email, password, totp_secret, raw_line, extra_url, now),
                )
                existing_rows = conn.execute(
                    "SELECT id FROM accounts WHERE LOWER(email) = ?",
                    (norm_email,),
                ).fetchall()
                if existing_rows:
                    conn.execute(
                        """
                        UPDATE accounts
                           SET email = ?, password = ?, totp_secret = ?, raw_material = ?,
                               extra_url = CASE WHEN ? != '' THEN ? ELSE extra_url END,
                               updated_at = ?
                         WHERE LOWER(email) = ?
                        """,
                        (email, password, totp_secret, raw_line, extra_url, extra_url, now, norm_email),
                    )
                    for r in existing_rows:
                        imported_ids.append(str(r["id"]))
                    updated += len(existing_rows)
                elif pool_only:
                    cached_only += 1
                else:
                    aid = account_id_for_email(email)
                    imported_ids.append(aid)
                    conn.execute(
                        """
                        INSERT INTO accounts
                            (id, email, password, totp_secret, raw_material, extra_url, status, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                        """,
                        (aid, email, password, totp_secret, raw_line, extra_url, now, now),
                    )
                    inserted += 1
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if inserted or updated:
            self._bump()
        return {
            "parsed": len(parsed),
            "inserted": inserted,
            "updated": updated,
            "cached_only": cached_only,
            "imported_ids": list(dict.fromkeys(imported_ids)),
            "invalid": len(invalid_lines),
            "invalid_lines": invalid_lines,
        }

    def upsert_single(self, email: str, password: str, totp_secret: str) -> dict[str, Any]:
        normalized_totp = normalize_totp_secret(totp_secret)
        aid = account_id_for_email(email)
        now = utc_now()
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            existing = conn.execute("SELECT id FROM accounts WHERE id = ?", (aid,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE accounts
                       SET email = ?, password = ?, totp_secret = ?,
                           raw_material = CASE WHEN raw_material = '' THEN ? ELSE raw_material END,
                           updated_at = ?
                     WHERE id = ?
                    """,
                    (email.strip(), password, normalized_totp, f"{email.strip()}----{password}----{normalized_totp}", now, aid),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO accounts (id, email, password, totp_secret, raw_material, status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
                    """,
                    (aid, email.strip(), password, normalized_totp, f"{email.strip()}----{password}----{normalized_totp}", now, now),
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()
        return self.get_account(aid, include_secrets=True)  # type: ignore[return-value]

    def sync_sub2_pool(
        self,
        remote_accounts: list[dict[str, Any]],
        *,
        create_missing_shells: bool = True,
        prune_non_sub2: bool = False,
    ) -> dict[str, int]:
        """Match and persist Sub2API pool states 1-to-1 by sub2_account_id into local accounts table."""
        conn = self._connect()
        now = utc_now()
        matched = 0
        created_shells = 0
        needs_relogin = 0
        missing_material = 0
        pruned = 0
        seen_sub2_ids: list[str] = []

        conn.execute("BEGIN IMMEDIATE")
        try:
            # Preserve all local materials before updating/pruning
            conn.execute(
                """
                INSERT INTO account_materials (email, password, totp_secret, raw_material, extra_url, updated_at)
                SELECT LOWER(TRIM(email)), password, totp_secret, raw_material, extra_url, updated_at
                  FROM accounts
                 WHERE password != '' AND totp_secret != ''
                ON CONFLICT(email) DO UPDATE SET
                    password = excluded.password,
                    totp_secret = excluded.totp_secret,
                    raw_material = CASE WHEN excluded.raw_material != '' THEN excluded.raw_material ELSE account_materials.raw_material END,
                    extra_url = CASE WHEN excluded.extra_url != '' THEN excluded.extra_url ELSE account_materials.extra_url END,
                    updated_at = excluded.updated_at
                WHERE excluded.updated_at >= account_materials.updated_at
                """
            )
            mat_rows = conn.execute("SELECT email, password, totp_secret, raw_material, extra_url FROM account_materials").fetchall()
            mat_map = {str(r["email"]): dict(r) for r in mat_rows}

            for item in remote_accounts:
                sid = str(item.get("sub2_account_id") or "").strip()
                if not sid:
                    continue
                seen_sub2_ids.append(sid)
                rem_email = str(item.get("email") or "").strip().lower()
                rem_name = str(item.get("name") or "").strip()
                rem_org = str(item.get("chatgpt_account_id") or "").strip()
                rem_plan = str(item.get("plan_type") or "").strip().lower()
                rem_status = str(item.get("sub2_status") or "active").strip().lower()
                rem_health = str(item.get("sub2_health") or "healthy").strip().lower()
                rem_sched = 1 if item.get("sub2_schedulable", True) else 0
                rem_err = str(item.get("sub2_error") or "")[:480]

                if rem_health == "needs_relogin":
                    needs_relogin += 1

                cached_mat = mat_map.get(rem_email, {})
                row = conn.execute("SELECT id, password, totp_secret, raw_material, extra_url FROM accounts WHERE sub2_account_id = ?", (sid,)).fetchone()
                if row is None and rem_email:
                    # Only claim an unattached local row (sub2_account_id = '') so another workspace's row is never overwritten
                    row = conn.execute(
                        "SELECT id, password, totp_secret, raw_material, extra_url FROM accounts WHERE sub2_account_id = '' AND LOWER(email) = ?",
                        (rem_email,),
                    ).fetchone()

                if row is not None:
                    matched += 1
                    pw = str(row["password"] or "") or str(cached_mat.get("password") or "")
                    sec = str(row["totp_secret"] or "") or str(cached_mat.get("totp_secret") or "")
                    raw_mat = str(row["raw_material"] or "") or str(cached_mat.get("raw_material") or "")
                    ex_url = str(row["extra_url"] or "") or str(cached_mat.get("extra_url") or "")
                    if not (pw and sec):
                        missing_material += 1
                    conn.execute(
                        """
                        UPDATE accounts
                           SET email = CASE WHEN ? != '' THEN ? ELSE email END,
                               password = ?,
                               totp_secret = ?,
                               raw_material = ?,
                               extra_url = ?,
                               sub2_account_id = ?,
                               sub2_name = ?,
                               sub2_pushed_at = CASE WHEN sub2_pushed_at = '' THEN ? ELSE sub2_pushed_at END,
                               sub2_status = ?,
                               sub2_health = ?,
                               sub2_schedulable = ?,
                               sub2_error = ?,
                               sub2_synced_at = ?,
                               plan_type = CASE WHEN plan_type = '' AND ? != '' THEN ? ELSE plan_type END,
                               chatgpt_account_id = CASE WHEN ? != '' THEN ? ELSE chatgpt_account_id END,
                               updated_at = ?
                         WHERE id = ?
                        """,
                        (
                            rem_email, rem_email,
                            pw, sec, raw_mat, ex_url,
                            sid, rem_name, now,
                            rem_status, rem_health, rem_sched, rem_err, now,
                            rem_plan, rem_plan,
                            rem_org, rem_org,
                            now, row["id"],
                        ),
                    )
                elif create_missing_shells:
                    shell_email = rem_email or f"sub2_{sid}@remote.local"
                    aid = account_id_for_sub2(sid)
                    pw = str(cached_mat.get("password") or "")
                    sec = str(cached_mat.get("totp_secret") or "")
                    raw_mat = str(cached_mat.get("raw_material") or "")
                    ex_url = str(cached_mat.get("extra_url") or "")
                    has_mat = bool(pw and sec)
                    if has_mat:
                        matched += 1
                    else:
                        missing_material += 1
                    created_shells += 1
                    conn.execute(
                        """
                        INSERT INTO accounts (
                            id, email, password, totp_secret, raw_material, extra_url,
                            status, stage, message,
                            plan_type, chatgpt_account_id, sub2_pushed_at, sub2_account_id, sub2_name,
                            sub2_status, sub2_health, sub2_schedulable, sub2_error, sub2_synced_at,
                            created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            aid,
                            shell_email,
                            pw, sec, raw_mat, ex_url,
                            "已匹配2FA" if has_mat else "仅Sub2记录",
                            rem_err or (f"来自 Sub2API #{sid}" + (f" ({rem_name})" if rem_name and rem_name != shell_email else "")),
                            rem_plan,
                            rem_org,
                            now,
                            sid,
                            rem_name,
                            rem_status,
                            rem_health,
                            rem_sched,
                            rem_err,
                            now,
                            now,
                            now,
                        ),
                    )

            if prune_non_sub2:
                if seen_sub2_ids:
                    placeholders = ",".join("?" for _ in seen_sub2_ids)
                    cur = conn.execute(
                        f"DELETE FROM accounts WHERE sub2_account_id = '' OR sub2_account_id NOT IN ({placeholders})",
                        seen_sub2_ids,
                    )
                else:
                    cur = conn.execute("DELETE FROM accounts")
                pruned = int(cur.rowcount or 0)
                conn.execute("DELETE FROM account_logs WHERE account_id NOT IN (SELECT id FROM accounts)")
            elif seen_sub2_ids:
                placeholders = ",".join("?" for _ in seen_sub2_ids)
                conn.execute(
                    f"""
                    UPDATE accounts
                       SET sub2_status = '', sub2_health = '', sub2_error = '', sub2_synced_at = ?
                     WHERE sub2_account_id != '' AND sub2_account_id NOT IN ({placeholders})
                    """,
                    [now, *seen_sub2_ids],
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()
        return {
            "remote_total": len(seen_sub2_ids),
            "matched": matched,
            "created_shells": created_shells,
            "needs_relogin": needs_relogin,
            "missing_material": missing_material,
            "pruned": pruned,
        }

    def prune_non_sub2_accounts(self) -> int:
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                INSERT INTO account_materials (email, password, totp_secret, raw_material, extra_url, updated_at)
                SELECT LOWER(TRIM(email)), password, totp_secret, raw_material, extra_url, updated_at
                  FROM accounts
                 WHERE password != '' AND totp_secret != ''
                ON CONFLICT(email) DO UPDATE SET
                    password = excluded.password,
                    totp_secret = excluded.totp_secret,
                    raw_material = CASE WHEN excluded.raw_material != '' THEN excluded.raw_material ELSE account_materials.raw_material END,
                    extra_url = CASE WHEN excluded.extra_url != '' THEN excluded.extra_url ELSE account_materials.extra_url END,
                    updated_at = excluded.updated_at
                WHERE excluded.updated_at >= account_materials.updated_at
                """
            )
            cur = conn.execute("DELETE FROM accounts WHERE sub2_account_id = ''")
            conn.execute("DELETE FROM account_logs WHERE account_id NOT IN (SELECT id FROM accounts)")
            conn.execute("COMMIT")
            deleted = int(cur.rowcount or 0)
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if deleted:
            self._bump()
        return deleted

    def upsert_onboarded_workspace_account(
        self,
        *,
        seed_account_id: str,
        email: str,
        password: str,
        totp_secret: str,
        raw_material: str,
        extra_url: str,
        oauth_res: CodexOAuthResult,
        sub2_account_id: str = "",
        sub2_name: str = "",
        message: str = "已枚举空间并入池 Sub2API",
        verified_ok: bool | None = None,
    ) -> str:
        """Upsert a 1-to-1 (email, workspace_id) row after multi-workspace onboarding."""
        norm_email = str(email or oauth_res.email or "").strip().casefold()
        wid = str(oauth_res.account_id or "").strip()
        s2_id = str(sub2_account_id or "").strip()
        now = utc_now()
        serialized = json.dumps(
            {
                "type": "codex",
                "email": norm_email,
                "account_id": wid,
                "plan_type": oauth_res.plan_type,
                "access_token": oauth_res.access_token,
                "refresh_token": oauth_res.refresh_token,
                "id_token": oauth_res.id_token,
                "expired": oauth_res.expires_at,
                "last_refresh": oauth_res.last_refresh,
            },
            ensure_ascii=False,
        )
        health = "healthy" if verified_ok is not False else "error"
        sub2_err = "" if verified_ok is not False else message[:480]

        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            target_id = ""
            if s2_id:
                r = conn.execute("SELECT id FROM accounts WHERE sub2_account_id = ?", (s2_id,)).fetchone()
                if r:
                    target_id = str(r["id"])
            if not target_id and wid:
                r = conn.execute(
                    "SELECT id FROM accounts WHERE LOWER(email) = ? AND chatgpt_account_id = ?",
                    (norm_email, wid),
                ).fetchone()
                if r:
                    target_id = str(r["id"])
            if not target_id and seed_account_id:
                r = conn.execute(
                    "SELECT id, chatgpt_account_id, sub2_account_id FROM accounts WHERE id = ?",
                    (str(seed_account_id),),
                ).fetchone()
                if r and (
                    (not str(r["chatgpt_account_id"] or "").strip() and not str(r["sub2_account_id"] or "").strip())
                    or (wid and str(r["chatgpt_account_id"] or "").strip() == wid)
                ):
                    target_id = str(r["id"])

            if target_id:
                conn.execute(
                    """
                    UPDATE accounts
                       SET email = ?,
                           password = CASE WHEN ? != '' THEN ? ELSE password END,
                           totp_secret = CASE WHEN ? != '' THEN ? ELSE totp_secret END,
                           raw_material = CASE WHEN ? != '' THEN ? ELSE raw_material END,
                           extra_url = CASE WHEN ? != '' THEN ? ELSE extra_url END,
                           access_token = ?,
                           refresh_token = CASE WHEN ? != '' THEN ? ELSE refresh_token END,
                           id_token = CASE WHEN ? != '' THEN ? ELSE id_token END,
                           token_json = ?,
                           expires_at = ?,
                           last_refresh = ?,
                           plan_type = CASE WHEN ? != '' THEN ? ELSE plan_type END,
                           chatgpt_account_id = CASE WHEN ? != '' THEN ? ELSE chatgpt_account_id END,
                           sub2_account_id = CASE WHEN ? != '' THEN ? ELSE sub2_account_id END,
                           sub2_name = CASE WHEN ? != '' THEN ? ELSE sub2_name END,
                           sub2_pushed_at = CASE WHEN ? != '' THEN ? ELSE sub2_pushed_at END,
                           sub2_status = CASE WHEN ? != '' THEN 'active' ELSE sub2_status END,
                           sub2_health = CASE WHEN ? != '' THEN ? ELSE sub2_health END,
                           sub2_schedulable = CASE WHEN ? != '' THEN 1 ELSE sub2_schedulable END,
                           sub2_error = ?,
                           sub2_message = ?,
                           sub2_synced_at = CASE WHEN ? != '' THEN ? ELSE sub2_synced_at END,
                           status = 'success',
                           stage = CASE WHEN ? != '' THEN '已枚举入池 Sub2' ELSE '已拿多空间 OAuth' END,
                           message = ?,
                           error_code = '',
                           updated_at = ?
                     WHERE id = ?
                    """,
                    (
                        email or norm_email,
                        password, password,
                        totp_secret, totp_secret,
                        raw_material, raw_material,
                        extra_url, extra_url,
                        oauth_res.access_token,
                        oauth_res.refresh_token, oauth_res.refresh_token,
                        oauth_res.id_token, oauth_res.id_token,
                        serialized,
                        oauth_res.expires_at,
                        oauth_res.last_refresh,
                        oauth_res.plan_type, oauth_res.plan_type,
                        wid, wid,
                        s2_id, s2_id,
                        sub2_name, sub2_name,
                        s2_id, now,
                        s2_id,
                        s2_id, health,
                        s2_id,
                        sub2_err,
                        message[:500],
                        s2_id, now,
                        s2_id,
                        message[:500],
                        now,
                        target_id,
                    ),
                )
            else:
                target_id = f"sub2_{s2_id}" if s2_id else account_id_for_email(f"{norm_email}:{wid or now}")
                conn.execute(
                    """
                    INSERT INTO accounts (
                        id, email, password, totp_secret, raw_material, extra_url,
                        status, stage, message, error_code,
                        access_token, refresh_token, id_token, token_json,
                        expires_at, last_refresh, plan_type, chatgpt_account_id,
                        sub2_account_id, sub2_name, sub2_pushed_at, sub2_status,
                        sub2_health, sub2_schedulable, sub2_error, sub2_message,
                        sub2_synced_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'success', ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                    """,
                    (
                        target_id,
                        email or norm_email,
                        password,
                        totp_secret,
                        raw_material,
                        extra_url,
                        "已枚举入池 Sub2" if s2_id else "已拿多空间 OAuth",
                        message[:500],
                        oauth_res.access_token,
                        oauth_res.refresh_token,
                        oauth_res.id_token,
                        serialized,
                        oauth_res.expires_at,
                        oauth_res.last_refresh,
                        oauth_res.plan_type,
                        wid,
                        s2_id,
                        sub2_name,
                        now if s2_id else "",
                        "active" if s2_id else "",
                        health if s2_id else "",
                        sub2_err,
                        message[:500],
                        now if s2_id else "",
                        now,
                        now,
                    ),
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()
        return target_id

    @staticmethod
    def _row_to_dict(row: sqlite3.Row, *, include_secrets: bool = False) -> dict[str, Any]:
        d = dict(row)
        has_oauth = bool(d.get("access_token") or d.get("refresh_token"))
        has_material = bool(d.get("password") and d.get("totp_secret"))
        public: dict[str, Any] = {
            "id": d["id"],
            "email": d["email"],
            "status": d["status"],
            "stage": d["stage"],
            "message": d["message"],
            "error_code": str(d.get("error_code") or ""),
            "has_material": has_material,
            "has_oauth": has_oauth,
            "has_refresh_token": bool(d.get("refresh_token")),
            "has_sub2": bool(d.get("sub2_account_id") or d.get("sub2_pushed_at")),
            "expires_at": str(d.get("expires_at") or ""),
            "last_refresh": str(d.get("last_refresh") or ""),
            "plan_type": str(d.get("plan_type") or ""),
            "chatgpt_account_id": str(d.get("chatgpt_account_id") or ""),
            "sub2_pushed_at": str(d.get("sub2_pushed_at") or ""),
            "sub2_account_id": str(d.get("sub2_account_id") or ""),
            "sub2_name": str(d.get("sub2_name") or ""),
            "sub2_message": str(d.get("sub2_message") or ""),
            "sub2_status": str(d.get("sub2_status") or ""),
            "sub2_health": str(d.get("sub2_health") or ""),
            "sub2_schedulable": bool(d.get("sub2_schedulable", 1)),
            "sub2_error": str(d.get("sub2_error") or ""),
            "sub2_synced_at": str(d.get("sub2_synced_at") or ""),
            "sub2_last_healed_at": str(d.get("sub2_last_healed_at") or ""),
            "extra_url": str(d.get("extra_url") or ""),
            "exported_at": str(d.get("exported_at") or ""),
            "export_count": int(d.get("export_count") or 0),
            "note": str(d.get("note") or ""),
            "created_at": d["created_at"],
            "updated_at": d["updated_at"],
        }
        if include_secrets:
            public["password"] = d["password"]
            public["totp_secret"] = d["totp_secret"]
            public["raw_material"] = str(d.get("raw_material") or "")
            public["access_token"] = str(d.get("access_token") or "")
            public["refresh_token"] = str(d.get("refresh_token") or "")
            public["id_token"] = str(d.get("id_token") or "")
            try:
                public["token_json"] = json.loads(d["token_json"]) if d.get("token_json") else None
            except Exception:
                public["token_json"] = None
        return public

    def list_accounts(
        self,
        *,
        status_filter: str = "all",
        query: str = "",
        only_oauth: bool = False,
        only_unexported: bool = False,
        include_secrets: bool = False,
    ) -> list[dict[str, Any]]:
        conn = self._connect()
        clauses: list[str] = []
        params: list[Any] = []
        flt = str(status_filter or "all").strip().lower()
        has_mat = self._SQL_HAS_MATERIAL
        has_oauth = self._SQL_HAS_OAUTH
        has_sub2 = self._SQL_HAS_SUB2
        is_plus = self._SQL_IS_PLUS
        is_free = self._SQL_IS_FREE
        is_unexp = self._SQL_IS_UNEXPORTED

        filter_clauses = {
            "sub2_needs_relogin": "sub2_health = 'needs_relogin'",
            "sub2_rate_limited": "sub2_health = 'rate_limited'",
            "sub2_error": "sub2_health IN ('needs_relogin', 'error', 'deactivated')",
            "sub2_healthy": "sub2_health = 'healthy'",
            "missing_material": f"{has_sub2} AND NOT {has_mat}",
            "local_unpushed": f"{has_mat} AND NOT {has_sub2}",
            "pending_oauth": f"{has_mat} AND NOT {has_oauth} AND NOT {has_sub2}",
            "pending": f"NOT {has_oauth} AND NOT {has_sub2}",
            "has_oauth": has_oauth,
            "oauth": has_oauth,
            "sub2_pushed": has_sub2,
            "sub2": has_sub2,
            "unexported": is_unexp,
            "exported": "COALESCE(export_count, 0) > 0",
            "plus": is_plus,
            "free": is_free,
            "phone_required": "status = 'phone_required'",
            "failed": "status = 'failed'",
            "active": "status IN ('queued', 'running', 'retry_wait')",
        }
        if flt in filter_clauses:
            clauses.append(filter_clauses[flt])

        if only_oauth:
            clauses.append(has_oauth)
        if only_unexported:
            clauses.append(is_unexp)

        q = str(query or "").strip().lower()
        if q:
            clauses.append(
                "(LOWER(email) LIKE ? OR LOWER(sub2_name) LIKE ? OR LOWER(message) LIKE ? OR LOWER(sub2_error) LIKE ? OR LOWER(plan_type) LIKE ? OR LOWER(note) LIKE ? OR LOWER(sub2_account_id) LIKE ?)"
            )
            like = f"%{q}%"
            params.extend([like, like, like, like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_by = (
            "CASE WHEN sub2_health = 'needs_relogin' THEN 0 "
            "WHEN sub2_health = 'error' THEN 1 "
            "WHEN sub2_health = 'rate_limited' THEN 2 "
            "ELSE 3 END ASC, updated_at DESC, created_at DESC"
            if flt in {"all", "sub2_pushed", "sub2_error", "sub2_needs_relogin"}
            else (
                f"CASE WHEN {is_unexp} THEN 0 ELSE 1 END ASC, "
                f"CASE WHEN {has_oauth} THEN 0 ELSE 1 END ASC, "
                "updated_at DESC, created_at DESC"
            )
        )
        rows = conn.execute(f"SELECT * FROM accounts {where} ORDER BY {order_by}", params).fetchall()
        return [self._row_to_dict(r, include_secrets=include_secrets) for r in rows]

    def counts(self) -> dict[str, int]:
        conn = self._connect()
        has_mat = self._SQL_HAS_MATERIAL
        has_oauth = self._SQL_HAS_OAUTH
        has_sub2 = self._SQL_HAS_SUB2
        is_plus = self._SQL_IS_PLUS
        is_free = self._SQL_IS_FREE
        is_unexp = self._SQL_IS_UNEXPORTED
        row = conn.execute(
            f"""
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(CASE WHEN {has_mat} AND NOT {has_oauth} AND NOT {has_sub2} THEN 1 ELSE 0 END), 0) AS pending_oauth,
                   COALESCE(SUM(CASE WHEN {has_mat} AND NOT {has_sub2} THEN 1 ELSE 0 END), 0) AS local_unpushed,
                   COALESCE(SUM(CASE WHEN {has_oauth} THEN 1 ELSE 0 END), 0) AS has_oauth,
                   COALESCE(SUM(CASE WHEN {has_oauth} AND {is_unexp} THEN 1 ELSE 0 END), 0) AS unexported_oauth,
                   COALESCE(SUM(CASE WHEN {has_sub2} THEN 1 ELSE 0 END), 0) AS sub2_pushed,
                   COALESCE(SUM(CASE WHEN {has_sub2} AND {is_unexp} THEN 1 ELSE 0 END), 0) AS unexported_sub2,
                   COALESCE(SUM(CASE WHEN sub2_health = 'healthy' THEN 1 ELSE 0 END), 0) AS sub2_healthy,
                   COALESCE(SUM(CASE WHEN sub2_health = 'needs_relogin' THEN 1 ELSE 0 END), 0) AS sub2_needs_relogin,
                   COALESCE(SUM(CASE WHEN sub2_health = 'needs_relogin' AND {has_mat} THEN 1 ELSE 0 END), 0) AS sub2_healable,
                   COALESCE(SUM(CASE WHEN sub2_health = 'rate_limited' THEN 1 ELSE 0 END), 0) AS sub2_rate_limited,
                   COALESCE(SUM(CASE WHEN sub2_health IN ('needs_relogin', 'error', 'deactivated') THEN 1 ELSE 0 END), 0) AS sub2_error,
                   COALESCE(SUM(CASE WHEN {has_sub2} AND NOT {has_mat} THEN 1 ELSE 0 END), 0) AS missing_material,
                   COALESCE(SUM(CASE WHEN {has_mat} THEN 1 ELSE 0 END), 0) AS with_material,
                   COALESCE(SUM(CASE WHEN {is_unexp} THEN 1 ELSE 0 END), 0) AS unexported,
                   COALESCE(SUM(CASE WHEN {is_plus} THEN 1 ELSE 0 END), 0) AS plus,
                   COALESCE(SUM(CASE WHEN {is_free} THEN 1 ELSE 0 END), 0) AS free,
                   COALESCE(SUM(CASE WHEN status = 'phone_required' THEN 1 ELSE 0 END), 0) AS phone_required,
                   COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0) AS failed,
                   COALESCE(SUM(CASE WHEN status IN ('queued', 'running', 'retry_wait') THEN 1 ELSE 0 END), 0) AS active
              FROM accounts
            """
        ).fetchone()
        if not row:
            return {}
        return {k: int(row[k] or 0) for k in row.keys()}

    def get_account(self, account_id: str, *, include_secrets: bool = False) -> dict[str, Any] | None:
        conn = self._connect()
        row = conn.execute("SELECT * FROM accounts WHERE id = ?", (str(account_id),)).fetchone()
        return self._row_to_dict(row, include_secrets=include_secrets) if row else None

    def get_by_email(self, email: str, *, include_secrets: bool = False) -> dict[str, Any] | None:
        conn = self._connect()
        row = conn.execute(
            "SELECT * FROM accounts WHERE id = ? OR LOWER(email) = ? ORDER BY updated_at DESC LIMIT 1",
            (account_id_for_email(email), email.strip().casefold()),
        ).fetchone()
        return self._row_to_dict(row, include_secrets=include_secrets) if row else None

    def update_status(
        self,
        account_id: str,
        *,
        status: str,
        stage: str = "",
        message: str = "",
        error_code: str = "",
    ) -> None:
        conn = self._connect()
        now = utc_now()
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "UPDATE accounts SET status=?, stage=?, message=?, error_code=?, updated_at=? WHERE id=?",
                (status, stage, message[:500], error_code[:80], now, str(account_id)),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()

    def save_oauth_result(
        self,
        account_id: str,
        res: CodexOAuthResult,
        *,
        message: str = "已获取 Codex OAuth 凭证",
        mark_status: bool = True,
    ) -> None:
        storage = res.as_storage()
        serialized = json.dumps(storage, ensure_ascii=False)
        now = utc_now()
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                UPDATE accounts
                   SET status = CASE WHEN ? THEN 'success' ELSE status END,
                       stage = CASE WHEN ? THEN '已完成' ELSE stage END,
                       message = CASE WHEN ? THEN ? ELSE message END,
                       error_code = CASE WHEN ? THEN '' ELSE error_code END,
                       access_token = ?,
                       refresh_token = CASE WHEN ? != '' THEN ? ELSE refresh_token END,
                       id_token = CASE WHEN ? != '' THEN ? ELSE id_token END,
                       token_json = ?,
                       expires_at = ?,
                       last_refresh = ?,
                       plan_type = CASE WHEN ? != '' THEN ? ELSE plan_type END,
                       chatgpt_account_id = CASE WHEN ? != '' THEN ? ELSE chatgpt_account_id END,
                       updated_at = ?
                 WHERE id = ?
                """,
                (
                    1 if mark_status else 0,
                    1 if mark_status else 0,
                    1 if mark_status else 0,
                    message[:500],
                    1 if mark_status else 0,
                    res.access_token,
                    res.refresh_token,
                    res.refresh_token,
                    res.id_token,
                    res.id_token,
                    serialized,
                    res.expires_at,
                    res.last_refresh,
                    res.plan_type,
                    res.plan_type,
                    res.account_id,
                    res.account_id,
                    now,
                    str(account_id),
                ),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()

    def save_sub2_pushed(
        self,
        account_id: str,
        *,
        sub2_account_id: str = "",
        message: str = "已同步更新至 Sub2API",
        healed: bool = False,
        verified_ok: bool | None = None,
    ) -> None:
        now = utc_now()
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            low_msg = str(message or "").lower()
            is_rate_limit = verified_ok is False and any(
                k in low_msg for k in ("429", "usage_limit", "rate_limit", "rate limit", "too many requests")
            )
            health = "rate_limited" if is_rate_limit else ("healthy" if verified_ok is not False else "error")
            sub2_err = "" if verified_ok is not False else message[:480]
            conn.execute(
                """
                UPDATE accounts
                   SET status = 'success',
                       stage = CASE WHEN ? THEN '已重登回写 Sub2' ELSE '已推 Sub2API' END,
                       message = ?,
                       error_code = '',
                       sub2_pushed_at = ?,
                       sub2_account_id = CASE WHEN ? != '' THEN ? ELSE sub2_account_id END,
                       sub2_message = ?,
                       sub2_status = 'active',
                       sub2_health = ?,
                       sub2_schedulable = 1,
                       sub2_error = ?,
                       sub2_synced_at = ?,
                       sub2_last_healed_at = CASE WHEN ? THEN ? ELSE sub2_last_healed_at END,
                       updated_at = ?
                 WHERE id = ?
                """,
                (
                    1 if healed else 0,
                    message[:500],
                    now,
                    sub2_account_id,
                    sub2_account_id,
                    message[:500],
                    health,
                    sub2_err,
                    now,
                    1 if healed else 0,
                    now,
                    now,
                    str(account_id),
                ),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        self._bump()

    def mark_exported(
        self,
        account_ids: list[str],
        *,
        exported: bool = True,
        note: str | None = None,
    ) -> int:
        ids = [str(x).strip() for x in account_ids if str(x).strip()]
        if not ids:
            return 0
        conn = self._connect()
        now = utc_now()
        placeholders = ",".join("?" for _ in ids)
        conn.execute("BEGIN IMMEDIATE")
        try:
            if not exported:
                cur = conn.execute(
                    f"UPDATE accounts SET exported_at = '', export_count = 0 WHERE id IN ({placeholders})",
                    ids,
                )
            elif note is not None and str(note).strip():
                cur = conn.execute(
                    f"""
                    UPDATE accounts
                       SET exported_at = ?,
                           export_count = COALESCE(export_count, 0) + 1,
                           note = ?
                     WHERE id IN ({placeholders})
                    """,
                    [now, str(note).strip()[:120], *ids],
                )
            else:
                cur = conn.execute(
                    f"""
                    UPDATE accounts
                       SET exported_at = ?,
                           export_count = COALESCE(export_count, 0) + 1
                     WHERE id IN ({placeholders})
                    """,
                    [now, *ids],
                )
            conn.execute("COMMIT")
            changed = cur.rowcount
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if changed:
            self._bump()
        return changed

    def update_note(self, account_id: str, note: str) -> bool:
        conn = self._connect()
        clean = str(note or "").strip()[:120]
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute("UPDATE accounts SET note = ? WHERE id = ?", (clean, str(account_id)))
            conn.execute("COMMIT")
            changed = cur.rowcount
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if changed:
            self._bump()
        return bool(changed)

    def delete_accounts(self, account_ids: list[str]) -> int:
        ids = [str(x).strip() for x in account_ids if str(x).strip()]
        if not ids:
            return 0
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            placeholders = ",".join("?" for _ in ids)
            cur = conn.execute(f"DELETE FROM accounts WHERE id IN ({placeholders})", ids)
            conn.execute(f"DELETE FROM account_logs WHERE account_id IN ({placeholders})", ids)
            conn.execute("COMMIT")
            deleted = cur.rowcount
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if deleted:
            self._bump()
        return deleted

    def append_log(self, account_id: str, message: str, *, level: str = "INFO") -> None:
        conn = self._connect()
        now = utc_now()
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                "INSERT INTO account_logs (account_id, level, message, created_at) VALUES (?, ?, ?, ?)",
                (str(account_id), str(level or "INFO").upper(), str(message)[:1000], now),
            )
            if (cur.lastrowid or 0) % 25 == 0:
                conn.execute(
                    """
                    DELETE FROM account_logs
                     WHERE account_id = ?
                       AND id NOT IN (
                           SELECT id FROM account_logs WHERE account_id = ? ORDER BY id DESC LIMIT 200
                       )
                    """,
                    (str(account_id), str(account_id)),
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def get_logs(self, account_id: str, *, limit: int = 120) -> list[dict[str, Any]]:
        conn = self._connect()
        rows = conn.execute(
            "SELECT id, level, message, created_at FROM account_logs WHERE account_id = ? ORDER BY id DESC LIMIT ?",
            (str(account_id), max(1, min(500, int(limit)))),
        ).fetchall()
        return [dict(r) for r in reversed(rows)]
