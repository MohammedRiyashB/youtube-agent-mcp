from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS yt_users (
        subject TEXT PRIMARY KEY,
        google_sub TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL DEFAULT '',
        refresh_token_enc TEXT,
        scopes_json TEXT NOT NULL DEFAULT '[]',
        created_at DOUBLE PRECISION NOT NULL,
        updated_at DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS mcp_oauth_clients (
        client_id TEXT PRIMARY KEY,
        client_json TEXT NOT NULL,
        created_at DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS mcp_oauth_pending (
        state TEXT PRIMARY KEY,
        pending_json TEXT NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS mcp_oauth_codes (
        code TEXT PRIMARY KEY,
        code_json TEXT NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS mcp_oauth_google_flows (
        state TEXT PRIMARY KEY,
        chat_state TEXT NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS mcp_oauth_refresh_tokens (
        token_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        subject TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        resource TEXT,
        expires_at DOUBLE PRECISION NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS mcp_oauth_revoked (
        jti TEXT PRIMARY KEY,
        expires_at DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS yt_approvals (
        token TEXT PRIMARY KEY,
        record_json TEXT NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0
    )""",
)

_SCHEMA_READY = False
_SCHEMA_LOCK = threading.Lock()


def _dsn() -> str:
    value = (os.getenv("DATABASE_URL") or "").strip()
    if not value:
        raise RuntimeError(
            "Persistent OAuth storage is not configured. Set DATABASE_URL to a private PostgreSQL database URL."
        )
    if value.startswith("sqlite:"):
        return value
    if value.startswith("postgres://"):
        return "postgresql://" + value[len("postgres://"):]
    return value


def _connect():
    dsn = _dsn()
    if dsn.startswith("sqlite:"):
        path = dsn[len("sqlite:"):]
        if path.startswith("//"):
            path = path[2:]
        db_path = Path(path)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), timeout=20)
        conn.row_factory = sqlite3.Row
        return conn, True
    import psycopg
    conn = psycopg.connect(dsn)
    return conn, False


def _dict_row(row: Any, cursor: Any, is_sqlite: bool) -> dict[str, Any] | None:
    if row is None:
        return None
    if is_sqlite:
        return dict(row)
    return dict(zip([column.name for column in cursor.description], row))


def _run(sql: str, params: tuple[Any, ...] = (), fetch: bool = False) -> dict[str, Any] | None:
    conn, is_sqlite = _connect()
    try:
        cur = conn.cursor()
        statement = sql if is_sqlite else sql.replace("?", "%s")
        cur.execute(statement, params)
        row = cur.fetchone() if fetch else None
        result = _dict_row(row, cur, is_sqlite) if fetch else None
        conn.commit()
        return result
    finally:
        conn.close()


def _ready() -> None:
    global _SCHEMA_READY
    if _SCHEMA_READY:
        return
    with _SCHEMA_LOCK:
        if _SCHEMA_READY:
            return
        conn, _ = _connect()
        try:
            cur = conn.cursor()
            for statement in _SCHEMA:
                cur.execute(statement)
            conn.commit()
        finally:
            conn.close()
        _SCHEMA_READY = True


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _load(value: str) -> Any:
    return json.loads(value)


def save_client(client_id: str, client_json: str) -> None:
    _ready()
    _run(
        """INSERT INTO mcp_oauth_clients(client_id,client_json,created_at)
        VALUES(?,?,?) ON CONFLICT(client_id) DO UPDATE SET client_json=excluded.client_json""",
        (client_id, client_json, time.time()),
    )


def get_client(client_id: str) -> str | None:
    _ready()
    row = _run("SELECT client_json FROM mcp_oauth_clients WHERE client_id=?", (client_id,), True)
    return row["client_json"] if row else None


def save_pending(state: str, pending: dict[str, Any], expires_at: float) -> None:
    _ready()
    _run(
        """INSERT INTO mcp_oauth_pending(state,pending_json,expires_at,consumed)
        VALUES(?,?,?,0) ON CONFLICT(state) DO UPDATE SET pending_json=excluded.pending_json,
        expires_at=excluded.expires_at,consumed=0""",
        (state, _json(pending), expires_at),
    )


def get_pending(state: str) -> dict[str, Any] | None:
    _ready()
    row = _run(
        "SELECT pending_json,expires_at,consumed FROM mcp_oauth_pending WHERE state=?",
        (state,), True,
    )
    if not row or row["consumed"] or float(row["expires_at"]) < time.time():
        return None
    return _load(row["pending_json"])


def consume_pending(state: str) -> dict[str, Any] | None:
    _ready()
    row = _run(
        """UPDATE mcp_oauth_pending SET consumed=1 WHERE state=? AND consumed=0 AND expires_at>?
        RETURNING pending_json""",
        (state, time.time()), True,
    )
    return _load(row["pending_json"]) if row else None


def save_code(code: str, value: dict[str, Any], expires_at: float) -> None:
    _ready()
    _run(
        """INSERT INTO mcp_oauth_codes(code,code_json,expires_at,consumed)
        VALUES(?,?,?,0) ON CONFLICT(code) DO UPDATE SET code_json=excluded.code_json,
        expires_at=excluded.expires_at,consumed=0""",
        (code, _json(value), expires_at),
    )


def get_code(code: str) -> dict[str, Any] | None:
    _ready()
    row = _run(
        "SELECT code_json,expires_at,consumed FROM mcp_oauth_codes WHERE code=?",
        (code,), True,
    )
    if not row or row["consumed"] or float(row["expires_at"]) < time.time():
        return None
    return _load(row["code_json"])


def consume_code(code: str) -> dict[str, Any] | None:
    _ready()
    row = _run(
        """UPDATE mcp_oauth_codes SET consumed=1 WHERE code=? AND consumed=0 AND expires_at>?
        RETURNING code_json""",
        (code, time.time()), True,
    )
    return _load(row["code_json"]) if row else None


def save_google_flow(state: str, chat_state: str, expires_at: float) -> None:
    _ready()
    _run(
        """INSERT INTO mcp_oauth_google_flows(state,chat_state,expires_at,consumed)
        VALUES(?,?,?,0) ON CONFLICT(state) DO UPDATE SET chat_state=excluded.chat_state,
        expires_at=excluded.expires_at,consumed=0""",
        (state, chat_state, expires_at),
    )


def consume_google_flow(state: str) -> str | None:
    _ready()
    row = _run(
        """UPDATE mcp_oauth_google_flows SET consumed=1 WHERE state=? AND consumed=0 AND expires_at>?
        RETURNING chat_state""",
        (state, time.time()), True,
    )
    return row["chat_state"] if row else None


def save_google_user(
    subject: str,
    google_sub: str,
    email: str,
    refresh_token_enc: str | None,
    scopes: list[str],
) -> None:
    _ready()
    now = time.time()
    _run(
        """INSERT INTO yt_users(subject,google_sub,email,refresh_token_enc,scopes_json,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(google_sub) DO UPDATE SET
        email=excluded.email,
        refresh_token_enc=COALESCE(excluded.refresh_token_enc,yt_users.refresh_token_enc),
        scopes_json=excluded.scopes_json,
        updated_at=excluded.updated_at""",
        (subject, google_sub, email, refresh_token_enc, _json(scopes), now, now),
    )


def get_google_user(subject: str) -> dict[str, Any] | None:
    _ready()
    row = _run(
        """SELECT subject,google_sub,email,refresh_token_enc,scopes_json,created_at,updated_at
        FROM yt_users WHERE subject=?""",
        (subject,), True,
    )
    if row:
        row["scopes"] = _load(row.pop("scopes_json"))
    return row


def disconnect_google_user(subject: str) -> None:
    _ready()
    _run(
        "UPDATE yt_users SET refresh_token_enc=NULL,updated_at=? WHERE subject=?",
        (time.time(), subject),
    )


def save_refresh_token(token: str, client_id: str, subject: str, scopes: list[str], resource: str | None, expires_at: float) -> None:
    _ready()
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    _run(
        """INSERT INTO mcp_oauth_refresh_tokens(token_hash,client_id,subject,scopes_json,resource,expires_at,consumed)
        VALUES(?,?,?,?,?,?,0) ON CONFLICT(token_hash) DO UPDATE SET consumed=0,expires_at=excluded.expires_at""",
        (token_hash, client_id, subject, _json(scopes), resource, expires_at),
    )


def get_refresh_token(token: str) -> dict[str, Any] | None:
    _ready()
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    row = _run(
        """SELECT client_id,subject,scopes_json,resource,expires_at FROM mcp_oauth_refresh_tokens
        WHERE token_hash=? AND consumed=0 AND expires_at>?""",
        (token_hash, time.time()), True,
    )
    if row:
        row["scopes"] = _load(row.pop("scopes_json"))
    return row


def consume_refresh_token(token: str, client_id: str) -> dict[str, Any] | None:
    _ready()
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    row = _run(
        """UPDATE mcp_oauth_refresh_tokens SET consumed=1
        WHERE token_hash=? AND client_id=? AND consumed=0 AND expires_at>?
        RETURNING client_id,subject,scopes_json,resource,expires_at""",
        (token_hash, client_id, time.time()), True,
    )
    if row:
        row["scopes"] = _load(row.pop("scopes_json"))
    return row


def revoke_refresh_token(token: str) -> None:
    _ready()
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    _run("UPDATE mcp_oauth_refresh_tokens SET consumed=1 WHERE token_hash=?", (token_hash,))


def revoke_access_jti(jti: str, expires_at: float) -> None:
    _ready()
    _run(
        "INSERT INTO mcp_oauth_revoked(jti,expires_at) VALUES(?,?) ON CONFLICT(jti) DO NOTHING",
        (jti, expires_at),
    )


def is_access_jti_revoked(jti: str) -> bool:
    _ready()
    row = _run(
        "SELECT jti FROM mcp_oauth_revoked WHERE jti=? AND expires_at>?",
        (jti, time.time()), True,
    )
    return bool(row)


def save_approval(token: str, record: dict[str, Any], expires_at: float) -> None:
    _ready()
    _run(
        """INSERT INTO yt_approvals(token,record_json,expires_at,consumed)
        VALUES(?,?,?,0) ON CONFLICT(token) DO UPDATE SET record_json=excluded.record_json,
        expires_at=excluded.expires_at,consumed=0""",
        (token, _json(record), expires_at),
    )


def get_approval(token: str) -> dict[str, Any] | None:
    _ready()
    row = _run(
        "SELECT record_json,expires_at,consumed FROM yt_approvals WHERE token=?",
        (token,), True,
    )
    if not row or row["consumed"] or float(row["expires_at"]) < time.time():
        return None
    return _load(row["record_json"])


def consume_approval(token: str) -> dict[str, Any] | None:
    _ready()
    row = _run(
        """UPDATE yt_approvals SET consumed=1 WHERE token=? AND consumed=0 AND expires_at>?
        RETURNING record_json""",
        (token, time.time()), True,
    )
    return _load(row["record_json"]) if row else None


def healthcheck() -> bool:
    _ready()
    _run("SELECT 1", fetch=True)
    return True
