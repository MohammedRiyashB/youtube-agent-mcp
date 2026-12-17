import base64
import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager

import psycopg
from cryptography.fernet import Fernet
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb


def _database_url():
    value = (os.getenv("DATABASE_URL") or "").strip()
    if not value:
        raise RuntimeError("DATABASE_URL is not configured.")
    return value


def _is_sqlite():
    return _database_url().lower().startswith("sqlite:")


def _sqlite_path():
    value = _database_url()[len("sqlite:"):]
    if value in (":memory:", "//:memory:", "///:memory:"):
        return ":memory:"
    if value.startswith("///"):
        value = "/" + value.lstrip("/")
    elif value.startswith("//"):
        value = value[1:]
    if not value:
        raise RuntimeError("SQLite DATABASE_URL does not include a database file path.")
    return value


def _postgres_dsn():
    value = _database_url()
    if value.startswith("postgres://"):
        value = "postgresql://" + value[len("postgres://"):]
    if value.startswith("postgresql://") or value.startswith("postgresql+psycopg://"):
        return value.replace("postgresql+psycopg://", "postgresql://", 1)
    raise RuntimeError("DATABASE_URL must use sqlite: or postgresql:.")


@contextmanager
def _connection():
    if _is_sqlite():
        conn = sqlite3.connect(_sqlite_path(), timeout=12)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
    else:
        conn = psycopg.connect(_postgres_dsn(), row_factory=dict_row, connect_timeout=12)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _fernet():
    secret = (os.getenv("TOKEN_ENCRYPTION_KEY") or "").strip()
    if not secret:
        raise RuntimeError("TOKEN_ENCRYPTION_KEY is not configured.")
    key = base64.urlsafe_b64encode(hashlib.sha256(secret.encode("utf-8")).digest())
    return Fernet(key)


def _encrypt(value):
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii") if value else None


def _decrypt(value):
    return _fernet().decrypt(value.encode("ascii")).decode("utf-8") if value else None


def _hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _channels(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return []
    return value or []


def _user_dict(row):
    if row is None:
        return None
    user = dict(row)
    user["channels"] = _channels(user.get("channels"))
    return user


def ensure_schema():
    with _connection() as conn:
        if _is_sqlite():
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS yt_oauth_users (
                    user_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL DEFAULT '',
                    picture TEXT NOT NULL DEFAULT '',
                    refresh_token_enc TEXT NOT NULL,
                    channels TEXT NOT NULL DEFAULT '[]',
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS yt_oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES yt_oauth_users(user_id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS yt_oauth_sessions (
                    session_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES yt_oauth_users(user_id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS yt_mcp_auth_codes (
                    code_hash TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL REFERENCES yt_oauth_sessions(session_id) ON DELETE CASCADE,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS yt_oauth_sessions_user_idx
                    ON yt_oauth_sessions(user_id);
                CREATE INDEX IF NOT EXISTS yt_mcp_auth_codes_expiry_idx
                    ON yt_mcp_auth_codes(expires_at);
            """)
        else:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS yt_oauth_users (
                    user_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL DEFAULT '',
                    picture TEXT NOT NULL DEFAULT '',
                    refresh_token_enc TEXT NOT NULL,
                    channels JSONB NOT NULL DEFAULT '[]'::jsonb,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS yt_oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES yt_oauth_users(user_id) ON DELETE CASCADE,
                    expires_at TIMESTAMPTZ NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS yt_oauth_sessions (
                    session_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES yt_oauth_users(user_id) ON DELETE CASCADE,
                    expires_at TIMESTAMPTZ NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS yt_mcp_auth_codes (
                    code_hash TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL REFERENCES yt_oauth_sessions(session_id) ON DELETE CASCADE,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    expires_at TIMESTAMPTZ NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS yt_oauth_sessions_user_idx ON yt_oauth_sessions(user_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS yt_mcp_auth_codes_expiry_idx ON yt_mcp_auth_codes(expires_at)")


def save_user(user_id, email, name, picture, channels, refresh_token=None):
    encrypted = _encrypt(refresh_token) if refresh_token else None
    with _connection() as conn:
        if _is_sqlite():
            old = conn.execute(
                "SELECT user_id, refresh_token_enc FROM yt_oauth_users WHERE user_id = ? OR email = ? LIMIT 1",
                (user_id, email),
            ).fetchone()
            actual_id = old["user_id"] if old else user_id
            stored_refresh = encrypted or (old["refresh_token_enc"] if old else None)
            if not stored_refresh:
                raise RuntimeError(
                    "Google did not issue an offline refresh token. Revoke this app in Google Account permissions and connect again."
                )
            conn.execute("""
                INSERT INTO yt_oauth_users
                    (user_id, email, name, picture, refresh_token_enc, channels, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(user_id) DO UPDATE SET
                    email=excluded.email,
                    name=excluded.name,
                    picture=excluded.picture,
                    refresh_token_enc=excluded.refresh_token_enc,
                    channels=excluded.channels,
                    updated_at=CURRENT_TIMESTAMP
            """, (actual_id, email, name, picture, stored_refresh, json.dumps(channels)))
        else:
            old = conn.execute(
                "SELECT user_id, refresh_token_enc FROM yt_oauth_users WHERE user_id = %s OR email = %s LIMIT 1",
                (user_id, email),
            ).fetchone()
            actual_id = old["user_id"] if old else user_id
            stored_refresh = encrypted or (old["refresh_token_enc"] if old else None)
            if not stored_refresh:
                raise RuntimeError(
                    "Google did not issue an offline refresh token. Revoke this app in Google Account permissions and connect again."
                )
            conn.execute("""
                INSERT INTO yt_oauth_users
                    (user_id,email,name,picture,refresh_token_enc,channels,updated_at)
                VALUES (%s,%s,%s,%s,%s,%s,NOW())
                ON CONFLICT (user_id) DO UPDATE SET
                    email=EXCLUDED.email,
                    name=EXCLUDED.name,
                    picture=EXCLUDED.picture,
                    refresh_token_enc=EXCLUDED.refresh_token_enc,
                    channels=EXCLUDED.channels,
                    updated_at=NOW()
            """, (actual_id, email, name, picture, stored_refresh, Jsonb(channels)))
    return actual_id


def create_code(code, user_id):
    with _connection() as conn:
        if _is_sqlite():
            conn.execute("DELETE FROM yt_oauth_codes WHERE expires_at < datetime('now')")
            conn.execute(
                "INSERT INTO yt_oauth_codes (code_hash,user_id,expires_at) VALUES (?,?,datetime('now','+5 minutes'))",
                (_hash(code), user_id),
            )
        else:
            conn.execute("DELETE FROM yt_oauth_codes WHERE expires_at < NOW()")
            conn.execute(
                "INSERT INTO yt_oauth_codes (code_hash,user_id,expires_at) VALUES (%s,%s,NOW()+INTERVAL '5 minutes')",
                (_hash(code), user_id),
            )


def consume_code(code):
    with _connection() as conn:
        if _is_sqlite():
            row = conn.execute(
                "SELECT user_id FROM yt_oauth_codes WHERE code_hash=? AND expires_at>datetime('now')",
                (_hash(code),),
            ).fetchone()
            if row:
                conn.execute("DELETE FROM yt_oauth_codes WHERE code_hash=?", (_hash(code),))
        else:
            row = conn.execute(
                "DELETE FROM yt_oauth_codes WHERE code_hash=%s AND expires_at>NOW() RETURNING user_id",
                (_hash(code),),
            ).fetchone()
    return row["user_id"] if row else None


def create_session(user_id):
    sid = secrets.token_urlsafe(32)
    with _connection() as conn:
        if _is_sqlite():
            conn.execute(
                "INSERT INTO yt_oauth_sessions (session_id,user_id,expires_at) VALUES (?,?,datetime('now','+30 days'))",
                (sid, user_id),
            )
        else:
            conn.execute(
                "INSERT INTO yt_oauth_sessions (session_id,user_id,expires_at) VALUES (%s,%s,NOW()+INTERVAL '30 days')",
                (sid, user_id),
            )
    return sid


def get_session_user(sid):
    with _connection() as conn:
        if _is_sqlite():
            row = conn.execute("""
                SELECT u.user_id,u.email,u.name,u.picture,u.channels
                FROM yt_oauth_sessions s
                JOIN yt_oauth_users u ON u.user_id=s.user_id
                WHERE s.session_id=? AND s.expires_at>datetime('now')
            """, (sid,)).fetchone()
        else:
            row = conn.execute("""
                SELECT u.user_id,u.email,u.name,u.picture,u.channels
                FROM yt_oauth_sessions s
                JOIN yt_oauth_users u ON u.user_id=s.user_id
                WHERE s.session_id=%s AND s.expires_at>NOW()
            """, (sid,)).fetchone()
    return _user_dict(row)


def get_refresh_token(sid):
    with _connection() as conn:
        if _is_sqlite():
            row = conn.execute("""
                SELECT u.refresh_token_enc
                FROM yt_oauth_sessions s
                JOIN yt_oauth_users u ON u.user_id=s.user_id
                WHERE s.session_id=? AND s.expires_at>datetime('now')
            """, (sid,)).fetchone()
        else:
            row = conn.execute("""
                SELECT u.refresh_token_enc
                FROM yt_oauth_sessions s
                JOIN yt_oauth_users u ON u.user_id=s.user_id
                WHERE s.session_id=%s AND s.expires_at>NOW()
            """, (sid,)).fetchone()
    return _decrypt(row["refresh_token_enc"]) if row else None


def update_channels(sid, channels):
    with _connection() as conn:
        if _is_sqlite():
            conn.execute("""
                UPDATE yt_oauth_users SET channels=?,updated_at=CURRENT_TIMESTAMP
                WHERE user_id=(
                    SELECT user_id FROM yt_oauth_sessions
                    WHERE session_id=? AND expires_at>datetime('now')
                )
            """, (json.dumps(channels), sid))
        else:
            conn.execute("""
                UPDATE yt_oauth_users SET channels=%s,updated_at=NOW()
                WHERE user_id=(
                    SELECT user_id FROM yt_oauth_sessions
                    WHERE session_id=%s AND expires_at>NOW()
                )
            """, (Jsonb(channels), sid))


def create_mcp_auth_code(code, session_id, client_id, redirect_uri, code_challenge, scope, resource):
    with _connection() as conn:
        if _is_sqlite():
            conn.execute("DELETE FROM yt_mcp_auth_codes WHERE expires_at < datetime('now')")
            conn.execute("""
                INSERT INTO yt_mcp_auth_codes
                    (code_hash,session_id,client_id,redirect_uri,code_challenge,scope,resource,expires_at)
                VALUES (?,?,?,?,?,?,?,datetime('now','+5 minutes'))
            """, (_hash(code), session_id, client_id, redirect_uri, code_challenge, scope, resource))
        else:
            conn.execute("DELETE FROM yt_mcp_auth_codes WHERE expires_at < NOW()")
            conn.execute("""
                INSERT INTO yt_mcp_auth_codes
                    (code_hash,session_id,client_id,redirect_uri,code_challenge,scope,resource,expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,NOW()+INTERVAL '5 minutes')
            """, (_hash(code), session_id, client_id, redirect_uri, code_challenge, scope, resource))


def consume_mcp_auth_code(code):
    digest = _hash(code)
    with _connection() as conn:
        if _is_sqlite():
            row = conn.execute("""
                SELECT session_id,client_id,redirect_uri,code_challenge,scope,resource
                FROM yt_mcp_auth_codes
                WHERE code_hash=? AND expires_at>datetime('now')
            """, (digest,)).fetchone()
            if row:
                conn.execute("DELETE FROM yt_mcp_auth_codes WHERE code_hash=?", (digest,))
        else:
            row = conn.execute("""
                DELETE FROM yt_mcp_auth_codes
                WHERE code_hash=%s AND expires_at>NOW()
                RETURNING session_id,client_id,redirect_uri,code_challenge,scope,resource
            """, (digest,)).fetchone()
    return dict(row) if row else None


def delete_session(sid):
    with _connection() as conn:
        if _is_sqlite():
            conn.execute("DELETE FROM yt_oauth_sessions WHERE session_id=?", (sid,))
        else:
            conn.execute("DELETE FROM yt_oauth_sessions WHERE session_id=%s", (sid,))
