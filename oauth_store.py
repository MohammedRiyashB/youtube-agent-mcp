import base64, hashlib, os, secrets
from contextlib import contextmanager
import psycopg
from cryptography.fernet import Fernet
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

def _dsn():
    value = (os.getenv("DATABASE_URL") or "").strip()
    if value.startswith("postgres://"):
        value = "postgresql://" + value[len("postgres://"):]
    if not value:
        raise RuntimeError("DATABASE_URL is not configured.")
    return value

@contextmanager
def _connection():
    conn = psycopg.connect(_dsn(), row_factory=dict_row, connect_timeout=12)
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
    key = base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest())
    return Fernet(key)

def _encrypt(value):
    return _fernet().encrypt(value.encode()).decode("ascii") if value else None

def _decrypt(value):
    return _fernet().decrypt(value.encode("ascii")).decode() if value else None

def _hash(value):
    return hashlib.sha256(value.encode()).hexdigest()

def ensure_schema():
    with _connection() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS yt_oauth_users (
          user_id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '',
          picture TEXT NOT NULL DEFAULT '', refresh_token_enc TEXT NOT NULL,
          channels JSONB NOT NULL DEFAULT '[]'::jsonb, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())""")
        conn.execute("""CREATE TABLE IF NOT EXISTS yt_oauth_codes (
          code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES yt_oauth_users(user_id) ON DELETE CASCADE,
          expires_at TIMESTAMPTZ NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS yt_oauth_sessions (
          session_id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES yt_oauth_users(user_id) ON DELETE CASCADE,
          expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())""")
        conn.execute("CREATE INDEX IF NOT EXISTS yt_oauth_sessions_user_idx ON yt_oauth_sessions(user_id)")

def save_user(user_id, email, name, picture, channels, refresh_token=None):
    encrypted = _encrypt(refresh_token) if refresh_token else None
    with _connection() as conn:
        old = conn.execute("SELECT user_id, refresh_token_enc FROM yt_oauth_users WHERE user_id=%s OR email=%s LIMIT 1", (user_id, email)).fetchone()
        actual_id = old["user_id"] if old else user_id
        stored_refresh = encrypted or (old["refresh_token_enc"] if old else None)
        if not stored_refresh:
            raise RuntimeError("Google did not issue an offline refresh token. Revoke this app in Google Account permissions and connect again.")
        conn.execute("""INSERT INTO yt_oauth_users (user_id,email,name,picture,refresh_token_enc,channels,updated_at)
          VALUES (%s,%s,%s,%s,%s,%s,NOW())
          ON CONFLICT (user_id) DO UPDATE SET email=EXCLUDED.email,name=EXCLUDED.name,
          picture=EXCLUDED.picture,refresh_token_enc=EXCLUDED.refresh_token_enc,channels=EXCLUDED.channels,updated_at=NOW()""",
          (actual_id,email,name,picture,stored_refresh,Jsonb(channels)))
    return actual_id

def create_code(code, user_id):
    with _connection() as conn:
        conn.execute("DELETE FROM yt_oauth_codes WHERE expires_at < NOW()")
        conn.execute("INSERT INTO yt_oauth_codes (code_hash,user_id,expires_at) VALUES (%s,%s,NOW()+INTERVAL '5 minutes')", (_hash(code),user_id))

def consume_code(code):
    with _connection() as conn:
        row = conn.execute("DELETE FROM yt_oauth_codes WHERE code_hash=%s AND expires_at>NOW() RETURNING user_id", (_hash(code),)).fetchone()
    return row["user_id"] if row else None

def create_session(user_id):
    sid = secrets.token_urlsafe(32)
    with _connection() as conn:
        conn.execute("INSERT INTO yt_oauth_sessions (session_id,user_id,expires_at) VALUES (%s,%s,NOW()+INTERVAL '30 days')", (sid,user_id))
    return sid

def get_session_user(sid):
    with _connection() as conn:
        return conn.execute("""SELECT u.user_id,u.email,u.name,u.picture,u.channels
          FROM yt_oauth_sessions s JOIN yt_oauth_users u ON u.user_id=s.user_id
          WHERE s.session_id=%s AND s.expires_at>NOW()""", (sid,)).fetchone()

def get_refresh_token(sid):
    with _connection() as conn:
        row = conn.execute("""SELECT u.refresh_token_enc FROM yt_oauth_sessions s
          JOIN yt_oauth_users u ON u.user_id=s.user_id
          WHERE s.session_id=%s AND s.expires_at>NOW()""", (sid,)).fetchone()
    return _decrypt(row["refresh_token_enc"]) if row else None

def update_channels(sid, channels):
    with _connection() as conn:
        conn.execute("""UPDATE yt_oauth_users SET channels=%s,updated_at=NOW()
          WHERE user_id=(SELECT user_id FROM yt_oauth_sessions WHERE session_id=%s AND expires_at>NOW())""", (Jsonb(channels),sid))

def delete_session(sid):
    with _connection() as conn:
        conn.execute("DELETE FROM yt_oauth_sessions WHERE session_id=%s", (sid,))
