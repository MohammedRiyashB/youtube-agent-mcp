from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from datetime import date, timedelta
from functools import wraps
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlencode, urlparse

import requests
from mcp.server.fastmcp import FastMCP
from pydantic import AnyHttpUrl
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams, RefreshToken,
    OAuthAuthorizationServerProvider, construct_redirect_uri,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.types import CallToolResult, TextContent
from cryptography.fernet import Fernet, InvalidToken
import oauth_store

ROOT = Path(__file__).resolve().parent
SKILLS = ROOT / "skills"
GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
YT_API = "https://www.googleapis.com/youtube/v3"
YT_ANALYTICS = "https://youtubeanalytics.googleapis.com/v2/reports"
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_MB", "350")) * 1024 * 1024

# These helpers must exist before the OAuth provider is instantiated below.
def env(name: str) -> str:
    return (os.getenv(name) or "").strip()


def require_env(*names: str) -> None:
    missing = [n for n in names if not env(n)]
    if missing:
        raise RuntimeError("Missing Render environment variable(s): " + ", ".join(missing))


def public_base_url() -> str:
    # Render injects RENDER_EXTERNAL_URL at runtime. PUBLIC_BASE_URL can override it
    # when using a custom domain or local testing.
    return (env("PUBLIC_BASE_URL") or env("RENDER_EXTERNAL_URL")).rstrip("/")


class PersonalOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """Multi-user MCP OAuth provider. Google identity is the resource-owner subject."""

    def __init__(self):
        self.login_callback = public_base_url() + "/oauth/youtube/callback"

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        raw = oauth_store.get_client(client_id)
        return OAuthClientInformationFull.model_validate_json(raw) if raw else None

    async def register_client(self, client_info: OAuthClientInformationFull):
        if not client_info.client_id:
            raise ValueError("Missing OAuth client_id")
        oauth_store.save_client(client_info.client_id, client_info.model_dump_json())

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        state = params.state or secrets.token_urlsafe(24)
        pending = {
            "redirect_uri": str(params.redirect_uri),
            "code_challenge": params.code_challenge,
            "redirect_uri_provided_explicitly": bool(params.redirect_uri_provided_explicitly),
            "client_id": client.client_id,
            "resource": str(params.resource) if params.resource else None,
            "scopes": list(params.scopes or ["ytagent"]),
            "created": time.time(),
        }
        oauth_store.save_pending(state, pending, time.time() + 600)
        return public_base_url() + "/oauth/login?" + urlencode({"state": state})

    def google_authorize_url(self, chat_state: str) -> str:
        if not oauth_store.get_pending(chat_state):
            raise HTTPException(400, "ChatGPT authorization state expired. Restart Connect account.")
        require_env("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "APP_SECRET")
        redirect_uri = get_redirect_uri()
        if not redirect_uri:
            raise RuntimeError("Set GOOGLE_REDIRECT_URI in Render.")
        google_state = secrets.token_urlsafe(32)
        oauth_store.save_google_flow(google_state, chat_state, time.time() + 600)
        scopes = [
            "openid",
            "email",
            "https://www.googleapis.com/auth/youtube.readonly",
            "https://www.googleapis.com/auth/yt-analytics.readonly",
            "https://www.googleapis.com/auth/youtube.force-ssl",
            "https://www.googleapis.com/auth/youtube.upload",
        ]
        params = {
            "client_id": env("GOOGLE_CLIENT_ID"),
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(scopes),
            "access_type": "offline",
            "prompt": "select_account consent",
            "include_granted_scopes": "true",
            "state": google_state,
        }
        return GOOGLE_AUTH + "?" + urlencode(params)

    async def finish_google_login(self, chat_state: str, subject: str) -> Response:
        pending = oauth_store.consume_pending(chat_state)
        if not pending:
            raise HTTPException(400, "ChatGPT login state expired or already used. Reconnect the account.")
        code = "ytac_" + secrets.token_urlsafe(32)
        auth_code = AuthorizationCode(
            code=code,
            client_id=pending["client_id"],
            redirect_uri=AnyHttpUrl(pending["redirect_uri"]),
            redirect_uri_provided_explicitly=pending["redirect_uri_provided_explicitly"],
            expires_at=time.time() + 300,
            scopes=pending["scopes"],
            code_challenge=pending["code_challenge"],
            resource=pending["resource"],
            subject=subject,
        )
        oauth_store.save_code(code, json.loads(auth_code.model_dump_json()), auth_code.expires_at)
        return RedirectResponse(
            construct_redirect_uri(pending["redirect_uri"], code=code, state=chat_state),
            status_code=302,
        )

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> AuthorizationCode | None:
        raw = oauth_store.get_code(authorization_code)
        if not raw:
            return None
        item = AuthorizationCode.model_validate(raw)
        if item.client_id != client.client_id or item.expires_at < time.time():
            return None
        return item

    def _sign_access_token(self, claims: dict[str, Any]) -> str:
        payload = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).decode().rstrip("=")
        signature = hmac.new(env("APP_SECRET").encode(), payload.encode(), hashlib.sha256).hexdigest()
        return payload + "." + signature

    def _decode_access_token(self, token: str) -> dict[str, Any] | None:
        try:
            payload, signature = token.split(".", 1)
            expected = hmac.new(env("APP_SECRET").encode(), payload.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, signature):
                return None
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            if claims.get("exp", 0) <= time.time():
                return None
            if claims.get("jti") and oauth_store.is_access_jti_revoked(str(claims["jti"])):
                return None
            if claims.get("iss") != public_base_url():
                return None
            return claims
        except Exception:
            return None

    def _issue_tokens(self, client_id: str, subject: str, scopes: list[str], resource: str | None) -> OAuthToken:
        now = int(time.time())
        access_exp = now + 3600
        jti = secrets.token_urlsafe(24)
        token = self._sign_access_token({
            "iss": public_base_url(),
            "sub": subject,
            "client_id": client_id,
            "scope": " ".join(scopes),
            "exp": access_exp,
            "aud": resource,
            "resource": resource,
            "jti": jti,
        })
        refresh = "ytr_" + secrets.token_urlsafe(48)
        refresh_exp = now + 90 * 24 * 3600
        oauth_store.save_refresh_token(refresh, client_id, subject, scopes, resource, refresh_exp)
        return OAuthToken(
            access_token=token,
            token_type="Bearer",
            expires_in=3600,
            scope=" ".join(scopes),
            refresh_token=refresh,
        )

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        raw = oauth_store.consume_code(authorization_code.code)
        if not raw:
            raise ValueError("Invalid, expired, or already-used authorization code.")
        stored = AuthorizationCode.model_validate(raw)
        if stored.expires_at < time.time() or stored.client_id != client.client_id or not stored.subject:
            raise ValueError("Authorization code does not belong to this client or user.")
        return self._issue_tokens(client.client_id, stored.subject, list(stored.scopes), stored.resource)

    async def load_access_token(self, token: str) -> AccessToken | None:
        claims = self._decode_access_token(token)
        if not claims:
            return None
        return AccessToken(
            token=token,
            client_id=claims.get("client_id", "chatgpt"),
            scopes=str(claims.get("scope", "")).split(),
            expires_at=int(claims["exp"]),
            resource=claims.get("resource"),
            subject=claims.get("sub"),
            claims=claims,
        )

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        row = oauth_store.get_refresh_token(refresh_token)
        if not row or row["client_id"] != client.client_id:
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=row["client_id"],
            scopes=row["scopes"],
            expires_at=int(row["expires_at"]),
            resource=row["resource"],
            subject=row["subject"],
        )

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        row = oauth_store.consume_refresh_token(refresh_token.token, client.client_id)
        if not row:
            raise ValueError("Refresh token is invalid, expired, or already used. Reconnect your YouTube account.")
        allowed = set(row["scopes"])
        requested = set(scopes or row["scopes"])
        if not requested.issubset(allowed):
            raise ValueError("Requested scopes exceed the original grant.")
        return self._issue_tokens(client.client_id, row["subject"], sorted(requested), row["resource"])

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        if isinstance(token, RefreshToken):
            oauth_store.revoke_refresh_token(token.token)
        else:
            claims = self._decode_access_token(token.token)
            if claims and claims.get("jti"):
                oauth_store.revoke_access_jti(str(claims["jti"]), float(claims.get("exp", time.time() + 3600)))


require_env("APP_SECRET", "TOKEN_ENCRYPTION_KEY")
base_url = public_base_url()
if not base_url.startswith("https://"):
    raise RuntimeError("PUBLIC_BASE_URL must use HTTPS.")
issuer = AnyHttpUrl(base_url)
oauth_provider = PersonalOAuthProvider()
auth_settings = AuthSettings(
    issuer_url=issuer,
    resource_server_url=AnyHttpUrl(base_url + "/mcp"),
    validate_token_resource=True,
    client_registration_options=ClientRegistrationOptions(
        enabled=True, valid_scopes=["ytagent"], default_scopes=["ytagent"],
    ),
    revocation_options=RevocationOptions(enabled=True),
    required_scopes=[],
    scopes_supported=["ytagent"],
)

mcp = FastMCP(
    "YouTube Agent",
    instructions=(
        "You are connected to the YouTube Agent MCP server. Preserve and follow the original "
        "eleven upstream skill guides: yt-audit, yt-chapters, yt-comment, yt-edit, yt-package, "
        "yt-plan, yt-retention, yt-script, yt-seo, yt-shorts, and yt-viral. Use run_creator_skill "
        "to load the exact original guide when applying a mode. Use the local scoring/lint/analysis "
        "tools when applicable. Public research tools use the YouTube Data API key; channel and "
        "analytics tools require each caller's linked Google account. Never invent metrics. "
        "Never directly mutate the channel from an MCP tool. For comments, metadata edits, and uploads, "
        "call the prepare_* tool to create a one-time approval link. The human owner must open that "
        "link in a browser and click the final confirmation button; only the web approval route executes "
        "the write. Draft first and never imply an action succeeded before the approval page confirms it."
    ),
    stateless_http=True,
    json_response=True,
    auth_server_provider=oauth_provider,
    auth=auth_settings,
)

# ---------- configuration and Google OAuth ----------
def signed_state(timestamp: int, nonce: str) -> str:
    message = f"{timestamp}.{nonce}"
    signature = hmac.new(env("APP_SECRET").encode(), message.encode(), hashlib.sha256).hexdigest()
    return f"{message}.{signature}"


def valid_state(state: str) -> bool:
    try:
        ts, nonce, signature = state.split(".", 2)
        if abs(int(time.time()) - int(ts)) > 600:
            return False
        expected = hmac.new(env("APP_SECRET").encode(), f"{ts}.{nonce}".encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)
    except Exception:
        return False


def get_redirect_uri() -> str:
    configured = env("GOOGLE_REDIRECT_URI")
    if configured:
        return configured
    base = public_base_url()
    return base + "/oauth/youtube/callback" if base else ""


REQUIRED_SKILLS = [
    "yt-audit", "yt-chapters", "yt-comment", "yt-edit", "yt-package", "yt-plan",
    "yt-retention", "yt-script", "yt-seo", "yt-shorts", "yt-viral",
]
REQUIRED_HELPERS = [
    "skills/yt-script/hookscore.py", "skills/yt-package/title.py",
    "skills/yt-edit/deadair.py", "skills/yt-chapters/chapters.py",
    "skills/yt-retention/retention.py", "skills/yt-viral/swipe.py",
]


async def health(_: Request):
    installed = [name for name in REQUIRED_SKILLS if (SKILLS / name / "SKILL.md").is_file()]
    missing_helpers = [name for name in REQUIRED_HELPERS if not (ROOT / name).is_file()]
    skills_ready = len(installed) == len(REQUIRED_SKILLS) and not missing_helpers
    try:
        oauth_storage_ready = oauth_store.healthcheck()
    except Exception:
        oauth_storage_ready = False
    missing_oauth_env = [
        name for name in ("APP_SECRET", "TOKEN_ENCRYPTION_KEY", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET")
        if not env(name)
    ]
    google_oauth_configured = (
        not missing_oauth_env
        and bool(get_redirect_uri())
    )
    ready = skills_ready and oauth_storage_ready and google_oauth_configured
    blockers = []
    if not skills_ready:
        blockers.append("One or more upstream skills or helper files are missing.")
    if not oauth_storage_ready:
        blockers.append("Persistent OAuth storage is unavailable; check DATABASE_URL.")
    if missing_oauth_env:
        blockers.append("Missing OAuth environment variables: " + ", ".join(missing_oauth_env))
    if not get_redirect_uri():
        blockers.append("Google callback URL is not configured.")
    return JSONResponse({
        "ok": True,
        "ready": ready,
        "service": "youtube-agent-mcp",
        "mcp": "/mcp",
        "upstream_skills_installed": skills_ready,
        "installed_skill_count": len(installed),
        "required_skill_count": len(REQUIRED_SKILLS),
        "installed_skills": installed,
        "missing_helpers": missing_helpers,
        "oauth_storage_ready": oauth_storage_ready,
        "multi_user_oauth": True,
        "google_oauth_configured": google_oauth_configured,
        "google_redirect_uri_configured": bool(get_redirect_uri()),
        "missing_oauth_environment_variables": missing_oauth_env,
        "blockers": blockers,
    })


WEB_CONNECT_STATE = "__youtube_agent_website_connect__"
DEFAULT_FRONTEND_URL = "https://mcpagent.web.app/"


def _website_connect_page(title: str, message: str, email: str = "", success: bool = False) -> HTMLResponse:
    frontend_url = env("FRONTEND_URL") or DEFAULT_FRONTEND_URL
    safe_title = html.escape(title)
    safe_message = html.escape(message)
    safe_email = html.escape(email)
    status_color = "#117a55" if success else "#a83232"
    email_line = f"<p><strong>Google account:</strong> {safe_email}</p>" if email else ""
    body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{safe_title} · YouTube Agent</title></head>
<body style="margin:0;background:#080b12;color:#f5f7fb;font:16px system-ui;min-height:100vh;display:grid;place-items:center">
<main style="width:min(600px,calc(100% - 40px));padding:32px;border:1px solid #293447;border-radius:18px;background:#101622">
<div style="font-size:12px;letter-spacing:2px;color:#ff7180;font-weight:800">YOUTUBE AGENT</div>
<h1 style="margin:12px 0 8px">{safe_title}</h1>
<p style="color:#aab5c6;line-height:1.7">{safe_message}</p>{email_line}
<p style="padding:12px 14px;border-left:3px solid {status_color};background:#151e2d;color:#d7deea">
{"Your Google refresh token was encrypted and stored for your account." if success else "No YouTube account was connected."}</p>
<a href="{html.escape(frontend_url, quote=True)}" style="display:inline-block;margin-top:12px;padding:12px 18px;border-radius:9px;background:#ed4960;color:white;text-decoration:none;font-weight:700">Return to YouTube Agent</a>
</main></body></html>"""
    response = HTMLResponse(body, status_code=200 if success else 400)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


async def oauth_start(request: Request):
    """Start the website's direct Google/YouTube account connection flow."""
    try:
        require_env("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "TOKEN_ENCRYPTION_KEY")
        redirect_uri = get_redirect_uri()
        if not redirect_uri:
            raise RuntimeError("Set GOOGLE_REDIRECT_URI to this service's /oauth/youtube/callback URL.")
        state = secrets.token_urlsafe(32)
        oauth_store.save_google_flow(state, WEB_CONNECT_STATE, time.time() + 600)
        scopes = [
            "openid",
            "email",
            "https://www.googleapis.com/auth/youtube.readonly",
            "https://www.googleapis.com/auth/yt-analytics.readonly",
            "https://www.googleapis.com/auth/youtube.force-ssl",
            "https://www.googleapis.com/auth/youtube.upload",
        ]
        params = {
            "client_id": env("GOOGLE_CLIENT_ID"),
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(scopes),
            "access_type": "offline",
            "prompt": "select_account consent",
            "include_granted_scopes": "true",
            "state": state,
        }
        return RedirectResponse(GOOGLE_AUTH + "?" + urlencode(params), status_code=302)
    except Exception as exc:
        return _website_connect_page(
            "YouTube connection is not ready",
            str(exc),
            success=False,
        )


async def oauth_callback(request: Request):
    google_state = request.query_params.get("state", "")
    chat_state = oauth_store.consume_google_flow(google_state)
    if not chat_state:
        return HTMLResponse("<h2>Google sign-in expired or was already used.</h2><p>Restart Connect account in ChatGPT.</p>", status_code=400)
    if request.query_params.get("error"):
        if chat_state == WEB_CONNECT_STATE:
            return _website_connect_page(
                "YouTube access was not granted",
                "Google did not grant YouTube access. You can return to the website and try again.",
                success=False,
            )
        return HTMLResponse("<h2>YouTube access was not granted.</h2><p>Return to ChatGPT and connect your Google account again.</p>", status_code=400)
    try:
        require_env("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "TOKEN_ENCRYPTION_KEY")
        code = request.query_params.get("code", "")
        if not code:
            raise RuntimeError("Google did not return an authorization code.")
        response = requests.post(GOOGLE_TOKEN, data={
            "code": code,
            "client_id": env("GOOGLE_CLIENT_ID"),
            "client_secret": env("GOOGLE_CLIENT_SECRET"),
            "redirect_uri": get_redirect_uri(),
            "grant_type": "authorization_code",
        }, timeout=30)
        response.raise_for_status()
        tokens = response.json()
        access = tokens.get("access_token")
        if not access:
            raise RuntimeError("Google did not return an access token.")
        profile_response = requests.get(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={"Authorization": "Bearer " + access},
            timeout=20,
        )
        profile_response.raise_for_status()
        profile = profile_response.json()
        google_sub = str(profile.get("sub") or "")
        if not google_sub:
            raise RuntimeError("Google did not return a stable account identifier.")
        email = str(profile.get("email") or "")
        subject = "google_" + hashlib.sha256(google_sub.encode()).hexdigest()
        existing = oauth_store.get_google_user(subject)
        refresh_token = tokens.get("refresh_token")
        if not refresh_token and not (existing and existing.get("refresh_token_enc")):
            raise RuntimeError(
                "Google did not issue offline access. Remove this app from Google Account → Security → Third-party connections, then reconnect and approve again."
            )
        stored_refresh = encrypt_google_refresh_token(refresh_token) if refresh_token else None
        granted_scopes = str(tokens.get("scope") or "").split()
        oauth_store.save_google_user(
            subject, google_sub, email, stored_refresh, granted_scopes
        )
        if chat_state == WEB_CONNECT_STATE:
            return _website_connect_page(
                "YouTube connected successfully",
                "Your Google account is connected to YouTube Agent. You can now use the same Google account when authorizing the MCP connection in a compatible assistant.",
                email=email,
                success=True,
            )
        return await oauth_provider.finish_google_login(chat_state, subject)
    except Exception as exc:
        return HTMLResponse(
            f"<h2>Google account connection failed</h2><pre>{html.escape(str(exc))}</pre><p>Return to ChatGPT and retry Connect account.</p>",
            status_code=500,
        )


# ---------- YouTube API helpers ----------
def current_subject() -> str | None:
    try:
        access = get_access_token()
    except Exception:
        return None
    if not access or not access.subject:
        return None
    return str(access.subject)


def auth_error_result(message: str = "Connect your Google/YouTube account to use this tool.") -> CallToolResult:
    metadata_url = public_base_url() + "/.well-known/oauth-protected-resource/mcp"
    challenge = (
        f'Bearer resource_metadata="{metadata_url}", '
        'error="insufficient_scope", '
        'error_description="Connect your Google account to access this YouTube channel."'
    )
    return CallToolResult(
        content=[TextContent(type="text", text=message)],
        structuredContent={},
        _meta={"mcp/www_authenticate": [challenge]},
        isError=True,
    )


def require_user_auth(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_subject():
            return auth_error_result()
        return fn(*args, **kwargs)
    return wrapped


def _token_cipher() -> Fernet:
    require_env("TOKEN_ENCRYPTION_KEY")
    key = hashlib.sha256(("youtube-agent-token-encryption:" + env("TOKEN_ENCRYPTION_KEY")).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt_google_refresh_token(token: str) -> str:
    return _token_cipher().encrypt(token.encode()).decode()


def decrypt_google_refresh_token(token: str) -> str:
    try:
        return _token_cipher().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError(
            "Stored YouTube credentials cannot be decrypted. Check TOKEN_ENCRYPTION_KEY; users may need to reconnect."
        ) from exc


_token_cache: dict[str, dict[str, Any]] = {}


def google_access_token(subject: str | None = None) -> str:
    require_env("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET")
    subject = subject or current_subject()
    if not subject:
        raise RuntimeError("A connected YouTube account is required.")
    account = oauth_store.get_google_user(subject)
    if not account or not account.get("refresh_token_enc"):
        raise RuntimeError("This ChatGPT connection has no active YouTube account. Reconnect Google in the plugin settings.")
    cached = _token_cache.get(subject)
    if cached and time.time() < cached["expires_at"] - 60:
        return str(cached["access_token"])
    refresh_token = decrypt_google_refresh_token(account["refresh_token_enc"])
    r = requests.post(GOOGLE_TOKEN, data={
        "client_id": env("GOOGLE_CLIENT_ID"),
        "client_secret": env("GOOGLE_CLIENT_SECRET"),
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
    }, timeout=30)
    if r.status_code in (400, 401):
        _token_cache.pop(subject, None)
        raise RuntimeError("Google rejected this user's refresh token. Reconnect the YouTube account and approve access again.")
    r.raise_for_status()
    payload = r.json()
    _token_cache[subject] = {
        "access_token": payload["access_token"],
        "expires_at": time.time() + int(payload.get("expires_in", 3600)),
    }
    if payload.get("refresh_token"):
        oauth_store.save_google_user(
            subject, account["google_sub"], account["email"],
            encrypt_google_refresh_token(payload["refresh_token"]), account.get("scopes", []),
        )
    return str(payload["access_token"])



def api_call(path: str, params: Optional[dict] = None, method: str = "GET", body: Optional[dict] = None, authenticated: bool = True, subject: str | None = None):
    headers = {"Accept": "application/json"}
    p = dict(params or {})
    if authenticated:
        headers["Authorization"] = "Bearer " + google_access_token(subject)
    else:
        require_env("YOUTUBE_API_KEY")
        p["key"] = env("YOUTUBE_API_KEY")
    r = requests.request(method, f"{YT_API}/{path.lstrip('/')}", params=p, json=body, headers=headers, timeout=45)
    if r.status_code >= 400:
        try: detail = r.json()
        except Exception: detail = r.text[:1000]
        raise RuntimeError(f"YouTube API {r.status_code}: {detail}")
    return r.json() if r.content else {}


def analytics_call(params: dict, subject: str | None = None):
    headers = {"Authorization": "Bearer " + google_access_token(subject), "Accept": "application/json"}
    r = requests.get(YT_ANALYTICS, params=params, headers=headers, timeout=45)
    if r.status_code >= 400:
        try: detail = r.json()
        except Exception: detail = r.text[:1000]
        raise RuntimeError(f"YouTube Analytics API {r.status_code}: {detail}")
    return r.json()


# Write actions are staged in persistent storage, bound to the authenticated
# Google subject, and executed only after the user confirms the one-time approval page.
def prepare_approval(action: str, payload: dict[str, Any], preview: dict[str, Any]) -> dict[str, Any]:
    subject = current_subject()
    if not subject:
        raise RuntimeError("Connect your YouTube account before preparing this action.")
    token = secrets.token_urlsafe(32)
    record = {
        "action": action, "payload": payload, "preview": preview,
        "subject": subject, "expires_at": time.time() + 900,
    }
    oauth_store.save_approval(token, record, record["expires_at"])
    url = public_base_url() + "/approve/" + token
    return {
        "status": "awaiting_manual_owner_approval",
        "approval_url": url,
        "expires_in_minutes": 15,
        "preview": preview,
        "instruction": "Open approval_url yourself and review the full action. Nothing has changed on YouTube yet. The action runs only after you press the confirm button on that page.",
    }


def date_range(start_date: str, end_date: str) -> None:
    date.fromisoformat(start_date); date.fromisoformat(end_date)
    if start_date > end_date:
        raise ValueError("start_date must not be after end_date")


def skill_text(skill_name: str) -> str:
    if not re.fullmatch(r"yt-[a-z-]+", skill_name):
        raise ValueError("Use one of the 11 yt-* skill names.")
    path = SKILLS / skill_name / "SKILL.md"
    if not path.exists():
        raise RuntimeError("Original upstream skills are not installed yet. Check Render build logs.")
    return path.read_text(encoding="utf-8")


# ---------- skill modes and original Python tools ----------
@mcp.tool()
def list_creator_skills() -> dict:
    """List the 11 original YouTube Agent skill modes and their original descriptions."""
    names = REQUIRED_SKILLS
    found = []
    for name in names:
        p = SKILLS / name / "SKILL.md"
        found.append({"name": name, "installed": p.exists(), "description": (p.read_text(encoding="utf-8")[:1200] if p.exists() else "Not installed; inspect Render build log.")})
    return {"source": "https://github.com/Jakeschincariol/youtube-agent-skill", "pinned_commit": "a2feb2104981a375ffd4f87ee04f4f5344ac43c6", "skills": found}


@mcp.tool()
def run_creator_skill(skill_name: str, brief: str, voice_profile: str = "") -> str:
    """Load an exact original skill guide. Use the guide to create the requested draft; no upload occurs."""
    guide = skill_text(skill_name)
    voice = voice_profile.strip() or "No custom voice profile supplied. Ask for examples only when the task truly requires voice matching."
    return f"ORIGINAL UPSTREAM SKILL GUIDE\n\n{guide}\n\nCREATOR VOICE PROFILE\n{voice}\n\nUSER BRIEF\n{brief}\n\nApply this workflow in the assistant response. Do not invent metrics. Draft only; do not publish."


def run_original_script(rel_path: str, args: list[str], input_text: Optional[str] = None) -> str:
    path = ROOT / rel_path
    if not path.exists():
        raise RuntimeError(f"Upstream utility missing: {rel_path}")
    with tempfile.TemporaryDirectory(prefix="ytagent-") as td:
        cmd_args = list(args)
        if input_text is not None:
            suffix = ".csv" if "retention" in rel_path else (".json" if "swipe" in rel_path else ".srt")
            source = Path(td) / ("input" + suffix)
            source.write_text(input_text, encoding="utf-8")
            cmd_args.insert(0, str(source))
        p = subprocess.run([sys.executable, str(path), *cmd_args], capture_output=True, text=True, timeout=30, cwd=str(path.parent))
        if p.returncode != 0:
            raise ValueError((p.stderr or p.stdout or "Utility failed").strip()[-2500:])
        return p.stdout.strip()


@mcp.tool()
def score_youtube_hook(hook: str) -> str:
    """Run the upstream hookscore.py heuristic on one hook. This is not a view predictor."""
    return run_original_script("skills/yt-script/hookscore.py", ["--hook", hook])


@mcp.tool()
def lint_title_thumbnail(title: str, thumbnail_text: str = "") -> str:
    """Run the upstream title/thumbnail pairing linter, including mobile and desktop truncation checks."""
    args = ["--title", title]
    if thumbnail_text: args += ["--thumb", thumbnail_text]
    return run_original_script("skills/yt-package/title.py", args)


@mcp.tool()
def make_edit_decision_list(transcript_srt_vtt_or_whisper_json: str, dead_air_floor_seconds: float = 0.45) -> str:
    """Run upstream deadair.py on timestamped SRT, VTT, or Whisper JSON. It does not modify video files."""
    return run_original_script("skills/yt-edit/deadair.py", ["--floor", str(dead_air_floor_seconds)], transcript_srt_vtt_or_whisper_json)


@mcp.tool()
def draft_video_chapters(transcript_srt_vtt_or_whisper_json: str, target_chapters: int = 7) -> str:
    """Run upstream chapters.py and validate YouTube's 00:00, 3+ chapters, and 10-second minimum rules."""
    return run_original_script("skills/yt-chapters/chapters.py", ["--target", str(target_chapters)], transcript_srt_vtt_or_whisper_json)


@mcp.tool()
def analyze_retention_export(retention_csv: str, duration_seconds: Optional[int] = None, transcript_srt: str = "") -> str:
    """Run upstream retention.py on a YouTube Studio CSV export; optionally align drops to transcript text."""
    args: list[str] = []
    if duration_seconds is not None: args += ["--duration", str(duration_seconds)]
    with tempfile.TemporaryDirectory(prefix="ytret-", dir=None) as td:
        csv_path = Path(td) / "retention.csv"; csv_path.write_text(retention_csv, encoding="utf-8")
        args.insert(0, str(csv_path))
        if transcript_srt:
            tr_path = Path(td) / "transcript.srt"; tr_path.write_text(transcript_srt, encoding="utf-8")
            args += ["--transcript", str(tr_path)]
        p = subprocess.run([sys.executable, str(ROOT / "skills/yt-retention/retention.py"), *args], capture_output=True, text=True, timeout=30)
        if p.returncode: raise ValueError((p.stderr or p.stdout)[-2500:])
        return p.stdout.strip()


@mcp.tool()
def rank_niche_outliers(collected_videos_json: str, minimum_channel_multiple: float = 1.5) -> str:
    """Run upstream swipe.py on user-collected public video listings; requires 4+ videos per channel."""
    with tempfile.TemporaryDirectory(prefix="ytviral-") as td:
        source = Path(td) / "collected.json"; source.write_text(collected_videos_json, encoding="utf-8")
        p = subprocess.run([sys.executable, str(ROOT / "skills/yt-viral/swipe.py"), str(source), "--min", str(minimum_channel_multiple)], capture_output=True, text=True, timeout=30)
        if p.returncode: raise ValueError((p.stderr or p.stdout)[-2500:])
        return p.stdout.strip()


# ---------- public YouTube discovery/research ----------
@mcp.tool()
def search_youtube_videos(query: str, max_results: int = 10, order: str = "relevance", published_after: str = "", region_code: str = "") -> dict:
    """Search public YouTube listings. Needs YOUTUBE_API_KEY; use public data only, never scrape or log in."""
    n = max(1, min(int(max_results), 25))
    params: dict[str, Any] = {"part": "snippet", "q": query, "type": "video", "maxResults": n, "order": order}
    if published_after: params["publishedAfter"] = published_after
    if region_code: params["regionCode"] = region_code.upper()
    result = api_call("search", params, authenticated=False)
    ids = [x.get("id", {}).get("videoId") for x in result.get("items", []) if x.get("id", {}).get("videoId")]
    stats = api_call("videos", {"part": "statistics,contentDetails,snippet", "id": ",".join(ids)}, authenticated=False) if ids else {"items": []}
    return {"videos": stats.get("items", []), "result_count": len(ids), "note": "Public listings only. View counts are a snapshot and can change."}


@mcp.tool()
def get_public_video_details(video_id: str) -> dict:
    """Retrieve public video title, channel, duration, views, likes, and comment counts. Needs YOUTUBE_API_KEY."""
    return api_call("videos", {"part": "snippet,statistics,contentDetails,status", "id": video_id}, authenticated=False)


@mcp.tool()
def get_public_channel_details(channel_id: str = "", handle: str = "") -> dict:
    """Retrieve public channel details by channel ID or @handle. Needs YOUTUBE_API_KEY."""
    if not channel_id and not handle: raise ValueError("Provide channel_id or handle.")
    params: dict[str, Any] = {"part": "snippet,statistics,contentDetails"}
    if channel_id: params["id"] = channel_id
    else: params["forHandle"] = handle.lstrip("@")
    return api_call("channels", params, authenticated=False)


@mcp.tool()
def get_public_channel_recent_videos(channel_id: str, max_results: int = 20) -> dict:
    """Fetch recent public uploads for a channel using its uploads playlist. Needs YOUTUBE_API_KEY."""
    c = api_call("channels", {"part": "contentDetails", "id": channel_id}, authenticated=False).get("items", [])
    if not c: raise ValueError("Channel not found.")
    playlist = c[0]["contentDetails"]["relatedPlaylists"]["uploads"]
    rows = api_call("playlistItems", {"part": "snippet,contentDetails", "playlistId": playlist, "maxResults": max(1, min(max_results, 50))}, authenticated=False)
    ids = [x.get("contentDetails", {}).get("videoId") for x in rows.get("items", [])]
    return api_call("videos", {"part": "snippet,statistics,contentDetails", "id": ",".join(ids)}, authenticated=False) if ids else {"items": []}


# ---------- authenticated channel, analytics and comments ----------
@mcp.tool(meta={"securitySchemes": [{"type": "oauth2", "scopes": ["ytagent"]}], "openai/profile": True})
@require_user_auth
def get_my_youtube_profile() -> CallToolResult:
    """Return the stable identity and display details for the connected Google account."""
    subject = current_subject()
    account = oauth_store.get_google_user(subject) if subject else None
    if not account:
        raise RuntimeError("No linked Google account exists for this ChatGPT connection.")
    channels = api_call("channels", {"part": "snippet", "mine": "true"}, subject=subject).get("items", [])
    channel_name = channels[0].get("snippet", {}).get("title", "") if channels else ""
    profile = {"id": subject}
    if channel_name:
        profile["name"] = channel_name
        profile["nickname"] = channel_name
    if account.get("email"):
        profile["email"] = account["email"]
        if not channel_name:
            profile["nickname"] = account["email"]
    encoded = json.dumps(profile, ensure_ascii=False, separators=(",", ":"))
    return CallToolResult(
        content=[TextContent(type="text", text=encoded)],
        structuredContent=profile,
    )


@mcp.tool(meta={"securitySchemes": [{"type": "oauth2", "scopes": ["ytagent"]}]})
@require_user_auth
def get_my_youtube_channel() -> dict:
    """Read the YouTube channel linked to this ChatGPT connection."""
    return api_call("channels", {"part": "snippet,statistics,contentDetails", "mine": "true"})


@mcp.tool(meta={"securitySchemes": [{"type": "oauth2", "scopes": ["ytagent"]}]})
@require_user_auth
def get_my_recent_youtube_videos(max_results: int = 20) -> dict:
    """Read recent uploads from the YouTube channel linked to this ChatGPT connection."""
    c = api_call("channels", {"part": "contentDetails", "mine": "true"}).get("items", [])
    if not c: raise ValueError("No YouTube channel returned for this Google account.")
    playlist = c[0]["contentDetails"]["relatedPlaylists"]["uploads"]
    rows = api_call("playlistItems", {"part": "snippet,contentDetails", "playlistId": playlist, "maxResults": max(1, min(max_results, 50))})
    ids = [x.get("contentDetails", {}).get("videoId") for x in rows.get("items", [])]
    return api_call("videos", {"part": "snippet,statistics,contentDetails,status", "id": ",".join(ids)}) if ids else {"items": []}


@mcp.tool(meta={"securitySchemes": [{"type": "oauth2", "scopes": ["ytagent"]}]})
@require_user_auth
def get_my_channel_analytics(start_date: str, end_date: str) -> dict:
    """Read channel-level YouTube Analytics totals by day. Dates must be YYYY-MM-DD."""
    date_range(start_date, end_date)
    return analytics_call({"ids": "channel==MINE", "startDate": start_date, "endDate": end_date,
        "metrics": "views,estimatedMinutesWatched,averageViewDuration,averageViewPercentage,subscribersGained,subscribersLost",
        "dimensions": "day", "sort": "day"})


@mcp.tool(meta={"securitySchemes": [{"type": "oauth2", "scopes": ["ytagent"]}]})
@require_user_auth
def get_video_analytics(video_id: str, start_date: str, end_date: str) -> dict:
    """Read video-level views, watch time, average duration/percentage, and subscriber changes."""
    date_range(start_date, end_date)
    return analytics_call({"ids": "channel==MINE", "startDate": start_date, "endDate": end_date,
        "metrics": "views,estimatedMinutesWatched,averageViewDuration,averageViewPercentage,likes,comments,shares,subscribersGained",
        "filters": f"video=={video_id}", "dimensions": "day", "sort": "day"})


@mcp.tool(meta={"securitySchemes": [{"type": "oauth2", "scopes": ["ytagent"]}]})
@require_user_auth
def get_video_audience_retention(video_id: str, start_date: str, end_date: str) -> dict:
    """Fetch YouTube's audienceWatchRatio and relativeRetentionPerformance by elapsed-video-time ratio."""
    date_range(start_date, end_date)
    return analytics_call({"ids": "channel==MINE", "startDate": start_date, "endDate": end_date,
        "metrics": "audienceWatchRatio,relativeRetentionPerformance", "filters": f"video=={video_id}",
        "dimensions": "elapsedVideoTimeRatio", "sort": "elapsedVideoTimeRatio"})


@mcp.tool(meta={"securitySchemes": [{"type": "oauth2", "scopes": ["ytagent"]}]})
@require_user_auth
def list_video_comments(video_id: str, max_results: int = 30) -> dict:
    """Read recent public comments on an owned video. Requires YouTube OAuth."""
    return api_call("commentThreads", {"part": "snippet,replies", "videoId": video_id, "maxResults": max(1, min(max_results, 100)), "order": "time", "textFormat": "plainText"})


@mcp.tool(meta={"securitySchemes": [{"type": "oauth2", "scopes": ["ytagent"]}]})
@require_user_auth
def prepare_youtube_comment_reply(parent_comment_id: str, reply_text: str) -> dict:
    """Prepare a YouTube comment reply. Returns a one-time browser approval link; does not post yet."""
    text = reply_text.strip()
    if not text or len(text) > 10000:
        raise ValueError("Reply text must be 1–10,000 characters.")
    return prepare_approval("comment_reply", {
        "parent_comment_id": parent_comment_id, "reply_text": text,
    }, {"action": "Post a reply to a YouTube comment", "parent_comment_id": parent_comment_id,
        "reply_text": text})


@mcp.tool(meta={"securitySchemes": [{"type": "oauth2", "scopes": ["ytagent"]}]})
@require_user_auth
def prepare_my_video_metadata_update(video_id: str, title: str = "", description: str = "", tags: Optional[list[str]] = None,
                                     category_id: str = "", privacy_status: str = "") -> dict:
    """Prepare a video metadata/privacy edit. Returns a one-time browser approval link; does not edit yet."""
    existing = api_call("videos", {"part": "snippet,status", "id": video_id}).get("items", [])
    if not existing:
        raise ValueError("Video not found or not owned by this channel.")
    old = existing[0]
    old_snippet = old.get("snippet", {})
    snippet = {
        "title": title or old_snippet.get("title", ""),
        "description": description if description else old_snippet.get("description", ""),
        "categoryId": category_id or old_snippet.get("categoryId", "22"),
        "tags": tags if tags is not None else old_snippet.get("tags", []),
    }
    old_status = old.get("status", {})
    status = {"privacyStatus": old_status.get("privacyStatus", "private"),
              "selfDeclaredMadeForKids": bool(old_status.get("selfDeclaredMadeForKids", False))}
    if privacy_status:
        if privacy_status not in {"private", "unlisted", "public"}:
            raise ValueError("privacy_status must be private, unlisted, or public")
        status["privacyStatus"] = privacy_status
    body = {"id": video_id, "snippet": snippet, "status": status}
    preview = {
        "action": "Update YouTube video metadata",
        "video_id": video_id,
        "old_title": old_snippet.get("title", ""), "new_title": snippet["title"],
        "new_description": snippet["description"], "new_tags": snippet["tags"],
        "old_privacy_status": old_status.get("privacyStatus", "unknown"),
        "new_privacy_status": status["privacyStatus"],
    }
    return prepare_approval("video_metadata", {"body": body, "video_id": video_id}, preview)


def perform_youtube_upload(payload: dict[str, Any], subject: str) -> dict:
    video_url = payload["video_url"]
    validate_public_https_url(video_url)
    with requests.get(video_url, stream=True, timeout=60, allow_redirects=False) as download:
        download.raise_for_status()
        length = int(download.headers.get("Content-Length", "0") or 0)
        if length and length > MAX_UPLOAD_BYTES:
            raise ValueError(f"Video exceeds the configured {MAX_UPLOAD_BYTES // (1024*1024)} MB upload limit.")
        content_type = download.headers.get("Content-Type", "video/mp4").split(";")[0]
        if not content_type.startswith("video/"):
            raise ValueError("The URL did not return a video content type.")
        with tempfile.NamedTemporaryFile(prefix="yt-upload-", suffix=".video", delete=True) as tmp:
            total = 0
            for chunk in download.iter_content(chunk_size=1024*1024):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise ValueError(f"Video exceeded the {MAX_UPLOAD_BYTES // (1024*1024)} MB upload limit while downloading.")
                tmp.write(chunk)
            tmp.flush(); tmp.seek(0)
            metadata = {"snippet": {"title": payload["title"], "description": payload["description"],
                                    "categoryId": payload["category_id"], "tags": payload["tags"]},
                        "status": {"privacyStatus": payload["privacy_status"], "selfDeclaredMadeForKids": False}}
            headers = {"Authorization": "Bearer " + google_access_token(subject), "Content-Type": "application/json",
                       "X-Upload-Content-Type": content_type, "X-Upload-Content-Length": str(total)}
            init = requests.post("https://www.googleapis.com/upload/youtube/v3/videos?uploadType=resumable&part=snippet,status",
                                 headers=headers, json=metadata, timeout=45)
            if init.status_code >= 400:
                raise RuntimeError(f"YouTube upload initialization failed: {init.text[:1200]}")
            upload_url = init.headers.get("Location")
            if not upload_url:
                raise RuntimeError("YouTube did not return a resumable upload URL.")
            put = requests.put(upload_url, data=tmp, headers={"Content-Type": content_type, "Content-Length": str(total)}, timeout=600)
            if put.status_code >= 400:
                raise RuntimeError(f"YouTube upload failed: {put.text[:1200]}")
            uploaded = put.json()
            return {"uploaded": True, "video_id": uploaded.get("id"),
                    "title": uploaded.get("snippet", {}).get("title"),
                    "privacy_status": payload["privacy_status"],
                    "note": "The upload was submitted to YouTube. Check processing status in YouTube Studio."}


@mcp.tool(meta={"securitySchemes": [{"type": "oauth2", "scopes": ["ytagent"]}]})
@require_user_auth
def prepare_youtube_video_upload(video_url: str, title: str, description: str = "", tags: Optional[list[str]] = None,
                                 category_id: str = "22", privacy_status: str = "private") -> dict:
    """Prepare a video upload from a direct public HTTPS file URL. Returns a browser approval link; nothing uploads yet. Private by default; max 350 MB on Free Render."""
    if privacy_status not in {"private", "unlisted", "public"}:
        raise ValueError("privacy_status must be private, unlisted, or public")
    if not title.strip():
        raise ValueError("Video title is required.")
    validate_public_https_url(video_url)
    payload = {"video_url": video_url, "title": title.strip(), "description": description,
               "tags": tags or [], "category_id": category_id, "privacy_status": privacy_status}
    host = urlparse(video_url).hostname or "unknown host"
    preview = {"action": "Upload a video to YouTube", "source_host": host, "title": payload["title"],
               "description": description, "tags": tags or [], "privacy_status": privacy_status,
               "max_upload_mb": MAX_UPLOAD_BYTES // (1024*1024)}
    return prepare_approval("video_upload", payload, preview)


# ---------- ASGI app ----------
app = mcp.streamable_http_app()


async def root(_: Request):
    base = public_base_url()
    return JSONResponse({
        "ok": True,
        "service": "youtube-agent-mcp",
        "mcp": base + "/mcp",
        "health": base + "/healthz",
        "connect_youtube": base + "/oauth/youtube/start",
    })


async def oauth_server_metadata(_: Request):
    base = public_base_url()
    return JSONResponse({
        "issuer": base,
        "authorization_endpoint": base + "/authorize",
        "token_endpoint": base + "/token",
        "registration_endpoint": base + "/register",
        "revocation_endpoint": base + "/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": [
            "none", "client_secret_post", "client_secret_basic"
        ],
        "revocation_endpoint_auth_methods_supported": [
            "none", "client_secret_post", "client_secret_basic"
        ],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["ytagent"],
        "authorization_response_iss_parameter_supported": False,
    }, headers={"Cache-Control": "public, max-age=3600"})


async def mcp_oauth_login(request: Request):
    try:
        google_url = oauth_provider.google_authorize_url(request.query_params.get("state", ""))
        return RedirectResponse(google_url, status_code=302)
    except Exception as exc:
        return HTMLResponse(
            f"<h2>Google sign-in could not start</h2><pre>{html.escape(str(exc))}</pre>",
            status_code=400,
        )

async def mcp_oauth_login_callback(request: Request):
    return HTMLResponse("Google sign-in completes at the registered callback. Return to ChatGPT.", status_code=410)


def render_approval_page(token: str, record: dict[str, Any], message: str = "") -> HTMLResponse:
    preview = html.escape(json.dumps(record["preview"], indent=2, ensure_ascii=False))
    safe_token = html.escape(token, quote=True)
    body = f"""<!doctype html><meta name='viewport' content='width=device-width,initial-scale=1'>
    <title>Approve YouTube action</title><main style='font:16px system-ui;max-width:760px;margin:36px auto;padding:20px'>
    <h1>Review YouTube action</h1><p>This page is the final approval gate. Nothing has happened yet.</p>
    <pre style='white-space:pre-wrap;overflow-wrap:anywhere;background:#f2f2f2;color:#111;padding:16px;border-radius:8px'>{preview}</pre>
    <p>{html.escape(message)}</p><form method='post' action='/approve/{safe_token}'>
    <button style='padding:14px 20px;font-size:16px;background:#b91c1c;color:white;border:0;border-radius:8px'>Confirm and execute this YouTube action</button>
    </form><p>Approval link expires in 15 minutes and can be used only once. Close this page to cancel.</p></main>"""
    response = HTMLResponse(body)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


async def approve_action(request: Request):
    token = request.path_params.get("token", "")
    record = oauth_store.get_approval(token)
    if not record or record["expires_at"] < time.time():
        # Expired approval records are not executed; the browser link can be prepared again.
        return HTMLResponse("<h2>Approval link expired or already used.</h2><p>Prepare the action again in ChatGPT.</p>", status_code=410)
    if request.method == "GET":
        return render_approval_page(token, record)
    # Consume before executing so retries or concurrent clicks cannot duplicate a write.
    record = oauth_store.consume_approval(token)
    if not record:
        return HTMLResponse("<h2>Approval link already used.</h2>", status_code=410)
    try:
        payload = record["payload"]
        if record["action"] == "comment_reply":
            result = api_call("comments", {"part": "snippet"}, method="POST", subject=record["subject"],
                body={"snippet": {"parentId": payload["parent_comment_id"], "textOriginal": payload["reply_text"]}})
            summary = {"posted": True, "comment_id": result.get("id"), "text": payload["reply_text"]}
        elif record["action"] == "video_metadata":
            result = api_call("videos", {"part": "snippet,status"}, method="PUT", body=payload["body"], subject=record["subject"])
            summary = {"updated": True, "video_id": payload["video_id"],
                       "title": result.get("snippet", {}).get("title"),
                       "privacy_status": result.get("status", {}).get("privacyStatus")}
        elif record["action"] == "video_upload":
            summary = perform_youtube_upload(payload, record["subject"])
        else:
            raise ValueError("Unknown approval action.")
        output = html.escape(json.dumps(summary, indent=2, ensure_ascii=False))
        return HTMLResponse(f"<main style='font:16px system-ui;max-width:760px;margin:36px auto;padding:20px'><h1>Action submitted</h1><pre style='white-space:pre-wrap;overflow-wrap:anywhere'>{output}</pre><p>Check YouTube Studio for processing or final visibility.</p></main>")
    except Exception as exc:
        return HTMLResponse(f"<main style='font:16px system-ui;max-width:760px;margin:36px auto;padding:20px'><h1>Action failed</h1><pre>{html.escape(str(exc))}</pre><p>The approval was consumed to prevent duplicate writes. Prepare it again after correcting the issue.</p></main>", status_code=500)

app.router.routes.insert(0, Route("/", root, methods=["GET", "HEAD"]))
app.router.routes.insert(1, Route("/.well-known/oauth-authorization-server", oauth_server_metadata, methods=["GET"]))
app.router.routes.insert(1, Route("/healthz", health, methods=["GET"]))
app.router.routes.insert(1, Route("/oauth/login", mcp_oauth_login, methods=["GET"]))
app.router.routes.insert(2, Route("/oauth/login/callback", mcp_oauth_login_callback, methods=["POST"]))
app.router.routes.insert(3, Route("/approve/{token}", approve_action, methods=["GET", "POST"]))
app.router.routes.insert(4, Route("/oauth/youtube/start", oauth_start, methods=["GET"]))
app.router.routes.insert(5, Route("/oauth/youtube/callback", oauth_callback, methods=["GET"]))

# Per-tool security metadata enables anonymous public research alongside OAuth-only channel tools.
OAUTH_ONLY_SECURITY_SCHEMES = [{"type": "oauth2", "scopes": ["ytagent"]}]
NOAUTH_SECURITY_SCHEMES = [{"type": "noauth"}]
PRIVATE_TOOL_NAMES = {
    "get_my_youtube_profile",
    "get_my_youtube_channel",
    "get_my_recent_youtube_videos",
    "get_my_channel_analytics",
    "get_video_analytics",
    "get_video_audience_retention",
    "list_video_comments",
    "prepare_youtube_comment_reply",
    "prepare_my_video_metadata_update",
    "prepare_youtube_video_upload",
}


@mcp._mcp_server.list_tools()
async def _list_tools_with_security_schemes():
    listed = await mcp.list_tools()
    result = []
    for tool in listed:
        schemes = OAUTH_ONLY_SECURITY_SCHEMES if tool.name in PRIVATE_TOOL_NAMES else NOAUTH_SECURITY_SCHEMES
        meta = dict(tool.meta or {})
        meta.pop("securitySchemes", None)
        update = {"meta": meta, "securitySchemes": schemes}
        if tool.name == "get_my_youtube_profile":
            meta["openai/profile"] = True
            update["meta"] = meta
            update["outputSchema"] = {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "id": {"type": "string", "minLength": 1, "pattern": r"\S"},
                    "name": {"type": "string"},
                    "email": {"type": "string"},
                    "nickname": {"type": "string"},
                },
                "required": ["id"],
                "additionalProperties": False,
            }
        result.append(tool.model_copy(update=update))
    return result
