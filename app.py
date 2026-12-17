import os
import sys
import json
import hmac
import base64
import hashlib
import secrets
import subprocess
import tempfile
import contextvars
import time
from functools import wraps
from pathlib import Path
from contextlib import asynccontextmanager
from urllib.parse import urlencode, quote, urlsplit, parse_qs

import requests
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent

import oauth_store


VERSION = "2.0.0"
ISSUER = (os.getenv("MCP_PUBLIC_BASE_URL") or "https://youtube-agent-mcp-oauth-staging.onrender.com").strip().rstrip("/")
MCP_RESOURCE = (os.getenv("MCP_RESOURCE_URL") or (ISSUER + "/mcp")).strip()
FRONTEND = (os.getenv("FRONTEND_URL") or "https://mcpagent.web.app").strip().rstrip("/")
GOOGLE_SCOPE = "openid email profile https://www.googleapis.com/auth/youtube.readonly https://www.googleapis.com/auth/youtube https://www.googleapis.com/auth/youtube.force-ssl https://www.googleapis.com/auth/youtube.upload https://www.googleapis.com/auth/yt-analytics.readonly https://www.googleapis.com/auth/yt-analytics-monetary.readonly https://www.googleapis.com/auth/youtubepartner"
MCP_SCOPES = {"youtube.readonly", "youtube", "youtube.force-ssl", "youtube.upload", "yt-analytics.readonly", "yt-analytics-monetary.readonly", "youtubepartner"}
SESSION_MAX_AGE = 30 * 24 * 60 * 60
ACCESS_MAX_AGE = 60 * 60
SKILLS_ROOT = Path(os.getenv("YOUTUBE_SKILLS_DIR") or (Path(__file__).resolve().parent / "vendor" / "youtube-agent-skill"))
CURRENT_MCP_SESSION = contextvars.ContextVar("current_mcp_session", default=None)


def sign(salt):
    secret = (os.getenv("APP_SECRET") or "").strip()
    if len(secret) < 32:
        raise RuntimeError("APP_SECRET must be set to a persistent secret of at least 32 characters.")
    return URLSafeTimedSerializer(secret, salt=salt)


def google_client_id():
    return (os.getenv("GOOGLE_CLIENT_ID") or os.getenv("GOOGLE_OAUTH_CLIENT_ID") or "").strip()


def google_client_secret():
    return (os.getenv("GOOGLE_CLIENT_SECRET") or os.getenv("GOOGLE_OAUTH_CLIENT_SECRET") or "").strip()


def google_redirect_uri():
    return (os.getenv("GOOGLE_REDIRECT_URI") or "").strip()


def public_profile(user):
    return {
        "name": user.get("name") or "Google account",
        "email": user.get("email") or "",
        "picture": user.get("picture") or "",
    }


def frontend_error(message):
    return RedirectResponse(FRONTEND + "/?oauth_error=" + quote(str(message)[:220], safe=""), status_code=303)


def google_channels(access_token):
    response = requests.get(
        "https://www.googleapis.com/youtube/v3/channels",
        params={"part": "snippet,statistics,contentDetails", "mine": "true", "maxResults": 50},
        headers={"Authorization": "Bearer " + access_token},
        timeout=25,
    )
    data = response.json()
    if response.status_code >= 400:
        raise RuntimeError(data.get("error", {}).get("message") or "YouTube Data API rejected the channel request.")
    return data.get("items") or []


def start_google_login(state_payload):
    if not google_client_id() or not google_client_secret() or not google_redirect_uri():
        raise HTTPException(status_code=503, detail="Google OAuth credentials or GOOGLE_REDIRECT_URI are missing from Render.")
    state = sign("yt-google-state").dumps(state_payload)
    params = {
        "client_id": google_client_id(),
        "redirect_uri": google_redirect_uri(),
        "response_type": "code",
        "scope": GOOGLE_SCOPE,
        "access_type": "offline",
        "include_granted_scopes": "true",
        "prompt": "consent",
        "state": state,
    }
    return RedirectResponse("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params), status_code=302)


def exchange_google_code(code):
    response = requests.post(
        "https://oauth2.googleapis.com/token",
        data={
            "code": code,
            "client_id": google_client_id(),
            "client_secret": google_client_secret(),
            "redirect_uri": google_redirect_uri(),
            "grant_type": "authorization_code",
        },
        timeout=25,
    )
    tokens = response.json()
    if response.status_code >= 400 or not tokens.get("access_token"):
        raise RuntimeError(tokens.get("error_description") or "Google could not complete authorization.")
    profile_response = requests.get(
        "https://openidconnect.googleapis.com/v1/userinfo",
        headers={"Authorization": "Bearer " + tokens["access_token"]},
        timeout=20,
    )
    if profile_response.status_code >= 400:
        raise RuntimeError("Google account details could not be read.")
    profile = profile_response.json()
    user_id = str(profile.get("sub") or "")
    email = str(profile.get("email") or "").lower()
    if not user_id or not email:
        raise RuntimeError("Google did not return a valid account identity.")
    channels = google_channels(tokens["access_token"])
    if not channels:
        raise RuntimeError("This Google account has no YouTube channel available.")
    oauth_store.ensure_schema()
    user_id = oauth_store.save_user(
        user_id,
        email,
        str(profile.get("name") or ""),
        str(profile.get("picture") or ""),
        channels,
        tokens.get("refresh_token"),
    )
    return user_id, channels


def client_metadata(client_id):
    if client_id.startswith("https://"):
        parsed = urlsplit(client_id)
        if (
            parsed.scheme != "https"
            or parsed.netloc.lower() != "chatgpt.com"
            or not parsed.path.startswith("/oauth/")
            or not parsed.path.endswith("/client.json")
            or parsed.query
            or parsed.fragment
        ):
            raise HTTPException(status_code=400, detail="Unsupported Client ID Metadata Document URL.")
        try:
            response = requests.get(client_id, timeout=10, allow_redirects=False)
            response.raise_for_status()
            metadata = response.json()
        except Exception:
            raise HTTPException(status_code=400, detail="ChatGPT client metadata could not be retrieved.")
        redirects = metadata.get("redirect_uris")
        if metadata.get("client_id") != client_id:
            raise HTTPException(status_code=400, detail="Client metadata must contain the exact client_id URL.")
        if not isinstance(redirects, list) or not redirects or not all(
            isinstance(uri, str) and is_safe_redirect(uri) for uri in redirects
        ):
            raise HTTPException(status_code=400, detail="Client metadata contains invalid redirect_uris.")
        return {
            "client_id": client_id,
            "client_name": metadata.get("client_name") or "ChatGPT",
            "redirect_uris": redirects,
        }
    try:
        return sign("mcp-dcr-client").loads(client_id, max_age=5 * 365 * 24 * 60 * 60)
    except (BadSignature, SignatureExpired):
        raise HTTPException(status_code=400, detail="Unknown or expired OAuth client_id.")


def is_safe_redirect(uri):
    try:
        parsed = urlsplit(uri)
    except Exception:
        return False
    if parsed.scheme == "https" and parsed.netloc and not parsed.username and not parsed.password:
        return True
    return parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}


def normalize_scope(scope):
    requested = set((scope or "youtube.readonly").split())
    if not requested.issubset(MCP_SCOPES):
        raise HTTPException(status_code=400, detail="Unsupported OAuth scope requested.")
    requested.add("youtube.readonly")
    return " ".join(sorted(requested))


def pkce_challenge(verifier):
    try:
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid PKCE verifier.")
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def decode_access_token(token):
    try:
        data = sign("mcp-access-token").loads(token, max_age=ACCESS_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    if data.get("iss") != ISSUER or data.get("aud") != MCP_RESOURCE or "youtube.readonly" not in (data.get("scope") or "").split():
        return None
    if not oauth_store.get_session_user(data.get("sid") or ""):
        return None
    return data


def google_access_token(session_id):
    refresh_token = oauth_store.get_refresh_token(session_id)
    if not refresh_token:
        raise RuntimeError("No Google refresh token is stored. Reconnect your YouTube account.")
    response = requests.post(
        "https://oauth2.googleapis.com/token",
        data={
            "client_id": google_client_id(),
            "client_secret": google_client_secret(),
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        },
        timeout=25,
    )
    tokens = response.json()
    if response.status_code >= 400 or not tokens.get("access_token"):
        raise RuntimeError(tokens.get("error_description") or "Google could not refresh the YouTube permission.")
    return tokens["access_token"]


def yt_api(session_id, endpoint, params):
    token = google_access_token(session_id)
    response = requests.get(
        "https://www.googleapis.com/youtube/v3/" + endpoint,
        params=params,
        headers={"Authorization": "Bearer " + token},
        timeout=30,
    )
    data = response.json()
    if response.status_code >= 400:
        raise RuntimeError(data.get("error", {}).get("message") or "YouTube Data API request failed.")
    return data



def google_api_request(session_id, method, url, params=None, json_body=None):
    """Call a fixed Google YouTube/Analytics/Reporting API URL with the user's token."""
    token = google_access_token(session_id)
    response = requests.request(
        method.upper(),
        url,
        params=params or {},
        json=json_body,
        headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
        timeout=60,
    )
    if response.status_code == 204 or not response.content:
        return {"ok": True}
    try:
        data = response.json()
    except ValueError:
        data = {"text": response.text[:2000]}
    if response.status_code >= 400:
        error = data.get("error", {}) if isinstance(data, dict) else {}
        message = error.get("message") if isinstance(error, dict) else None
        raise RuntimeError(message or ("Google API request failed with HTTP " + str(response.status_code)))
    return data


def current_session():
    session_id = CURRENT_MCP_SESSION.get()
    if not session_id:
        raise RuntimeError("Connect your Google/YouTube account in the ChatGPT authorization dialog first.")
    return session_id

SECURITY_META = {"securitySchemes": [{"type": "oauth2", "scopes": sorted(MCP_SCOPES)}]}


def authentication_required_result():
    scope_value = " ".join(sorted(MCP_SCOPES))
    challenge = (
        f'Bearer resource_metadata="{ISSUER}/.well-known/oauth-protected-resource", '
        f'scope="{scope_value}", '
        'error="insufficient_scope", '
        'error_description="Connect your Google YouTube account to continue"'
    )
    return CallToolResult(
        content=[TextContent(type="text", text="Authentication required. Connect your Google/YouTube account to continue.")],
        isError=True,
        _meta={"mcp/www_authenticate": [challenge]},
    )


def oauth_required(function):
    @wraps(function)
    def guarded(*args, **kwargs):
        if CURRENT_MCP_SESSION.get() is None:
            return authentication_required_result()
        return function(*args, **kwargs)
    return guarded


# MCP server and its lifespan are created before the FastAPI app.
mcp = FastMCP("YouTube Agent", stateless_http=True, json_response=True)
mcp_http_app = mcp.streamable_http_app()


async def run_protocol_smoke_tests():
    # Exercise the public OAuth and MCP HTTP contracts in-process before serving traffic.
    import httpx

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=True)
    async with httpx.AsyncClient(
        transport=transport,
        base_url=ISSUER,
        follow_redirects=False,
        timeout=10,
    ) as client:
        metadata_response = await client.get("/.well-known/oauth-authorization-server")
        if metadata_response.status_code != 200:
            raise RuntimeError("OAuth authorization-server metadata endpoint failed.")
        metadata = metadata_response.json()
        for key in ("issuer", "authorization_endpoint", "token_endpoint", "registration_endpoint"):
            if not metadata.get(key):
                raise RuntimeError("OAuth metadata is missing " + key + ".")
        if metadata.get("code_challenge_methods_supported") != ["S256"]:
            raise RuntimeError("OAuth metadata does not require PKCE S256.")
        if metadata.get("client_id_metadata_document_supported") is not None:
            raise RuntimeError("OAuth metadata must advertise DCR, not CIMD.")

        resource_response = await client.get("/.well-known/oauth-protected-resource")
        resource_data = resource_response.json()
        if resource_response.status_code != 200 or resource_data.get("resource") != MCP_RESOURCE:
            raise RuntimeError("Protected-resource metadata does not match this MCP endpoint.")
        if resource_data.get("authorization_servers") != [ISSUER]:
            raise RuntimeError("Protected-resource metadata is missing this OAuth issuer.")

        callback = "https://chatgpt.com/connector/oauth/self-test"
        registration = await client.post("/oauth/register", json={
            "redirect_uris": [callback],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "client_name": "MCP startup contract test",
        })
        if registration.status_code != 200:
            raise RuntimeError("Dynamic Client Registration endpoint rejected a valid public client.")
        registered_client = registration.json()
        client_id = registered_client.get("client_id") or ""
        if not client_id or registered_client.get("token_endpoint_auth_method") != "none":
            raise RuntimeError("Dynamic Client Registration returned an invalid public client.")
        if client_metadata(client_id).get("redirect_uris") != [callback]:
            raise RuntimeError("DCR client metadata could not be reloaded after registration.")

        verifier = secrets.token_urlsafe(48)
        authorize = await client.get("/oauth/authorize", params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": callback,
            "code_challenge": pkce_challenge(verifier),
            "code_challenge_method": "S256",
            "scope": "youtube.readonly",
            "resource": MCP_RESOURCE,
            "state": "startup-contract-test",
        })
        location = authorize.headers.get("location", "")
        if authorize.status_code != 302 or not location.startswith("https://accounts.google.com/o/oauth2/v2/auth?"):
            raise RuntimeError("OAuth authorize did not redirect a valid ChatGPT client to Google consent.")
        google_params = parse_qs(urlsplit(location).query)
        if google_params.get("redirect_uri") != [google_redirect_uri()] or "youtube.readonly" not in google_params.get("scope", [""])[0]:
            raise RuntimeError("Google authorization request does not contain the configured callback and YouTube readonly scope.")

        headers = {
            "accept": "application/json, text/event-stream",
            "content-type": "application/json",
            "host": urlsplit(ISSUER).netloc,
        }
        initialize = await client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "youtube-agent-startup-check", "version": "1"},
            },
        })
        if initialize.status_code != 200:
            raise RuntimeError("MCP Streamable HTTP initialize failed: HTTP " + str(initialize.status_code))
        initialized = initialize.json()
        if not (initialized.get("result") or {}).get("serverInfo", {}).get("name"):
            raise RuntimeError("MCP initialize response does not identify the server.")

        listed = await client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {},
        })
        if listed.status_code != 200:
            raise RuntimeError("MCP tools/list failed: HTTP " + str(listed.status_code))
        listed_body = listed.json()
        tools = (listed_body.get("result") or {}).get("tools") or []
        if len(tools) != 37:
            raise RuntimeError("MCP protocol exposed " + str(len(tools)) + " tools instead of 24.")
        for item in tools:
            schemes = (item.get("_meta") or item.get("meta") or {}).get("securitySchemes") or []
            if not schemes or not any(scheme.get("type") == "oauth2" and "youtube.readonly" in scheme.get("scopes", []) for scheme in schemes):
                raise RuntimeError("MCP tool " + str(item.get("name")) + " does not expose OAuth securitySchemes.")

        protected_call = await client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "get_my_youtube_profile", "arguments": {}},
        })
        if protected_call.status_code != 200:
            raise RuntimeError("Unauthenticated MCP protected tool call returned HTTP " + str(protected_call.status_code))
        call_result = (protected_call.json().get("result") or {})
        auth_meta = call_result.get("_meta") or call_result.get("meta") or {}
        challenges = auth_meta.get("mcp/www_authenticate") or []
        if not call_result.get("isError") or not challenges or "resource_metadata=" not in challenges[0]:
            raise RuntimeError("Protected MCP tool did not return the required mcp/www_authenticate challenge.")

        # Simulate Google's successful consent callback without making an external account change.
        # This exercises our callback -> one-time code -> PKCE token exchange -> refresh/revoke path.
        global exchange_google_code, yt_api, google_api_request
        original_exchange = exchange_google_code
        original_yt_api = yt_api
        original_google_api_request = google_api_request
        original_get_user = oauth_store.get_session_user
        original_create_session = oauth_store.create_session
        original_create_auth_code = oauth_store.create_mcp_auth_code
        original_consume_auth_code = oauth_store.consume_mcp_auth_code
        original_delete_session = oauth_store.delete_session
        smoke_session = "startup-mcp-smoke-" + secrets.token_hex(8)
        smoke_auth_code = {"value": None}
        smoke_grant = {}
        code_used = {"value": False}
        revoked_sessions = []

        def fake_exchange_google_code(code):
            if code != "startup-google-consent-code":
                raise RuntimeError("Unexpected Google callback code in startup test.")
            return "startup-google-user", []

        def fake_create_session(user_id):
            if user_id != "startup-google-user":
                raise RuntimeError("Google callback did not preserve the authenticated subject.")
            return smoke_session

        def fake_create_auth_code(code, session_id, registered_id, redirect_uri, challenge, scope, resource):
            smoke_auth_code["value"] = code
            smoke_grant.update({
                "session_id": session_id,
                "client_id": registered_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "scope": scope,
                "resource": resource,
            })

        def fake_consume_auth_code(code):
            if code == smoke_auth_code["value"] and not code_used["value"]:
                code_used["value"] = True
                return dict(smoke_grant)
            return original_consume_auth_code(code)

        def fake_get_user(session_id):
            if session_id == smoke_session:
                return {
                    "user_id": "startup-google-user",
                    "email": "startup-smoke@example.invalid",
                    "name": "Startup Smoke Test",
                    "picture": "",
                    "channels": [],
                }
            return original_get_user(session_id)

        def fake_delete_session(session_id):
            if session_id == smoke_session:
                revoked_sessions.append(session_id)
                return None
            return original_delete_session(session_id)

        mock_channel = {
            "id": "startup-smoke-channel",
            "snippet": {"title": "Startup Smoke Channel"},
            "statistics": {"subscriberCount": "13", "videoCount": "1", "viewCount": "29"},
            "contentDetails": {"relatedPlaylists": {"uploads": "startup-smoke-uploads"}},
        }
        mock_video = {
            "id": "startup-smoke-video",
            "snippet": {"title": "Startup Smoke Video", "description": "test", "channelTitle": "Startup Smoke Channel", "categoryId": "20", "tags": ["smoke"]},
            "statistics": {"viewCount": "29", "likeCount": "3", "commentCount": "1"},
            "contentDetails": {"duration": "PT1M"},
            "status": {"privacyStatus": "private", "license": "youtube", "embeddable": True},
        }
        mock_playlist = {
            "id": "startup-smoke-playlist",
            "snippet": {"title": "Startup Smoke Playlist", "description": "test"},
            "status": {"privacyStatus": "private"},
        }

        def fake_yt_api(session_id, endpoint, params):
            if session_id != smoke_session:
                return original_yt_api(session_id, endpoint, params)
            if endpoint == "channels":
                return {"items": [mock_channel]}
            if endpoint == "playlistItems":
                return {"items": [{"contentDetails": {"videoId": "startup-smoke-video"}}]}
            if endpoint == "videos":
                return {"items": [mock_video]}
            if endpoint == "playlists":
                return {"items": [mock_playlist]}
            if endpoint == "search":
                return {"items": [{"id": {"videoId": "startup-smoke-video"}, "snippet": mock_video["snippet"]}]}
            if endpoint == "commentThreads":
                return {"items": [{"id": "startup-smoke-comment", "snippet": {"topLevelComment": {"snippet": {"textDisplay": "Smoke test comment"}}}}]}
            return {"items": []}

        def fake_google_api_request(session_id, method, url, params=None, json_body=None):
            if session_id != smoke_session:
                return original_google_api_request(session_id, method, url, params, json_body)
            return {"id": "startup-smoke-resource", "items": [], "rows": [], "ok": True}

        exchange_google_code = fake_exchange_google_code
        yt_api = fake_yt_api
        google_api_request = fake_google_api_request
        oauth_store.get_session_user = fake_get_user
        oauth_store.create_session = fake_create_session
        oauth_store.create_mcp_auth_code = fake_create_auth_code
        oauth_store.consume_mcp_auth_code = fake_consume_auth_code
        oauth_store.delete_session = fake_delete_session

        try:
            google_callback = await client.get("/oauth/youtube/callback", params={
                "code": "startup-google-consent-code",
                "state": google_params.get("state", [""])[0],
            })
            if google_callback.status_code != 303 or not smoke_auth_code["value"]:
                raise RuntimeError("Google OAuth callback did not return a ChatGPT authorization code.")
            returned = parse_qs(urlsplit(google_callback.headers.get("location", "")).query)
            if returned.get("state") != ["startup-contract-test"] or returned.get("iss") != [ISSUER]:
                raise RuntimeError("Google callback did not preserve the ChatGPT state and issuer.")
            if returned.get("code") != [smoke_auth_code["value"]]:
                raise RuntimeError("Google callback returned a different authorization code.")

            token_body = {
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": smoke_auth_code["value"],
                "redirect_uri": callback,
                "code_verifier": verifier,
                "resource": MCP_RESOURCE,
            }
            token_response = await client.post(
                "/oauth/token",
                content=urlencode(token_body),
                headers={"content-type": "application/x-www-form-urlencoded"},
            )
            if token_response.status_code != 200:
                raise RuntimeError("OAuth authorization-code token exchange failed.")
            token_data = token_response.json()
            access_token = token_data.get("access_token", "")
            refresh_token = token_data.get("refresh_token", "")
            if token_data.get("token_type") != "Bearer" or not access_token or not refresh_token:
                raise RuntimeError("OAuth token exchange did not return bearer and refresh tokens.")
            access_claims = decode_access_token(access_token)
            if not access_claims or access_claims.get("sid") != smoke_session:
                raise RuntimeError("Issued access token failed issuer, audience, scope or session verification.")

            replay = await client.post(
                "/oauth/token",
                content=urlencode(token_body),
                headers={"content-type": "application/x-www-form-urlencoded"},
            )
            if replay.status_code != 400:
                raise RuntimeError("OAuth authorization codes are not single-use.")

            refresh_response = await client.post(
                "/oauth/token",
                content=urlencode({
                    "grant_type": "refresh_token",
                    "client_id": client_id,
                    "refresh_token": refresh_token,
                    "resource": MCP_RESOURCE,
                }),
                headers={"content-type": "application/x-www-form-urlencoded"},
            )
            if refresh_response.status_code != 200 or not decode_access_token(refresh_response.json().get("access_token", "")):
                raise RuntimeError("OAuth refresh-token grant failed.")

            # Call every registered MCP tool using the token issued by the tested OAuth flow.
            # YouTube API responses are stubbed only for this startup test; no real Google data is read.
            authenticated_headers = {**headers, "authorization": "Bearer " + access_token}
            srt = (
                "1\n00:00:00,000 --> 00:00:07,000\nA clear opening introduces the main idea.\n\n"
                "2\n00:00:10,000 --> 00:00:17,000\nThe first section explains the starting point.\n\n"
                "3\n00:00:20,000 --> 00:00:27,000\nThe second section gives a practical example.\n\n"
                "4\n00:00:30,000 --> 00:00:37,000\nThe third section compares the alternatives.\n\n"
                "5\n00:00:40,000 --> 00:00:47,000\nThe fourth section shows the actual result.\n\n"
                "6\n00:00:50,000 --> 00:00:57,000\nThe fifth section explains the useful lesson.\n\n"
                "7\n00:01:00,000 --> 00:01:07,000\nThe final section summarizes the method.\n\n"
                "8\n00:01:10,000 --> 00:01:17,000\nThe closing section gives the next step."
            )
            retention_csv = "position,retention\n0,100\n10,92\n20,86\n30,80\n40,75\n50,70\n60,65\n70,60\n"
            viral_json = json.dumps([
                {"channel": "Smoke channel", "title": "How to edit faster", "views": 100, "url": "https://example.invalid/1"},
                {"channel": "Smoke channel", "title": "Why this workflow works", "views": 110, "url": "https://example.invalid/2"},
                {"channel": "Smoke channel", "title": "I tested 5 editing methods", "views": 120, "url": "https://example.invalid/3"},
                {"channel": "Smoke channel", "title": "The result nobody expected", "views": 10000, "url": "https://example.invalid/4"},
            ])
            test_calls = {
                "get_my_youtube_channel": {},
                "get_my_youtube_profile": {},
                "list_my_youtube_videos": {"max_results": 2},
                "search_youtube_videos": {"query": "startup smoke test", "max_results": 2},
                "get_youtube_video_details": {"video_id": "startup-smoke-video"},
                "list_youtube_video_comments": {"video_id": "startup-smoke-video", "max_results": 2},
                "load_yt_audit_skill": {},
                "load_yt_chapters_skill": {},
                "load_yt_comment_skill": {},
                "load_yt_edit_skill": {},
                "load_yt_package_skill": {},
                "load_yt_plan_skill": {},
                "load_yt_retention_skill": {},
                "load_yt_script_skill": {},
                "load_yt_seo_skill": {},
                "load_yt_shorts_skill": {},
                "load_yt_viral_skill": {},
                "score_youtube_hook": {"hook": "You can save 30 minutes with this practical change"},
                "lint_youtube_title_thumbnail": {"title": "I Tested 7 Editing Tricks In 2026", "thumbnail_text": "7 TRICKS"},
                "create_youtube_edit_decision_list": {"transcript_srt": srt},
                "generate_youtube_chapters": {"transcript_srt": srt, "target_count": 6},
                "analyze_youtube_retention": {"retention_csv": retention_csv, "duration_seconds": 120},
                "rank_viral_youtube_videos": {"collected_videos_json": viral_json, "minimum_channel_multiple": 1.5},
                "get_youtube_voice_profile_template": {},
                "update_youtube_video_metadata": {"video_id": "startup-smoke-video", "title": "Updated smoke title"},
                "set_youtube_video_privacy": {"video_id": "startup-smoke-video", "privacy_status": "unlisted"},
                "post_youtube_comment": {"video_id": "startup-smoke-video", "text": "Smoke test comment"},
                "update_youtube_comment": {"comment_id": "startup-smoke-comment", "text": "Edited smoke comment"},
                "delete_youtube_comment": {"comment_id": "startup-smoke-comment"},
                "create_youtube_playlist": {"title": "Smoke playlist", "description": "test", "privacy_status": "private"},
                "update_youtube_playlist": {"playlist_id": "startup-smoke-playlist", "title": "Updated smoke playlist"},
                "add_video_to_playlist": {"playlist_id": "startup-smoke-playlist", "video_id": "startup-smoke-video"},
                "remove_playlist_item": {"playlist_item_id": "startup-smoke-item"},
                "query_youtube_analytics": {"start_date": "2026-12-01", "end_date": "2026-12-17", "metrics": "views,estimatedMinutesWatched"},
                "list_youtube_reporting_jobs": {},
                "create_youtube_reporting_job": {"report_type_id": "channel_basic_a3"},
                "list_youtube_reporting_reports": {"job_id": "startup-smoke-job"},
            }
            passed_tools = []
            for index, (tool_name, arguments) in enumerate(test_calls.items(), start=10):
                result_response = await client.post("/mcp", headers=authenticated_headers, json={
                    "jsonrpc": "2.0",
                    "id": index,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": arguments},
                })
                if result_response.status_code != 200:
                    raise RuntimeError("MCP tool " + tool_name + " returned HTTP " + str(result_response.status_code))
                result_body = result_response.json()
                if result_body.get("error"):
                    raise RuntimeError("MCP tool " + tool_name + " returned a JSON-RPC error.")
                tool_result = result_body.get("result") or {}
                if tool_result.get("isError"):
                    detail = " ".join(item.get("text", "") for item in tool_result.get("content", []) if item.get("type") == "text")
                    raise RuntimeError("MCP tool " + tool_name + " failed: " + detail[:500])
                passed_tools.append(tool_name)

            revoke_response = await client.post(
                "/oauth/revoke",
                content=urlencode({"token": refresh_token, "token_type_hint": "refresh_token"}),
                headers={"content-type": "application/x-www-form-urlencoded"},
            )
            if revoke_response.status_code != 200 or smoke_session not in revoked_sessions:
                raise RuntimeError("OAuth token revocation did not invalidate the authenticated session.")
        finally:
            exchange_google_code = original_exchange
            yt_api = original_yt_api
            google_api_request = original_google_api_request
            oauth_store.get_session_user = original_get_user
            oauth_store.create_session = original_create_session
            oauth_store.create_mcp_auth_code = original_create_auth_code
            oauth_store.consume_mcp_auth_code = original_consume_auth_code
            oauth_store.delete_session = original_delete_session

    print("OAuth/MCP protocol smoke tests passed: DCR, PKCE, Google callback, code exchange, one-time codes, refresh/revoke, Streamable HTTP, and all 37 authenticated MCP tools.")


@asynccontextmanager
async def lifespan(_app):
    # Fail closed at startup so Render cannot report a healthy service with broken OAuth config.
    if not google_client_id() or not google_client_secret():
        raise RuntimeError("Google OAuth client credentials are missing.")
    expected_google_callback = ISSUER + "/oauth/youtube/callback"
    if google_redirect_uri() != expected_google_callback:
        raise RuntimeError("GOOGLE_REDIRECT_URI must point to this service's /oauth/youtube/callback endpoint.")
    sign("startup-config-check")
    oauth_store._fernet()
    if MCP_RESOURCE != ISSUER + "/mcp":
        raise RuntimeError("MCP_RESOURCE_URL must be this service's canonical /mcp URL.")
    registered = mcp._tool_manager.list_tools()
    if len(registered) != 37:
        raise RuntimeError(f"Expected 24 MCP tools, registered {len(registered)}.")
    if any(not (tool.meta or {}).get("securitySchemes") for tool in registered):
        raise RuntimeError("One or more MCP tools are missing OAuth securitySchemes metadata.")
    if not any(tool.name == "get_my_youtube_profile" and (tool.meta or {}).get("openai/profile") is True for tool in registered):
        raise RuntimeError("The authenticated OpenAI profile tool is missing.")
    if len(list((SKILLS_ROOT / "skills").glob("yt-*/SKILL.md"))) != 11:
        raise RuntimeError("All 11 upstream YouTube skill definitions must be installed.")
    required_helpers = (
        "skills/yt-script/hookscore.py",
        "skills/yt-package/title.py",
        "skills/yt-edit/deadair.py",
        "skills/yt-chapters/chapters.py",
        "skills/yt-retention/retention.py",
        "skills/yt-viral/swipe.py",
        "templates/voice.md",
    )
    missing = [relative for relative in required_helpers if not (SKILLS_ROOT / relative).is_file()]
    if missing:
        raise RuntimeError("Missing upstream helper assets: " + ", ".join(missing))
    oauth_store.ensure_schema()
    print("OAuth startup checks passed: Google OAuth config, encrypted token storage, database, DCR, expanded YouTube scopes, and 37 protected tools (11 upstream skills).")
    async with mcp.session_manager.run():
        await run_protocol_smoke_tests()
        yield


app = FastAPI(title="YouTube Agent MCP", version=VERSION, lifespan=lifespan)
frontend_origin = urlsplit(FRONTEND)
allowed_origins = {
    frontend_origin.scheme + "://" + frontend_origin.netloc,
    "https://mcpagent.web.app",
    "https://mcpagent.firebaseapp.com",
}
app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(origin for origin in allowed_origins if origin != "://"),
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Mcp-Session-Id", "MCP-Protocol-Version"],
)


@app.get("/")
def root():
    return {
        "service": "YouTube Agent MCP",
        "version": VERSION,
        "mcp_endpoint": MCP_RESOURCE,
        "health": "/healthz",
        "authorization_server": ISSUER + "/.well-known/oauth-authorization-server",
    }


@app.get("/healthz")
def healthz():
    skill_count = len(list((SKILLS_ROOT / "skills").glob("yt-*/SKILL.md"))) if (SKILLS_ROOT / "skills").exists() else 0
    return {
        "ok": True,
        "service": "youtube-agent-mcp",
        "version": VERSION,
        "database_ready": True,
        "google_oauth_ready": bool(google_client_id() and google_client_secret() and google_redirect_uri()),
        "google_redirect_uri": google_redirect_uri(),
        "mcp_endpoint": MCP_RESOURCE,
        "oauth_metadata": ISSUER + "/.well-known/oauth-authorization-server",
        "cimd_supported": False,
        "dcr_supported": True,
        "skills_installed": skill_count,
        "registered_tools": len(mcp._tool_manager.list_tools()),
        "tool_names": sorted(tool.name for tool in mcp._tool_manager.list_tools()),
        "required_helpers_installed": all(
            (SKILLS_ROOT / relative).is_file()
            for relative in (
                "skills/yt-script/hookscore.py",
                "skills/yt-package/title.py",
                "skills/yt-edit/deadair.py",
                "skills/yt-chapters/chapters.py",
                "skills/yt-retention/retention.py",
                "skills/yt-viral/swipe.py",
                "templates/voice.md",
            )
        ),
    }


@app.get("/oauth/youtube/login")
def youtube_login():
    return start_google_login({"mode": "frontend", "nonce": secrets.token_urlsafe(24)})


@app.get("/oauth/youtube/start")
def youtube_start():
    return youtube_login()


@app.get("/oauth/youtube/callback")
def youtube_callback(code: str = "", state: str = "", error: str = ""):
    try:
        state_data = sign("yt-google-state").loads(state, max_age=600) if state else None
    except SignatureExpired:
        state_data = None
        return frontend_error("The Google login request expired. Start again.")
    except BadSignature:
        state_data = None
        return frontend_error("Google login state could not be verified. Start again.")

    if state_data and state_data.get("mode") == "chatgpt":
        auth = state_data.get("authorization") or {}
        target = auth.get("redirect_uri") or ""
        params = {"state": auth.get("state") or "", "iss": ISSUER}
        if error:
            params.update({"error": "access_denied", "error_description": "Google authorization was not completed."})
            return RedirectResponse(target + "?" + urlencode(params), status_code=303)
        if not code or not target:
            params.update({"error": "invalid_request", "error_description": "Google did not return the required code."})
            return RedirectResponse(target + "?" + urlencode(params), status_code=303)
        try:
            user_id, _channels = exchange_google_code(code)
            session_id = oauth_store.create_session(user_id)
            one_time_code = secrets.token_urlsafe(40)
            oauth_store.create_mcp_auth_code(
                one_time_code,
                session_id,
                auth["client_id"],
                auth["redirect_uri"],
                auth["code_challenge"],
                auth["scope"],
                auth["resource"],
            )
            params = {"code": one_time_code, "iss": ISSUER}
            if auth.get("state"):
                params["state"] = auth["state"]
            return RedirectResponse(target + ("&" if "?" in target else "?") + urlencode(params), status_code=303)
        except Exception as exc:
            print("ChatGPT OAuth callback failed:", type(exc).__name__, str(exc)[:200])
            params.update({"error": "server_error", "error_description": str(exc)[:200]})
            return RedirectResponse(target + ("&" if "?" in target else "?") + urlencode(params), status_code=303)

    if error:
        return frontend_error("Google authorization was not completed: " + error)
    if not code or not state_data:
        return frontend_error("Google did not return the required authorization code.")
    try:
        user_id, _channels = exchange_google_code(code)
        one_time_code = secrets.token_urlsafe(36)
        oauth_store.create_code(one_time_code, user_id)
        return RedirectResponse(FRONTEND + "/?oauth_code=" + quote(one_time_code, safe=""), status_code=303)
    except Exception as exc:
        print("Frontend Google OAuth callback failed:", type(exc).__name__, str(exc)[:200])
        return frontend_error(str(exc) or "YouTube login failed.")


class ExchangeBody(dict):
    pass


def frontend_user(authorization):
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Your login session is missing. Connect Google again.")
    try:
        payload = sign("yt-session").loads(authorization.split(" ", 1)[1].strip(), max_age=SESSION_MAX_AGE)
    except (BadSignature, SignatureExpired):
        raise HTTPException(status_code=401, detail="Your login session expired. Connect Google again.")
    session_id = payload.get("sid")
    user = oauth_store.get_session_user(session_id) if session_id else None
    if not user:
        raise HTTPException(status_code=401, detail="Your login session is no longer active.")
    return session_id, user


@app.post("/oauth/youtube/exchange")
async def frontend_exchange(request: Request):
    body = await request.json()
    user_id = oauth_store.consume_code(str(body.get("code") or "").strip())
    if not user_id:
        raise HTTPException(status_code=400, detail="The login link expired or was already used.")
    session_id = oauth_store.create_session(user_id)
    user = oauth_store.get_session_user(session_id)
    return {
        "session_token": sign("yt-session").dumps({"sid": session_id}),
        "expires_in": SESSION_MAX_AGE,
        "profile": public_profile(user),
        "channels": user.get("channels") or [],
    }


@app.get("/api/youtube/channel")
def frontend_channel(authorization: str = Header(default="")):
    _, user = frontend_user(authorization)
    return {"profile": public_profile(user), "channels": user.get("channels") or []}


@app.post("/api/youtube/refresh")
def frontend_refresh(authorization: str = Header(default="")):
    session_id, user = frontend_user(authorization)
    channels = google_channels(google_access_token(session_id))
    oauth_store.update_channels(session_id, channels)
    return {"profile": public_profile(user), "channels": channels}


@app.post("/oauth/youtube/logout")
def frontend_logout(authorization: str = Header(default="")):
    if authorization.lower().startswith("bearer "):
        try:
            payload = sign("yt-session").loads(authorization.split(" ", 1)[1].strip(), max_age=SESSION_MAX_AGE)
            if payload.get("sid"):
                oauth_store.delete_session(payload["sid"])
        except Exception:
            pass
    return {"ok": True}


# OAuth 2.1 authorization server for ChatGPT custom MCP.
def authorization_metadata():
    return {
        "issuer": ISSUER,
        "authorization_response_iss_parameter_supported": True,
        "authorization_endpoint": ISSUER + "/oauth/authorize",
        "token_endpoint": ISSUER + "/oauth/token",
        "registration_endpoint": ISSUER + "/oauth/register",
        "revocation_endpoint": ISSUER + "/oauth/revoke",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": sorted(MCP_SCOPES),
    }


def protected_resource_metadata():
    return {
        "resource": MCP_RESOURCE,
        "authorization_servers": [ISSUER],
        "scopes_supported": sorted(MCP_SCOPES),
        "bearer_methods_supported": ["header"],
    }


@app.get("/.well-known/oauth-authorization-server")
def oauth_server_metadata():
    return authorization_metadata()


@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
@app.get("/mcp/.well-known/oauth-protected-resource")
def oauth_resource_metadata():
    return protected_resource_metadata()


@app.post("/oauth/register")
async def oauth_register(request: Request):
    body = await request.json()
    redirect_uris = body.get("redirect_uris") or []
    if not isinstance(redirect_uris, list) or not redirect_uris:
        raise HTTPException(status_code=400, detail="redirect_uris must contain at least one callback URL.")
    if not all(isinstance(uri, str) and is_safe_redirect(uri) for uri in redirect_uris):
        raise HTTPException(status_code=400, detail="Only HTTPS callback URLs or localhost callbacks are accepted.")
    grant_types = body.get("grant_types") or ["authorization_code", "refresh_token"]
    if (
        not isinstance(grant_types, list)
        or "authorization_code" not in grant_types
        or not set(grant_types).issubset({"authorization_code", "refresh_token"})
    ):
        raise HTTPException(status_code=400, detail="Only authorization_code and refresh_token grants are supported.")
    response_types = body.get("response_types") or ["code"]
    if not isinstance(response_types, list) or "code" not in response_types or set(response_types) != {"code"}:
        raise HTTPException(status_code=400, detail="Only the code response type is supported.")
    auth_method = body.get("token_endpoint_auth_method") or "none"
    if auth_method != "none":
        raise HTTPException(status_code=400, detail="This public OAuth client must use token_endpoint_auth_method=none.")
    name = str(body.get("client_name") or body.get("application_name") or "ChatGPT MCP Client")[:120]
    client_data = {
        "client_name": name,
        "redirect_uris": redirect_uris,
        "token_endpoint_auth_method": "none",
        "grant_types": grant_types,
        "response_types": ["code"],
    }
    client_id = sign("mcp-dcr-client").dumps(client_data)
    return {
        "client_id": client_id,
        "client_name": name,
        "redirect_uris": redirect_uris,
        "grant_types": client_data["grant_types"],
        "response_types": client_data["response_types"],
        "token_endpoint_auth_method": "none",
        "client_id_issued_at": int(time.time()),
    }


@app.get("/oauth/authorize")
def oauth_authorize(
    response_type: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str,
    state: str = "",
    scope: str = "youtube.readonly",
    resource: str = "",
):
    if response_type != "code":
        raise HTTPException(status_code=400, detail="Only authorization_code is supported.")
    if code_challenge_method != "S256" or not code_challenge:
        raise HTTPException(status_code=400, detail="PKCE S256 is required.")
    client = client_metadata(client_id)
    if redirect_uri not in (client.get("redirect_uris") or []):
        raise HTTPException(status_code=400, detail="redirect_uri is not registered for this client.")
    if not is_safe_redirect(redirect_uri):
        raise HTTPException(status_code=400, detail="Unsafe redirect_uri.")
    requested_resource = resource or MCP_RESOURCE
    if requested_resource != MCP_RESOURCE:
        raise HTTPException(status_code=400, detail="OAuth resource does not match this MCP server.")
    auth = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "scope": normalize_scope(scope),
        "resource": requested_resource,
        "state": state,
    }
    return start_google_login({
        "mode": "chatgpt",
        "nonce": secrets.token_urlsafe(24),
        "authorization": auth,
    })


@app.post("/oauth/token")
async def oauth_token(request: Request):
    # Parse application/x-www-form-urlencoded without requiring python-multipart.
    raw = (await request.body()).decode("utf-8", errors="replace")
    form = {key: values[-1] for key, values in parse_qs(raw, keep_blank_values=True).items()}
    grant_type = form.get("grant_type", "")
    client_id = form.get("client_id", "")
    resource = form.get("resource") or MCP_RESOURCE
    if resource != MCP_RESOURCE:
        raise HTTPException(status_code=400, detail="Token resource does not match this MCP server.")

    if grant_type == "authorization_code":
        code = form.get("code", "")
        redirect_uri = form.get("redirect_uri", "")
        verifier = form.get("code_verifier", "")
        if not code or not verifier:
            raise HTTPException(status_code=400, detail="code and code_verifier are required.")
        grant = oauth_store.consume_mcp_auth_code(code)
        if not grant:
            raise HTTPException(status_code=400, detail="Authorization code is invalid, expired or already used.")
        if grant["client_id"] != client_id or grant["redirect_uri"] != redirect_uri:
            raise HTTPException(status_code=400, detail="OAuth client or redirect_uri mismatch.")
        if not hmac.compare_digest(pkce_challenge(verifier), grant["code_challenge"]):
            raise HTTPException(status_code=400, detail="PKCE verification failed.")
        session_id = grant["session_id"]
        scope = grant["scope"]
    elif grant_type == "refresh_token":
        try:
            data = sign("mcp-refresh-token").loads(form.get("refresh_token", ""), max_age=SESSION_MAX_AGE)
        except (BadSignature, SignatureExpired):
            raise HTTPException(status_code=400, detail="Refresh token is invalid or expired.")
        if data.get("client_id") != client_id or data.get("resource") != resource:
            raise HTTPException(status_code=400, detail="Refresh token client or resource mismatch.")
        session_id = data.get("sid")
        scope = data.get("scope") or "youtube.readonly"
    else:
        raise HTTPException(status_code=400, detail="Unsupported grant_type.")

    user = oauth_store.get_session_user(session_id) if session_id else None
    if not user:
        raise HTTPException(status_code=400, detail="Google login session is no longer active. Authorize again.")
    access_token = sign("mcp-access-token").dumps({
        "sid": session_id,
        "sub": user["user_id"],
        "iss": ISSUER,
        "aud": MCP_RESOURCE,
        "scope": scope,
        "client_id": client_id,
    })
    refresh_token = sign("mcp-refresh-token").dumps({
        "sid": session_id,
        "client_id": client_id,
        "resource": MCP_RESOURCE,
        "scope": scope,
    })
    return JSONResponse({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_MAX_AGE,
        "refresh_token": refresh_token,
        "scope": scope,
    }, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


@app.post("/oauth/revoke")
async def oauth_revoke(request: Request):
    raw = (await request.body()).decode("utf-8", errors="replace")
    form = {key: values[-1] for key, values in parse_qs(raw, keep_blank_values=True).items()}
    token = form.get("token", "")
    for salt in ("mcp-refresh-token", "mcp-access-token"):
        try:
            data = sign(salt).loads(token, max_age=SESSION_MAX_AGE)
            if data.get("sid"):
                oauth_store.delete_session(data["sid"])
            break
        except Exception:
            continue
    return JSONResponse({}, headers={"Cache-Control": "no-store"})


# Bind a validated user session when a bearer token is present.
# Unauthenticated initialize/tools/list requests are allowed so ChatGPT can read
# each tool's securitySchemes and trigger OAuth from the tool-level _meta challenge.
class MCPBearerAuth:
    def __init__(self, inner_app):
        self.inner_app = inner_app

    async def __call__(self, scope, receive, send):
        path = scope.get("path") or ""
        if scope.get("type") != "http" or not path.startswith("/mcp"):
            await self.inner_app(scope, receive, send)
            return
        headers = {
            key.decode("latin1").lower(): value.decode("latin1")
            for key, value in scope.get("headers", [])
        }
        authorization = headers.get("authorization", "")
        token = authorization.split(" ", 1)[1].strip() if authorization.lower().startswith("bearer ") else ""
        payload = decode_access_token(token) if token else None
        reset = CURRENT_MCP_SESSION.set(payload["sid"] if payload else None)
        try:
            await self.inner_app(scope, receive, send)
        finally:
            CURRENT_MCP_SESSION.reset(reset)


# Read-only YouTube MCP tools.
@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def get_my_youtube_channel() -> dict:
    """Get the connected user's YouTube channel profile and subscriber/video statistics."""
    data = yt_api(current_session(), "channels", {"part": "snippet,statistics,contentDetails", "mine": "true", "maxResults": 50})
    return {"channels": data.get("items") or []}


@mcp.tool(meta={**SECURITY_META, "openai/profile": True}, structured_output=False)
@oauth_required
def get_my_youtube_profile() -> CallToolResult:
    """Return the stable Google account identity for this authenticated ChatGPT connection."""
    user = oauth_store.get_session_user(current_session())
    if not user or not user.get("user_id"):
        return authentication_required_result()
    profile = {
        "id": str(user["user_id"]),
        "name": user.get("name") or "YouTube account",
        "email": user.get("email") or "",
    }
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(profile, ensure_ascii=False))],
        structuredContent=profile,
        isError=False,
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def list_my_youtube_videos(max_results: int = 10) -> dict:
    """List the signed-in user's latest uploaded videos and their public statistics."""
    sid = current_session()
    channels = yt_api(sid, "channels", {"part": "contentDetails", "mine": "true", "maxResults": 50}).get("items") or []
    if not channels:
        return {"videos": []}
    uploads = channels[0].get("contentDetails", {}).get("relatedPlaylists", {}).get("uploads")
    if not uploads:
        return {"videos": []}
    count = max(1, min(int(max_results), 50))
    playlist = yt_api(sid, "playlistItems", {"part": "snippet,contentDetails", "playlistId": uploads, "maxResults": count})
    ids = [
        item.get("contentDetails", {}).get("videoId")
        for item in playlist.get("items", [])
        if item.get("contentDetails", {}).get("videoId")
    ]
    if not ids:
        return {"videos": []}
    videos = yt_api(sid, "videos", {"part": "snippet,statistics,contentDetails", "id": ",".join(ids), "maxResults": len(ids)})
    return {"videos": videos.get("items") or []}


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def search_youtube_videos(query: str, max_results: int = 10) -> dict:
    """Search public YouTube videos by query using YouTube Data API."""
    if not query.strip():
        raise ValueError("query is required")
    return yt_api(current_session(), "search", {
        "part": "snippet", "type": "video", "q": query.strip(),
        "maxResults": max(1, min(int(max_results), 25)), "order": "relevance",
    })


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def get_youtube_video_details(video_id: str) -> dict:
    """Get a video's title, description, duration, views, likes and channel information."""
    if not video_id.strip():
        raise ValueError("video_id is required")
    return yt_api(current_session(), "videos", {
        "part": "snippet,statistics,contentDetails", "id": video_id.strip(), "maxResults": 1,
    })


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def list_youtube_video_comments(video_id: str, max_results: int = 30) -> dict:
    """Read top-level comments for a YouTube video. This tool never posts comments."""
    if not video_id.strip():
        raise ValueError("video_id is required")
    return yt_api(current_session(), "commentThreads", {
        "part": "snippet,replies", "videoId": video_id.strip(),
        "maxResults": max(1, min(int(max_results), 100)),
        "order": "relevance", "textFormat": "plainText",
    })


# Account-management, playlist, comments, Analytics and Reporting tools.
# Google API mutations are only executed when an authenticated user invokes the tool.

@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def update_youtube_video_metadata(
    video_id: str,
    title: str = None,
    description: str = None,
    tags: list[str] = None,
    category_id: str = None,
) -> dict:
    """Update the title, description, tags or category of one of the user's videos."""
    if not video_id.strip():
        raise ValueError("video_id is required")
    sid = current_session()
    found = yt_api(sid, "videos", {"part": "snippet", "id": video_id.strip(), "maxResults": 1}).get("items") or []
    if not found:
        raise ValueError("The video was not found or is not accessible to this account.")
    current_snippet = found[0].get("snippet") or {}
    writable_fields = ("title", "description", "tags", "categoryId", "defaultLanguage", "defaultAudioLanguage")
    snippet = {key: current_snippet[key] for key in writable_fields if key in current_snippet}
    if title is not None:
        if not title.strip() or len(title) > 100:
            raise ValueError("title must contain 1 to 100 characters.")
        snippet["title"] = title.strip()
    if description is not None:
        snippet["description"] = description
    if tags is not None:
        snippet["tags"] = tags
    if category_id is not None:
        snippet["categoryId"] = str(category_id)
    if not snippet.get("title") or not snippet.get("categoryId"):
        raise ValueError("YouTube requires the video's title and categoryId when updating its snippet.")
    return google_api_request(
        sid, "PUT", "https://www.googleapis.com/youtube/v3/videos",
        params={"part": "snippet"}, json_body={"id": video_id.strip(), "snippet": snippet},
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def set_youtube_video_privacy(video_id: str, privacy_status: str) -> dict:
    """Set a video to public, unlisted or private while preserving its other status fields."""
    if privacy_status not in {"public", "unlisted", "private"}:
        raise ValueError("privacy_status must be public, unlisted or private.")
    sid = current_session()
    found = yt_api(sid, "videos", {"part": "snippet,status", "id": video_id.strip(), "maxResults": 1}).get("items") or []
    if not found:
        raise ValueError("The video was not found or is not accessible to this account.")
    item = found[0]
    status = dict(item.get("status") or {})
    status["privacyStatus"] = privacy_status
    body = {"id": video_id.strip(), "status": status}
    return google_api_request(
        sid, "PUT", "https://www.googleapis.com/youtube/v3/videos",
        params={"part": "status"}, json_body=body,
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def post_youtube_comment(video_id: str, text: str) -> dict:
    """Publish a top-level public comment on a YouTube video."""
    if not video_id.strip() or not text.strip():
        raise ValueError("video_id and text are required.")
    return google_api_request(
        current_session(), "POST", "https://www.googleapis.com/youtube/v3/commentThreads",
        params={"part": "snippet"},
        json_body={"snippet": {"videoId": video_id.strip(), "topLevelComment": {"snippet": {"textOriginal": text.strip()}}}},
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def update_youtube_comment(comment_id: str, text: str) -> dict:
    """Edit the text of a comment owned by the authenticated YouTube account."""
    if not comment_id.strip() or not text.strip():
        raise ValueError("comment_id and text are required.")
    return google_api_request(
        current_session(), "PUT", "https://www.googleapis.com/youtube/v3/comments",
        params={"part": "snippet"},
        json_body={"id": comment_id.strip(), "snippet": {"textOriginal": text.strip()}},
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def delete_youtube_comment(comment_id: str) -> dict:
    """Delete a comment owned by the authenticated YouTube account."""
    if not comment_id.strip():
        raise ValueError("comment_id is required.")
    return google_api_request(
        current_session(), "DELETE", "https://www.googleapis.com/youtube/v3/comments",
        params={"id": comment_id.strip()},
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def create_youtube_playlist(title: str, description: str = "", privacy_status: str = "private") -> dict:
    """Create a YouTube playlist with a title, description and privacy setting."""
    if not title.strip():
        raise ValueError("title is required.")
    if privacy_status not in {"public", "unlisted", "private"}:
        raise ValueError("privacy_status must be public, unlisted or private.")
    return google_api_request(
        current_session(), "POST", "https://www.googleapis.com/youtube/v3/playlists",
        params={"part": "snippet,status"},
        json_body={"snippet": {"title": title.strip(), "description": description}, "status": {"privacyStatus": privacy_status}},
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def update_youtube_playlist(
    playlist_id: str,
    title: str = None,
    description: str = None,
    privacy_status: str = None,
) -> dict:
    """Update the title, description or privacy of one of the user's playlists."""
    if not playlist_id.strip():
        raise ValueError("playlist_id is required.")
    if privacy_status is not None and privacy_status not in {"public", "unlisted", "private"}:
        raise ValueError("privacy_status must be public, unlisted or private.")
    sid = current_session()
    found = yt_api(sid, "playlists", {"part": "snippet,status", "id": playlist_id.strip(), "maxResults": 1}).get("items") or []
    if not found:
        raise ValueError("The playlist was not found or is not accessible to this account.")
    item = found[0]
    current_snippet = item.get("snippet") or {}
    snippet = {key: current_snippet[key] for key in ("title", "description", "defaultLanguage") if key in current_snippet}
    status = dict(item.get("status") or {})
    if title is not None:
        if not title.strip():
            raise ValueError("title cannot be empty.")
        snippet["title"] = title.strip()
    if description is not None:
        snippet["description"] = description
    if privacy_status is not None:
        status["privacyStatus"] = privacy_status
    return google_api_request(
        sid, "PUT", "https://www.googleapis.com/youtube/v3/playlists",
        params={"part": "snippet,status"},
        json_body={"id": playlist_id.strip(), "snippet": snippet, "status": status},
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def add_video_to_playlist(playlist_id: str, video_id: str, position: int = None) -> dict:
    """Add a video to a playlist owned or managed by the authenticated account."""
    if not playlist_id.strip() or not video_id.strip():
        raise ValueError("playlist_id and video_id are required.")
    snippet = {"playlistId": playlist_id.strip(), "resourceId": {"kind": "youtube#video", "videoId": video_id.strip()}}
    if position is not None:
        snippet["position"] = max(0, int(position))
    return google_api_request(
        current_session(), "POST", "https://www.googleapis.com/youtube/v3/playlistItems",
        params={"part": "snippet"}, json_body={"snippet": snippet},
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def remove_playlist_item(playlist_item_id: str) -> dict:
    """Remove a playlist item from a playlist owned or managed by the authenticated account."""
    if not playlist_item_id.strip():
        raise ValueError("playlist_item_id is required.")
    return google_api_request(
        current_session(), "DELETE", "https://www.googleapis.com/youtube/v3/playlistItems",
        params={"id": playlist_item_id.strip()},
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def query_youtube_analytics(
    start_date: str,
    end_date: str,
    metrics: str = "views,estimatedMinutesWatched,averageViewDuration,subscribersGained,subscribersLost",
    dimensions: str = "",
    filters: str = "",
    sort: str = "",
    max_results: int = 200,
) -> dict:
    """Query the authenticated channel's YouTube Analytics, including eligible revenue metrics."""
    import datetime
    try:
        start = datetime.date.fromisoformat(start_date)
        end = datetime.date.fromisoformat(end_date)
    except ValueError:
        raise ValueError("Dates must use YYYY-MM-DD.")
    if end < start:
        raise ValueError("end_date must be on or after start_date.")
    if not metrics.strip():
        raise ValueError("At least one Analytics metric is required.")
    params = {
        "ids": "channel==MINE",
        "startDate": start.isoformat(),
        "endDate": end.isoformat(),
        "metrics": metrics.strip(),
        "maxResults": max(1, min(int(max_results), 2000)),
    }
    for key, value in (("dimensions", dimensions), ("filters", filters), ("sort", sort)):
        if value and value.strip():
            params[key] = value.strip()
    return google_api_request(
        current_session(), "GET", "https://youtubeanalytics.googleapis.com/v2/reports", params=params,
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def list_youtube_reporting_jobs(max_results: int = 50, page_token: str = "") -> dict:
    """List the Reporting API jobs configured for the authenticated YouTube channel."""
    params = {"pageSize": max(1, min(int(max_results), 50))}
    if page_token:
        params["pageToken"] = page_token
    return google_api_request(
        current_session(), "GET", "https://youtubereporting.googleapis.com/v1/jobs", params=params,
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def create_youtube_reporting_job(report_type_id: str) -> dict:
    """Schedule a YouTube Reporting API job for a supported report type."""
    if not report_type_id.strip():
        raise ValueError("report_type_id is required.")
    return google_api_request(
        current_session(), "POST", "https://youtubereporting.googleapis.com/v1/jobs",
        json_body={"reportTypeId": report_type_id.strip()},
    )


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def list_youtube_reporting_reports(job_id: str, max_results: int = 50, page_token: str = "") -> dict:
    """List available bulk reports generated by a YouTube Reporting API job."""
    if not job_id.strip():
        raise ValueError("job_id is required.")
    params = {"pageSize": max(1, min(int(max_results), 50))}
    if page_token:
        params["pageToken"] = page_token
    return google_api_request(
        current_session(), "GET",
        "https://youtubereporting.googleapis.com/v1/jobs/" + quote(job_id.strip(), safe="") + "/reports",
        params=params,
    )



SKILLS = {
    "yt-script": "Write a YouTube script with five scored hook options and retention beats.",
    "yt-package": "Create and lint a YouTube title and thumbnail pairing.",
    "yt-edit": "Create a timecoded edit decision list from an SRT, VTT or transcript.",
    "yt-comment": "Triage YouTube comments and draft replies; does not post.",
    "yt-plan": "Create a realistic YouTube weekly or monthly content plan.",
    "yt-viral": "Rank public niche-video outliers against each channel's own median.",
    "yt-retention": "Analyze a YouTube Studio audience-retention CSV.",
    "yt-shorts": "Find self-contained Shorts inside a long-video transcript and write new hooks.",
    "yt-seo": "Write a YouTube description, focused tags and search queries.",
    "yt-chapters": "Generate and validate YouTube chapters from a transcript.",
    "yt-audit": "Audit channel packaging, hooks, rhythm and retention, ending with one priority fix.",
}


def skill_text(slug):
    path = SKILLS_ROOT / "skills" / slug / "SKILL.md"
    if not path.is_file():
        raise RuntimeError("The upstream YouTube skill pack is missing from this Render build.")
    return path.read_text(encoding="utf-8")


def add_skill_tool(slug, description):
    def load_skill() -> str:
        """Load the complete upstream instructions for this YouTube skill."""
        return skill_text(slug)
    load_skill.__name__ = "load_" + slug.replace("-", "_") + "_skill"
    mcp.tool(name=load_skill.__name__, description=description, meta=SECURITY_META, structured_output=False)(oauth_required(load_skill))


for skill_slug, skill_description in SKILLS.items():
    add_skill_tool(skill_slug, skill_description)


def run_skill_helper(relative_path, input_text, suffix, options=None):
    script = SKILLS_ROOT / relative_path
    if not script.is_file():
        raise RuntimeError("The upstream YouTube helper script was not installed.")
    with tempfile.TemporaryDirectory(prefix="yt-skill-") as directory:
        source = Path(directory) / ("input" + suffix)
        source.write_text(input_text, encoding="utf-8")
        command = [sys.executable, str(script), str(source)] + [str(arg) for arg in (options or [])]
        result = subprocess.run(command, capture_output=True, text=True, timeout=45, check=False)
        if result.returncode:
            raise RuntimeError((result.stderr or result.stdout or "YouTube helper failed.")[:3000])
        return (result.stdout or "").strip() or (result.stderr or "").strip()


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def score_youtube_hook(hook: str) -> str:
    """Run the upstream yt-script hookscore.py helper on a proposed hook."""
    script = SKILLS_ROOT / "skills/yt-script/hookscore.py"
    result = subprocess.run([sys.executable, str(script), "--hook", hook], capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(result.stderr or "Hook scoring failed.")
    return result.stdout.strip()


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def lint_youtube_title_thumbnail(title: str, thumbnail_text: str) -> str:
    """Run the upstream yt-package title and thumbnail linter."""
    script = SKILLS_ROOT / "skills/yt-package/title.py"
    result = subprocess.run(
        [sys.executable, str(script), "--title", title, "--thumb", thumbnail_text],
        capture_output=True, text=True, timeout=30,
    )
    if result.returncode:
        raise RuntimeError(result.stderr or "Title/thumbnail lint failed.")
    return result.stdout.strip()


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def create_youtube_edit_decision_list(transcript_srt: str) -> str:
    """Use the upstream yt-edit helper to return timecoded cuts and filler cues."""
    return run_skill_helper("skills/yt-edit/deadair.py", transcript_srt, ".srt", ["--json"])


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def generate_youtube_chapters(transcript_srt: str, target_count: int = 8) -> str:
    """Use the upstream yt-chapters helper to generate and validate chapters."""
    return run_skill_helper("skills/yt-chapters/chapters.py", transcript_srt, ".srt", ["--target", max(3, min(int(target_count), 30))])


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def analyze_youtube_retention(retention_csv: str, duration_seconds: int = 0) -> str:
    """Use the upstream yt-retention helper to analyze a YouTube Studio CSV export."""
    options = ["--duration", int(duration_seconds)] if duration_seconds > 0 else []
    return run_skill_helper("skills/yt-retention/retention.py", retention_csv, ".csv", options)


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def rank_viral_youtube_videos(collected_videos_json: str, minimum_channel_multiple: float = 2.0) -> str:
    """Use the upstream yt-viral helper to rank public-video outliers by channel median."""
    minimum = max(1.0, min(float(minimum_channel_multiple), 100.0))
    return run_skill_helper("skills/yt-viral/swipe.py", collected_videos_json, ".json", ["--min", minimum])


@mcp.tool(meta=SECURITY_META, structured_output=False)
@oauth_required
def get_youtube_voice_profile_template() -> str:
    """Return the upstream templates/voice.md starter template."""
    template = SKILLS_ROOT / "templates" / "voice.md"
    if not template.is_file():
        raise RuntimeError("The upstream voice profile template is missing.")
    return template.read_text(encoding="utf-8")


# The MCP SDK app serves its Streamable HTTP transport at /mcp.
# Mount it last so the frontend and OAuth routes above remain reachable.
app.mount("/", MCPBearerAuth(mcp_http_app))
