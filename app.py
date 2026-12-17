import os
import secrets
from urllib.parse import urlencode, quote

import requests
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel

import oauth_store

APP_NAME = "youtube-agent-oauth"
YOUTUBE_SCOPE = "https://www.googleapis.com/auth/youtube.readonly"
OPENID_SCOPES = "openid email profile"
SESSION_MAX_AGE = 30 * 24 * 60 * 60

app = FastAPI(title="YouTube Agent OAuth Backend", version="1.0.0")

def frontend_url():
    return (os.getenv("FRONTEND_URL") or "https://mcpagent.web.app").strip().rstrip("/")

def frontend_origin():
    from urllib.parse import urlsplit
    parsed = urlsplit(frontend_url())
    return parsed.scheme + "://" + parsed.netloc if parsed.scheme and parsed.netloc else "https://mcpagent.web.app"

allowed_origins = list({
    frontend_origin(),
    "https://mcpagent.web.app",
    "https://mcpagent.firebaseapp.com",
})
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

def google_client_id():
    return (os.getenv("GOOGLE_CLIENT_ID") or os.getenv("GOOGLE_OAUTH_CLIENT_ID") or "").strip()

def google_client_secret():
    return (os.getenv("GOOGLE_CLIENT_SECRET") or os.getenv("GOOGLE_OAUTH_CLIENT_SECRET") or "").strip()

def google_redirect_uri():
    return (os.getenv("GOOGLE_REDIRECT_URI") or "").strip()

def signer(salt):
    secret = (os.getenv("APP_SECRET") or "").strip()
    if not secret:
        raise RuntimeError("APP_SECRET is not configured on the OAuth backend.")
    return URLSafeTimedSerializer(secret, salt=salt)

def redirect_error(message):
    target = frontend_url() + "/?oauth_error=" + quote(str(message)[:240], safe="")
    return RedirectResponse(target, status_code=303)

def fetch_google_channels(access_token):
    response = requests.get(
        "https://www.googleapis.com/youtube/v3/channels",
        params={"part": "snippet,statistics", "mine": "true", "maxResults": 50},
        headers={"Authorization": "Bearer " + access_token},
        timeout=25,
    )
    if response.status_code >= 400:
        try:
            detail = response.json().get("error", {}).get("message", "")
        except Exception:
            detail = ""
        raise RuntimeError(detail or "YouTube Data API rejected the channel request.")
    data = response.json()
    channels = data.get("items") or []
    if not channels:
        raise RuntimeError("This Google account has no YouTube channel available. Choose the account that owns your channel.")
    return channels

@app.on_event("startup")
def startup():
    try:
        oauth_store.ensure_schema()
        app.state.database_ready = True
    except Exception as exc:
        app.state.database_ready = False
        print("OAuth database initialization failed:", type(exc).__name__)

@app.get("/")
def root():
    return {"service": APP_NAME, "login": "/oauth/youtube/login", "health": "/healthz"}

@app.get("/healthz")
def healthz():
    return {
        "ok": True,
        "service": APP_NAME,
        "database_ready": bool(getattr(app.state, "database_ready", False)),
        "oauth_ready": bool(google_client_id() and google_client_secret() and google_redirect_uri() and os.getenv("APP_SECRET")),
    }

def begin_oauth():
    if not google_client_id() or not google_client_secret() or not google_redirect_uri():
        raise HTTPException(status_code=503, detail="Google OAuth credentials or redirect URI are missing from the Render OAuth service.")
    try:
        state = signer("youtube-google-state").dumps({"nonce": secrets.token_urlsafe(24)})
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    params = {
        "client_id": google_client_id(),
        "redirect_uri": google_redirect_uri(),
        "response_type": "code",
        "scope": OPENID_SCOPES + " " + YOUTUBE_SCOPE,
        "access_type": "offline",
        "include_granted_scopes": "true",
        "prompt": "consent",
        "state": state,
    }
    url = "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)
    return RedirectResponse(url, status_code=302)

@app.get("/oauth/youtube/login")
def youtube_login():
    return begin_oauth()

@app.get("/oauth/youtube/start")
def youtube_start():
    return begin_oauth()

@app.get("/oauth/youtube/callback")
def youtube_callback(code: str = "", state: str = "", error: str = ""):
    if error:
        return redirect_error("Google authorization was not completed: " + error)
    if not code or not state:
        return redirect_error("Google did not return the required authorization code.")
    try:
        signer("youtube-google-state").loads(state, max_age=600)
    except SignatureExpired:
        return redirect_error("The Google login request expired. Start login again.")
    except BadSignature:
        return redirect_error("The Google login state could not be verified. Start login again.")

    try:
        token_response = requests.post(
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
        token_data = token_response.json()
        if token_response.status_code >= 400 or not token_data.get("access_token"):
            return redirect_error(token_data.get("error_description") or "Google could not exchange the authorization code.")

        access_token = token_data["access_token"]
        profile_response = requests.get(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={"Authorization": "Bearer " + access_token},
            timeout=20,
        )
        if profile_response.status_code >= 400:
            return redirect_error("Google account details could not be read. Try signing in again.")
        profile = profile_response.json()
        user_id = str(profile.get("sub") or "").strip()
        email = str(profile.get("email") or "").strip().lower()
        if not user_id or not email:
            return redirect_error("Google did not provide a verified account identity.")

        channels = fetch_google_channels(access_token)
        oauth_store.ensure_schema()
        saved_user_id = oauth_store.save_user(
            user_id=user_id,
            email=email,
            name=str(profile.get("name") or ""),
            picture=str(profile.get("picture") or ""),
            channels=channels,
            refresh_token=token_data.get("refresh_token"),
        )
        one_time_code = secrets.token_urlsafe(36)
        oauth_store.create_code(one_time_code, saved_user_id)
        return RedirectResponse(
            frontend_url() + "/?oauth_code=" + quote(one_time_code, safe=""),
            status_code=303,
        )
    except Exception as exc:
        print("YouTube OAuth callback failed:", type(exc).__name__)
        return redirect_error(str(exc) or "YouTube login failed. Please try again.")

class ExchangeRequest(BaseModel):
    code: str

def session_payload(authorization):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Your login session is missing. Connect Google again.")
    token = authorization.split(" ", 1)[1].strip()
    try:
        data = signer("youtube-agent-session").loads(token, max_age=SESSION_MAX_AGE)
        session_id = data.get("sid")
        if not session_id:
            raise ValueError("No session ID.")
    except (BadSignature, SignatureExpired, ValueError):
        raise HTTPException(status_code=401, detail="Your login session expired. Connect Google again.")
    user = oauth_store.get_session_user(session_id)
    if not user:
        raise HTTPException(status_code=401, detail="Your login session is no longer active. Connect Google again.")
    return session_id, user

def public_user(user):
    return {
        "name": user.get("name") or "Google account",
        "email": user.get("email") or "",
        "picture": user.get("picture") or "",
    }

@app.post("/oauth/youtube/exchange")
def exchange_code(body: ExchangeRequest):
    if not body.code.strip():
        raise HTTPException(status_code=400, detail="The one-time login code is missing.")
    user_id = oauth_store.consume_code(body.code.strip())
    if not user_id:
        raise HTTPException(status_code=400, detail="The login link has expired or was already used. Connect Google again.")
    session_id = oauth_store.create_session(user_id)
    user = oauth_store.get_session_user(session_id)
    if not user:
        raise HTTPException(status_code=500, detail="The login session could not be created.")
    session_token = signer("youtube-agent-session").dumps({"sid": session_id})
    return {
        "session_token": session_token,
        "token_type": "Bearer",
        "expires_in": SESSION_MAX_AGE,
        "profile": public_user(user),
        "channels": user.get("channels") or [],
    }

@app.get("/api/youtube/channel")
def youtube_channel(authorization: str = Header(default="")):
    _, user = session_payload(authorization)
    return {"profile": public_user(user), "channels": user.get("channels") or []}

@app.post("/api/youtube/refresh")
def refresh_channel(authorization: str = Header(default="")):
    session_id, user = session_payload(authorization)
    refresh_token = oauth_store.get_refresh_token(session_id)
    if not refresh_token:
        raise HTTPException(status_code=401, detail="The saved Google permission has expired. Connect Google again.")
    try:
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
        data = response.json()
        if response.status_code >= 400 or not data.get("access_token"):
            raise RuntimeError(data.get("error_description") or "Google could not refresh the YouTube permission.")
        channels = fetch_google_channels(data["access_token"])
        oauth_store.update_channels(session_id, channels)
        updated = oauth_store.get_session_user(session_id)
        return {"profile": public_user(updated), "channels": channels}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc) or "Unable to refresh YouTube channel details.")

@app.post("/oauth/youtube/logout")
def logout(authorization: str = Header(default="")):
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        try:
            data = signer("youtube-agent-session").loads(token, max_age=SESSION_MAX_AGE)
            if data.get("sid"):
                oauth_store.delete_session(data["sid"])
        except Exception:
            pass
    return {"ok": True}
