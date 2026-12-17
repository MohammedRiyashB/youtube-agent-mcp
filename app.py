import os, secrets
from urllib.parse import urlencode, quote
import requests
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from pydantic import BaseModel
import oauth_store

app = FastAPI(title="YouTube Agent OAuth Backend", version="1.0.0")
SCOPE = "openid email profile https://www.googleapis.com/auth/youtube.readonly"
SESSION_AGE = 30 * 24 * 60 * 60

def frontend_url():
    return (os.getenv("FRONTEND_URL") or "https://mcpagent.web.app").strip().rstrip("/")

def serializer(salt):
    secret = (os.getenv("APP_SECRET") or "").strip()
    if not secret:
        raise RuntimeError("APP_SECRET is not configured on the Render OAuth service.")
    return URLSafeTimedSerializer(secret, salt=salt)

def client_id():
    return (os.getenv("GOOGLE_CLIENT_ID") or os.getenv("GOOGLE_OAUTH_CLIENT_ID") or "").strip()

def client_secret():
    return (os.getenv("GOOGLE_CLIENT_SECRET") or os.getenv("GOOGLE_OAUTH_CLIENT_SECRET") or "").strip()

def redirect_uri():
    return (os.getenv("GOOGLE_REDIRECT_URI") or "").strip()

from urllib.parse import urlsplit
frontend = urlsplit(frontend_url())
allowed = {frontend.scheme + "://" + frontend.netloc, "https://mcpagent.web.app", "https://mcpagent.firebaseapp.com"}
app.add_middleware(CORSMiddleware, allow_origins=sorted(x for x in allowed if x != "://"), allow_methods=["GET", "POST", "OPTIONS"], allow_headers=["Authorization", "Content-Type"])

@app.on_event("startup")
def startup():
    try:
        oauth_store.ensure_schema()
        app.state.db_ready = True
    except Exception as exc:
        app.state.db_ready = False
        print("OAuth database initialization failed:", type(exc).__name__, str(exc)[:400])

@app.get("/")
def root():
    return {"service": "youtube-agent-oauth", "login": "/oauth/youtube/login", "health": "/healthz"}

@app.get("/healthz")
def healthz():
    return {"ok": True, "service": "youtube-agent-oauth", "database_ready": bool(getattr(app.state, "db_ready", False)), "oauth_ready": bool(client_id() and client_secret() and redirect_uri() and os.getenv("APP_SECRET"))}

def begin_login():
    if not client_id() or not client_secret() or not redirect_uri():
        raise HTTPException(status_code=503, detail="Google OAuth credentials or redirect URI are missing from Render.")
    state = serializer("yt-google-state").dumps({"nonce": secrets.token_urlsafe(24)})
    params = {
        "client_id": client_id(), "redirect_uri": redirect_uri(),
        "response_type": "code", "scope": SCOPE, "access_type": "offline",
        "include_granted_scopes": "true", "prompt": "consent", "state": state,
    }
    return RedirectResponse("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params), status_code=302)

@app.get("/oauth/youtube/login")
def youtube_login():
    return begin_login()

@app.get("/oauth/youtube/start")
def youtube_start():
    return begin_login()

def frontend_error(message):
    return RedirectResponse(frontend_url() + "/?oauth_error=" + quote(str(message)[:240], safe=""), status_code=303)

def get_channels(token):
    response = requests.get(
        "https://www.googleapis.com/youtube/v3/channels",
        params={"part": "snippet,statistics", "mine": "true", "maxResults": 50},
        headers={"Authorization": "Bearer " + token}, timeout=25,
    )
    data = response.json()
    if response.status_code >= 400:
        raise RuntimeError(data.get("error", {}).get("message") or "YouTube Data API rejected the channel request.")
    channels = data.get("items") or []
    if not channels:
        raise RuntimeError("This Google account has no YouTube channel available. Choose the Google account that owns your channel.")
    return channels

@app.get("/oauth/youtube/callback")
def youtube_callback(code: str = "", state: str = "", error: str = ""):
    if error:
        return frontend_error("Google authorization was not completed: " + error)
    if not code or not state:
        return frontend_error("Google did not return the required authorization code.")
    try:
        serializer("yt-google-state").loads(state, max_age=600)
    except SignatureExpired:
        return frontend_error("The Google login request expired. Start again.")
    except BadSignature:
        return frontend_error("Google login state could not be verified. Start again.")
    try:
        token_response = requests.post("https://oauth2.googleapis.com/token", data={
            "code": code, "client_id": client_id(), "client_secret": client_secret(),
            "redirect_uri": redirect_uri(), "grant_type": "authorization_code",
        }, timeout=25)
        tokens = token_response.json()
        if token_response.status_code >= 400 or not tokens.get("access_token"):
            return frontend_error(tokens.get("error_description") or "Google could not complete the authorization.")
        profile_response = requests.get(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={"Authorization": "Bearer " + tokens["access_token"]}, timeout=20,
        )
        if profile_response.status_code >= 400:
            return frontend_error("Google account details could not be read.")
        profile = profile_response.json()
        uid, email = str(profile.get("sub") or ""), str(profile.get("email") or "").lower()
        if not uid or not email:
            return frontend_error("Google did not return an account identity.")
        channels = get_channels(tokens["access_token"])
        oauth_store.ensure_schema()
        uid = oauth_store.save_user(uid, email, str(profile.get("name") or ""), str(profile.get("picture") or ""), channels, tokens.get("refresh_token"))
        one_time_code = secrets.token_urlsafe(36)
        oauth_store.create_code(one_time_code, uid)
        return RedirectResponse(frontend_url() + "/?oauth_code=" + quote(one_time_code, safe=""), status_code=303)
    except Exception as exc:
        print("OAuth callback failed:", type(exc).__name__)
        return frontend_error(str(exc) or "YouTube login failed. Try again.")

class ExchangeBody(BaseModel):
    code: str

def authenticated_user(authorization):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Your login session is missing. Connect Google again.")
    try:
        data = serializer("yt-session").loads(authorization.split(" ", 1)[1].strip(), max_age=SESSION_AGE)
        sid = data.get("sid")
    except (BadSignature, SignatureExpired):
        raise HTTPException(status_code=401, detail="Your login session expired. Connect Google again.")
    user = oauth_store.get_session_user(sid) if sid else None
    if not user:
        raise HTTPException(status_code=401, detail="Your login session is no longer active. Connect Google again.")
    return sid, user

def public_profile(user):
    return {"name": user.get("name") or "Google account", "email": user.get("email") or "", "picture": user.get("picture") or ""}

@app.post("/oauth/youtube/exchange")
def exchange_code(body: ExchangeBody):
    uid = oauth_store.consume_code(body.code.strip())
    if not uid:
        raise HTTPException(status_code=400, detail="The login link expired or was already used. Connect Google again.")
    sid = oauth_store.create_session(uid)
    user = oauth_store.get_session_user(sid)
    if not user:
        raise HTTPException(status_code=500, detail="The login session could not be created.")
    return {"session_token": serializer("yt-session").dumps({"sid": sid}), "expires_in": SESSION_AGE, "profile": public_profile(user), "channels": user.get("channels") or []}

@app.get("/api/youtube/channel")
def channel(authorization: str = Header(default="")):
    _, user = authenticated_user(authorization)
    return {"profile": public_profile(user), "channels": user.get("channels") or []}

@app.post("/api/youtube/refresh")
def refresh(authorization: str = Header(default="")):
    sid, user = authenticated_user(authorization)
    refresh_token = oauth_store.get_refresh_token(sid)
    if not refresh_token:
        raise HTTPException(status_code=401, detail="No saved Google refresh permission. Connect Google again.")
    response = requests.post("https://oauth2.googleapis.com/token", data={
        "client_id": client_id(), "client_secret": client_secret(),
        "refresh_token": refresh_token, "grant_type": "refresh_token",
    }, timeout=25)
    tokens = response.json()
    if response.status_code >= 400 or not tokens.get("access_token"):
        raise HTTPException(status_code=502, detail=tokens.get("error_description") or "Google could not refresh the YouTube permission.")
    channels = get_channels(tokens["access_token"])
    oauth_store.update_channels(sid, channels)
    user = oauth_store.get_session_user(sid)
    return {"profile": public_profile(user), "channels": channels}

@app.post("/oauth/youtube/logout")
def logout(authorization: str = Header(default="")):
    if authorization.lower().startswith("bearer "):
        try:
            data = serializer("yt-session").loads(authorization.split(" ", 1)[1].strip(), max_age=SESSION_AGE)
            if data.get("sid"):
                oauth_store.delete_session(data["sid"])
        except Exception:
            pass
    return {"ok": True}
