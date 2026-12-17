from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
from urllib.parse import parse_qs, urlencode, urlparse
from unittest.mock import patch

from starlette.testclient import TestClient

import app as server
import oauth_store


class FakeResponse:
    def __init__(self, payload: dict, status_code: int = 200):
        self._payload = payload
        self.status_code = status_code
        self.content = json.dumps(payload).encode("utf-8")
        self.text = self.content.decode("utf-8")

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"Fake HTTP {self.status_code}: {self.text}")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def main() -> None:
    # Confirm that all long-lived state uses the configured store.
    require(oauth_store.healthcheck(), "OAuth database health check failed")

    base = server.public_base_url()
    resource = base + "/mcp"
    google_redirect = server.get_redirect_uri()

    with TestClient(server.app, base_url="https://localhost") as http:
        root_response = http.get("/")
        require(root_response.status_code == 200, f"service root route failed: {root_response.status_code}")
        require(root_response.json().get("mcp") == base + "/mcp", "service root route reports the wrong MCP endpoint")

        health = http.get("/healthz")
        require(health.status_code == 200, f"health endpoint failed: {health.status_code}")
        health_data = health.json()
        require(health_data.get("oauth_storage_ready") is True, "health does not report persistent OAuth store ready")
        require(health_data.get("google_oauth_configured") is True, "health does not report Google OAuth configured")
        require(health_data.get("google_redirect_uri_configured") is True, "health does not report Google callback URL configured")
        require(isinstance(health_data.get("blockers"), list), "health readiness blockers must be a list")

        auth_meta_response = http.get("/.well-known/oauth-authorization-server")
        require(auth_meta_response.status_code == 200, "OAuth server discovery endpoint failed")
        auth_meta = auth_meta_response.json()
        require(auth_meta.get("issuer") == base, "OAuth issuer mismatch")
        require("none" in auth_meta.get("token_endpoint_auth_methods_supported", []), "OAuth metadata does not advertise public-client auth")
        require("S256" in auth_meta.get("code_challenge_methods_supported", []), "OAuth metadata is missing PKCE S256")
        require(auth_meta.get("registration_endpoint") == base + "/register", "DCR endpoint missing")

        resource_meta_response = http.get("/.well-known/oauth-protected-resource/mcp")
        require(resource_meta_response.status_code == 200, "protected resource metadata endpoint failed")
        resource_meta = resource_meta_response.json()
        require(resource_meta.get("resource") == resource, "protected resource identifier mismatch")
        require(isinstance(resource_meta.get("authorization_servers"), list), "authorization_servers must be a list")
        require(base.rstrip("/") in [str(value).rstrip("/") for value in resource_meta.get("authorization_servers", [])], "authorization server not advertised")

        # Website Connect YouTube button must start a real Google OAuth flow,
        # persist a per-Google-user encrypted refresh token, and never return 410.
        website_start = http.get("/oauth/youtube/start", follow_redirects=False)
        require(website_start.status_code in (302, 303),
                f"website OAuth start failed: {website_start.status_code} {website_start.text}")
        website_google_url = website_start.headers.get("location", "")
        require(website_google_url.startswith(server.GOOGLE_AUTH),
                "website Connect YouTube did not redirect to Google")
        website_google_query = parse_qs(urlparse(website_google_url).query)
        require(website_google_query.get("prompt") == ["select_account consent"],
                "website OAuth is missing account chooser/consent")
        require(website_google_query.get("access_type") == ["offline"],
                "website OAuth is missing offline refresh-token access")
        website_google_state = website_google_query["state"][0]
        with patch.object(
            server.requests,
            "post",
            return_value=FakeResponse({
                "access_token": "website-google-access",
                "refresh_token": "website-google-refresh",
                "expires_in": 3600,
                "scope": "openid email https://www.googleapis.com/auth/youtube.readonly",
            }),
        ), patch.object(
            server.requests,
            "get",
            return_value=FakeResponse({
                "sub": "website-google-sub",
                "email": "website@example.test",
                "email_verified": True,
            }),
        ):
            website_callback = http.get(
                "/oauth/youtube/callback?" + urlencode({
                    "state": website_google_state,
                    "code": "fake-website-google-code",
                }),
                follow_redirects=False,
            )
        require(website_callback.status_code == 200,
                f"website Google callback failed: {website_callback.status_code} {website_callback.text}")
        require("YouTube connected successfully" in website_callback.text,
                "website callback did not show successful connection")
        website_subject = "google_" + hashlib.sha256("website-google-sub".encode()).hexdigest()
        website_user = oauth_store.get_google_user(website_subject)
        require(website_user is not None, "website Google account was not persisted")
        require(server.decrypt_google_refresh_token(website_user["refresh_token_enc"]) == "website-google-refresh",
                "website Google refresh token was not encrypted and stored")
        replayed_website_callback = http.get(
            "/oauth/youtube/callback?" + urlencode({
                "state": website_google_state,
                "code": "fake-website-google-code",
            }),
            follow_redirects=False,
        )
        require(replayed_website_callback.status_code == 400,
                "website OAuth callback state was reusable")

        # Register a simulated ChatGPT OAuth client with public-client auth + PKCE.
        redirect_uri = "https://chatgpt.com/connector/oauth/smoke-test"
        registration = http.post("/register", json={
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "ytagent",
            "client_name": "OAuth smoke test",
        })
        require(registration.status_code == 201, f"DCR failed: {registration.status_code} {registration.text}")
        client_info = registration.json()
        client_id = client_info["client_id"]
        require(client_info.get("client_secret") in (None, ""), "public OAuth client unexpectedly received a secret")

        verifier, challenge = pkce_pair()
        chat_state = "chat-" + secrets.token_urlsafe(20)
        authorize_query = urlencode({
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": chat_state,
            "scope": "ytagent",
            "resource": resource,
        })
        authorize = http.get("/authorize?" + authorize_query, follow_redirects=False)
        require(authorize.status_code in (302, 303), f"authorization did not redirect: {authorize.status_code}")
        login_url = authorize.headers["location"]
        require("/oauth/login?" in login_url, "authorization did not enter the Google account-link step")
        google_login = http.get(login_url, follow_redirects=False)
        require(google_login.status_code in (302, 303), "Google sign-in did not redirect")
        google_url = google_login.headers["location"]
        require(google_url.startswith(server.GOOGLE_AUTH), "Google consent URL is incorrect")
        google_query = parse_qs(urlparse(google_url).query)
        require(google_query.get("prompt") == ["select_account consent"], "Google account chooser/consent prompt missing")
        require(google_query.get("access_type") == ["offline"], "Google offline access not requested")
        google_state = google_query["state"][0]
        # Simulate Google's token and user-info responses. No real Google token is used.
        with patch.object(
            server.requests,
            "post",
            return_value=FakeResponse({
                "access_token": "google-smoke-access-a",
                "refresh_token": "google-smoke-refresh-a",
                "expires_in": 3600,
                "scope": "openid email https://www.googleapis.com/auth/youtube.readonly "
                         "https://www.googleapis.com/auth/yt-analytics.readonly "
                         "https://www.googleapis.com/auth/youtube.force-ssl "
                         "https://www.googleapis.com/auth/youtube.upload",
            }),
        ), patch.object(
            server.requests,
            "get",
            return_value=FakeResponse({
                "sub": "google-sub-smoke-user-a",
                "email": "smoke-a@example.test",
                "email_verified": True,
            }),
        ):
            google_callback = http.get(
                "/oauth/youtube/callback?" + urlencode({"state": google_state, "code": "fake-google-code"}),
                follow_redirects=False,
            )
        require(google_callback.status_code in (302, 303), f"Google callback failed: {google_callback.status_code} {google_callback.text}")
        callback_location = google_callback.headers["location"]
        callback_query = parse_qs(urlparse(callback_location).query)
        require(callback_query.get("state") == [chat_state], "ChatGPT state was not preserved through Google callback")
        authorization_code = callback_query["code"][0]

        # Exchange the server-issued code at the MCP token endpoint. This checks
        # callback binding, one-time code storage, PKCE, and resource propagation.
        token_response = http.post("/token", data={
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": verifier,
            "resource": resource,
        })
        require(token_response.status_code == 200, f"MCP token exchange failed: {token_response.status_code} {token_response.text}")
        tokens = token_response.json()
        require(tokens.get("token_type") == "Bearer", "MCP access token is not Bearer")
        require(tokens.get("expires_in") == 3600, "MCP access token lifetime is unexpected")
        require(tokens.get("refresh_token"), "MCP refresh token was not returned")

        access = asyncio.run(server.oauth_provider.load_access_token(tokens["access_token"]))
        require(access is not None, "issued MCP access token could not be verified")
        expected_subject = "google_" + hashlib.sha256("google-sub-smoke-user-a".encode()).hexdigest()
        require(access.subject == expected_subject, "MCP token is not bound to the Google identity")
        require(access.resource == resource, "MCP token is not bound to the requested resource")
        google_user = oauth_store.get_google_user(expected_subject)
        require(google_user is not None, "Google profile was not persisted")
        require(server.decrypt_google_refresh_token(google_user["refresh_token_enc"]) == "google-smoke-refresh-a",
                "Google refresh token was not encrypted/stored correctly")

        # Rotate the ChatGPT-facing refresh token and verify identity isolation.
        refreshed = http.post("/token", data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": client_id,
            "resource": resource,
        })
        require(refreshed.status_code == 200, f"MCP refresh token rotation failed: {refreshed.status_code} {refreshed.text}")
        refreshed_access = asyncio.run(server.oauth_provider.load_access_token(refreshed.json()["access_token"]))
        require(refreshed_access is not None and refreshed_access.subject == expected_subject,
                "refresh token rotation changed the Google user identity")
        reused = http.post("/token", data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "client_id": client_id,
            "resource": resource,
        })
        require(reused.status_code == 400, "rotated refresh token was reusable")

        # Create a second Google account and prove each channel request obtains
        # an access token from only its own encrypted refresh token.
        subject_b = "google_" + hashlib.sha256("google-sub-smoke-user-b".encode()).hexdigest()
        oauth_store.save_google_user(
            subject_b,
            "google-sub-smoke-user-b",
            "smoke-b@example.test",
            server.encrypt_google_refresh_token("google-smoke-refresh-b"),
            ["openid", "email", "https://www.googleapis.com/auth/youtube.readonly"],
        )
        server._token_cache.clear()
        seen_refresh_tokens: list[str] = []

        def fake_refresh(url, data, timeout):
            refresh = data["refresh_token"]
            seen_refresh_tokens.append(refresh)
            return FakeResponse({"access_token": "access-for-" + refresh, "expires_in": 3600})

        with patch.object(server.requests, "post", side_effect=fake_refresh):
            access_a = server.google_access_token(expected_subject)
            access_b = server.google_access_token(subject_b)
        require(access_a == "access-for-google-smoke-refresh-a", "account A received the wrong Google token")
        require(access_b == "access-for-google-smoke-refresh-b", "account B received the wrong Google token")
        require(seen_refresh_tokens == ["google-smoke-refresh-a", "google-smoke-refresh-b"],
                "Google refresh token isolation order or mapping failed")

        # Verify per-tool security metadata and OpenAI multi-account profile contract.
        listed = asyncio.run(server._list_tools_with_security_schemes())
        by_name = {tool.name: tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in listed}
        require(by_name["get_my_youtube_channel"]["securitySchemes"][0]["type"] == "oauth2",
                "private channel tool is not OAuth-protected")
        require(by_name["search_youtube_videos"]["securitySchemes"][0]["type"] == "noauth",
                "public search tool is not anonymous")
        profile_tool = by_name["get_my_youtube_profile"]
        require(profile_tool["_meta"].get("openai/profile") is True, "profile tool is not designated in _meta")
        require(profile_tool["outputSchema"]["required"] == ["id"], "profile output schema is invalid")
        require(profile_tool["outputSchema"]["properties"]["id"]["pattern"] == r"\S",
                "profile ID schema does not reject whitespace-only values")

        # A private tool called without credentials must return the OpenAI
        # authentication challenge rather than another user's account data.
        raw_tool = server.mcp._tool_manager.get_tool("get_my_youtube_channel")
        unauthenticated_result = asyncio.run(raw_tool.run({}, convert_result=True))
        unauthenticated_data = unauthenticated_result.model_dump(mode="json", by_alias=True, exclude_none=True)
        require(unauthenticated_data.get("isError") is True, "private tool did not reject missing authentication")
        require("mcp/www_authenticate" in unauthenticated_data.get("_meta", {}),
                "private tool did not return the OAuth discovery challenge")

        print(json.dumps({
            "ok": True,
            "tests": [
                "persistent OAuth store",
                "protected-resource and authorization-server discovery",
                "DCR public client registration",
                "ChatGPT PKCE authorization redirect",
                "Google account chooser and offline consent redirect",
                "Google OAuth callback and encrypted refresh-token storage",
                "MCP authorization-code exchange and resource binding",
                "MCP refresh-token rotation and replay rejection",
                "per-Google-account token isolation",
                "per-tool noauth/oauth2 metadata",
                "OpenAI stable profile schema",
                "unauthenticated private-tool OAuth challenge",
            ],
            "tool_count": len(by_name),
        }, indent=2))
        server._token_cache.clear()


if __name__ == "__main__":
    main()
