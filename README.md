# YouTube Agent — Login-only frontend

This branch contains only the first frontend milestone: Google sign-in, read-only YouTube permission, and display of the signed-in account's channel details.

## Hosting

- Firebase project: youtubemcpagent
- Firebase Hosting target/site: mcpagent
- Expected live URL: https://mcpagent.web.app/
- Deploy branch: frontend

A push to the frontend branch runs .github/workflows/firebase-hosting.yml and deploys the live Firebase Hosting channel.

## GitHub Actions configuration

Add or confirm these repository secrets:

- GOOGLE_OAUTH_CLIENT_ID — the OAuth 2.0 Client ID for a Google Cloud **Web application**. The workflow also accepts GOOGLE_CLIENT_ID, or the equivalent repository variables.
- FIREBASE_SERVICE_ACCOUNT_YOUTUBEMCPAGENT — the Firebase service-account JSON for project youtubemcpagent. The workflow also accepts FIREBASE_SERVICE_ACCOUNT.

The Google Client ID is public browser configuration, not a client secret. The Firebase service-account JSON must remain in GitHub Actions secrets and is never sent to the browser.

## Google Cloud configuration

1. Enable YouTube Data API v3 in the same Google Cloud project that owns the OAuth Web Client ID.
2. In Google Auth Platform, configure the OAuth consent screen and add the account being used as a test user while the app is in Testing.
3. In the OAuth Web Client's Authorized JavaScript origins, add:
   - https://mcpagent.web.app
   - https://mcpagent.firebaseapp.com
4. No OAuth redirect URI is needed for this popup-based browser test.

The frontend requests only:
- openid
- email
- profile
- https://www.googleapis.com/auth/youtube.readonly

It calls channels.list with mine=true and displays the channel title, thumbnail, subscriber count, video count, and view count.

## Security and scope of this milestone

This is a login-and-display test, not the final multi-user server-side OAuth system. Google Identity Services returns a short-lived access token to the browser. The token is held only in memory, is not written to localStorage, and is revoked when Disconnect is clicked. There is no refresh-token storage in this frontend.

A service account cannot sign in as an ordinary YouTube channel owner. User channel access must be authorized by that user through OAuth. The service account is used only by GitHub Actions to deploy Firebase Hosting.

For production long-lived sessions or refresh tokens, use a server-side Authorization Code flow with secure token storage; do not place a Google client secret in frontend files.
