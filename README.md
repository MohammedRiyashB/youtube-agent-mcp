# YouTube Agent Login Frontend

The frontend is hosted on the existing Firebase Hosting project and target:

- Site: https://mcpagent.web.app/
- Firebase project: youtubemcpagent
- Hosting target: mcpagent
- Frontend branch: frontend

The Google Login button starts the server-side OAuth flow on the existing Render OAuth service at https://youtube-agent-mcp-oauth-staging.onrender.com. Google client credentials and encrypted refresh-token storage stay on Render; no OAuth client ID or client secret is included in browser files.

The production YouTube Agent backend at https://youtube-agent-mcp.onrender.com is also monitored by the frontend. The login flow requests read-only YouTube access and displays the connected channel.

Pushing to the frontend branch deploys this branch to the existing live Firebase Hosting site.
