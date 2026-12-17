# YouTube Agent — ChatGPT MCP

A Render-hosted MCP server adapted from the MIT-licensed upstream project:
https://github.com/Jakeschincariol/youtube-agent-skill

## What is included

- All 11 original YouTube skills, downloaded unchanged from upstream commit `a2feb2104981a375ffd4f87ee04f4f5344ac43c6`.
- The original six Python helper tools and voice template.
- MCP OAuth sign-in, Google/YouTube OAuth integration, public YouTube research, channel analytics and comments.
- Guarded YouTube write actions: metadata edits, comment replies and uploads require a separate browser confirmation for each action. Uploads default to private.

## Deploy on Render

1. In Render, choose **New → Blueprint** and select this repository.
2. Render reads `render.yaml`, reassembles the application archive from `payload/part001.b64` through `payload/part015.b64`, verifies the ZIP, and installs the upstream skills and Python dependencies.
3. Set the secrets requested by the Blueprint in the Render Environment tab. Use a strong, unique MCP login password (at least 16 characters).
4. Configure Google Cloud OAuth with the callback URL `https://YOUR-SERVICE.onrender.com/oauth/youtube/callback`; enable YouTube Data API v3 and YouTube Analytics API. Add your Google Client ID, Client Secret, API key and YouTube refresh token in Render.
5. Verify `https://YOUR-SERVICE.onrender.com/healthz`.

See the full project README and `.env.example` included in the deployed bundle for all setup details.

## Connect to ChatGPT

On ChatGPT web, add a custom MCP server using:
`https://YOUR-SERVICE.onrender.com/mcp`

Choose OAuth and sign in with the MCP username/password you configured in Render. Custom MCP availability depends on the ChatGPT account/workspace. The Android app does not provide the custom-server setup screen.

## Render Free tier

Free services can sleep after inactivity, so the first request after sleep may be slow. For continuous availability, use an always-on paid instance.

## Safety and licence

No YouTube write is performed by preparing a draft. Each write action requires opening its one-time approval URL and pressing the confirmation button. Never commit credentials, Google refresh tokens or `.env` files.

The upstream skills are MIT licensed. The original license is included in the bundle.
