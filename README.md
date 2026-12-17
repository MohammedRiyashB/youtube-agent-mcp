# YouTube Agent — ChatGPT MCP

Render-hosted MCP server based on the MIT-licensed upstream project:
https://github.com/Jakeschincariol/youtube-agent-skill

The deployable app, dependency list, environment template, license and upstream notes are packaged in `bundle.b64`. Render's build command unpacks the bundle, fetches the original 11 skills and six Python utilities at the pinned upstream commit, then installs requirements.

## Render
Create a Blueprint from this repository. Set the secret values listed in `.env.example` in the Render dashboard. The MCP endpoint is `https://YOUR-SERVICE.onrender.com/mcp`.

## ChatGPT
Connect the endpoint as a custom MCP app where custom MCP connections are available. Use ChatGPT on the web for MCP setup.

## Safety
Channel writes, replies and uploads require an explicit per-action browser confirmation. Research tools read public information. Do not commit secrets or OAuth tokens.

## License
The upstream skill pack is MIT licensed. See the bundled `LICENSE` and `UPSTREAM.md`.
