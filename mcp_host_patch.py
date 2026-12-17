"""Allow the new Render hostname through MCP SDK host validation."""
import os
from mcp.server.transport_security import TransportSecurityMiddleware

_RENDER_HOSTS = {
    "youtube-agent-mcp-oauth-staging.onrender.com",
}
_EXTRA_HOST = (os.getenv("MCP_PUBLIC_HOST") or "").strip()
if _EXTRA_HOST:
    _RENDER_HOSTS.add(_EXTRA_HOST)

_original_init = TransportSecurityMiddleware.__init__


def _init_with_render_allowlist(self, settings=None):
    _original_init(self, settings)
    for host in _RENDER_HOSTS:
        if host not in self.settings.allowed_hosts:
            self.settings.allowed_hosts.append(host)
        pattern = f"{host}:*"
        if pattern not in self.settings.allowed_hosts:
            self.settings.allowed_hosts.append(pattern)
        origin = f"https://{host}"
        if origin not in self.settings.allowed_origins:
            self.settings.allowed_origins.append(origin)


TransportSecurityMiddleware.__init__ = _init_with_render_allowlist
