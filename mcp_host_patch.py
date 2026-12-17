"""Allow this Render service hostname through MCP SDK v1.30 host validation.

The SDK v1.30.0 middleware accepts TransportSecuritySettings at middleware
construction, but FastMCP.streamable_http_app() has no transport_security
keyword. Extend each middleware instance's existing allowlists instead.
"""
from mcp.server.transport_security import TransportSecurityMiddleware

_RENDER_HOST = "youtube-agent-mcp.onrender.com"
_RENDER_ORIGIN = f"https://{_RENDER_HOST}"

_original_init = TransportSecurityMiddleware.__init__


def _init_with_render_allowlist(self, settings=None):
    _original_init(self, settings)

    # Preserve the SDK's current protections and all preconfigured entries.
    if _RENDER_HOST not in self.settings.allowed_hosts:
        self.settings.allowed_hosts.append(_RENDER_HOST)
    render_port_pattern = f"{_RENDER_HOST}:*"
    if render_port_pattern not in self.settings.allowed_hosts:
        self.settings.allowed_hosts.append(render_port_pattern)

    if _RENDER_ORIGIN not in self.settings.allowed_origins:
        self.settings.allowed_origins.append(_RENDER_ORIGIN)


# This middleware class is the one used by MCP SDK v1.30.0.
TransportSecurityMiddleware.__init__ = _init_with_render_allowlist
