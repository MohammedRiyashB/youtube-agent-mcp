"""Configure MCP transport security for the public Render hostname.

The MCP Python SDK enables DNS-rebinding protection by default for Streamable
HTTP apps. Behind Render, that default rejects the public Host header with
HTTP 421 unless the deployed hostname is explicitly allowed.
"""
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

_RENDER_HOST = "youtube-agent-mcp.onrender.com"
_SECURITY = TransportSecuritySettings(
    enable_dns_rebinding_protection=True,
    allowed_hosts=[
        _RENDER_HOST,
        f"{_RENDER_HOST}:*",
    ],
    allowed_origins=[
        f"https://{_RENDER_HOST}",
    ],
)

_original_streamable_http_app = FastMCP.streamable_http_app


def _streamable_http_app_with_render_host(self, *args, **kwargs):
    # Keep any explicit security policy supplied by the application.
    if kwargs.get("transport_security") is None:
        kwargs["transport_security"] = _SECURITY
    return _original_streamable_http_app(self, *args, **kwargs)


# Patch before app:app is imported by Uvicorn.
FastMCP.streamable_http_app = _streamable_http_app_with_render_host
