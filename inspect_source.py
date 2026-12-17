from pathlib import Path
import re

src = Path("/tmp/ytbundle/youtube-agent-mcp/app.py").read_text(encoding="utf-8")
lines = src.splitlines()
print("APP_SOURCE_LINES", len(lines), "APP_SOURCE_CHARS", len(src), flush=True)
print("\\n=== DEFINITIONS AND ROUTES ===", flush=True)
for i, line in enumerate(lines, 1):
    if re.match(r"^\\s*(async\\s+def|def|class)\\s+", line) or re.match(r"^\\s*@(?:app|mcp|server|router)\\.", line):
        print(f"{i}: {line}", flush=True)

patterns = re.compile(r"oauth|refresh.?token|access.?token|credential|MCP_LOGIN|GOOGLE_CLIENT|authorization|bearer|login|logout|session|scope|securitySchemes|FastMCP|ClientSession|YouTube|youtube|mcp\\.server\\.auth|add_tool|@mcp\\.tool", re.I)
selected = set()
for i, line in enumerate(lines):
    if patterns.search(line):
        for j in range(max(0, i-3), min(len(lines), i+5)):
            selected.add(j)
# Print compact windows, keeping output bounded.
ordered = sorted(selected)
print("\\n=== AUTH / MCP / YOUTUBE SOURCE WINDOWS ===", flush=True)
last = -2
for idx in ordered:
    if idx > last + 1:
        print("\\n--- GAP ---", flush=True)
    print(f"{idx+1}: {lines[idx]}", flush=True)
    last = idx
