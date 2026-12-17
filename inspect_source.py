from pathlib import Path

src = Path("youtube-agent-mcp/app.py").read_text(encoding="utf-8")
lines = src.splitlines()
print("APP_SOURCE_LINES", len(lines), "APP_SOURCE_CHARS", len(src), flush=True)
for i, line in enumerate(lines, 1):
    print(f"SRC:{i:04d}:{line}", flush=True)
