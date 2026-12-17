import base64
from pathlib import Path

payload = Path("bundle.b64").read_text(encoding="utf-8").strip()
base64.b64decode(payload, validate=True)
target = Path("/tmp/ytbundle/youtube-agent-mcp")
target.mkdir(parents=True, exist_ok=True)
print("Prepared isolated YouTube OAuth backend source.")
