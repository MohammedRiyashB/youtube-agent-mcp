from pathlib import Path
import base64
import hashlib

data = Path("youtube-agent-mcp/app.py").read_bytes()
encoded = base64.b64encode(data).decode("ascii")
print("APP_SOURCE_BYTES", len(data), "APP_SOURCE_SHA256", hashlib.sha256(data).hexdigest(), flush=True)
for i in range(0, len(encoded), 1400):
    print(f"B64:{i//1400:03d}:{encoded[i:i+1400]}", flush=True)
