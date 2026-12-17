import base64
import shutil
import subprocess
from pathlib import Path

payload = Path("bundle.b64").read_text(encoding="utf-8").strip()
base64.b64decode(payload, validate=True)

extract_root = Path("/tmp/ytbundle/youtube-agent-mcp")
extract_root.mkdir(parents=True, exist_ok=True)

skills_dir = Path("/opt/youtube-agent-skill")
if skills_dir.exists():
    shutil.rmtree(skills_dir)

subprocess.run(
    [
        "git", "clone", "--depth", "1",
        "https://github.com/Jakeschincariol/youtube-agent-skill.git",
        str(skills_dir),
    ],
    check=True,
)

skill_names = sorted(
    path.name for path in (skills_dir / "skills").glob("yt-*")
    if (path / "SKILL.md").is_file()
)
if len(skill_names) != 11:
    raise RuntimeError(f"Expected 11 YouTube skills, found {len(skill_names)}: {skill_names}")

helpers = [
    "skills/yt-script/hookscore.py",
    "skills/yt-package/title.py",
    "skills/yt-edit/deadair.py",
    "skills/yt-chapters/chapters.py",
    "skills/yt-retention/retention.py",
    "skills/yt-viral/swipe.py",
]
missing = [name for name in helpers if not (skills_dir / name).is_file()]
if missing:
    raise RuntimeError(f"Missing upstream YouTube helper scripts: {missing}")

print(f"Installed {len(skill_names)} YouTube skills and {len(helpers)} helper scripts from upstream.", flush=True)
