import shutil
import subprocess
from pathlib import Path

repo_root = Path(__file__).resolve().parent
# Preserve the existing Render build command's expected bundle extraction path.
Path("/tmp/ytbundle/youtube-agent-mcp").mkdir(parents=True, exist_ok=True)

skills_dir = repo_root / "vendor" / "youtube-agent-skill"
skills_dir.parent.mkdir(parents=True, exist_ok=True)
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
    "templates/voice.md",
]
missing = [name for name in helpers if not (skills_dir / name).is_file()]
if missing:
    raise RuntimeError(f"Missing upstream skill resources: {missing}")

print(f"Installed {len(skill_names)} YouTube skills and {len(helpers)-1} helper scripts from upstream.", flush=True)
