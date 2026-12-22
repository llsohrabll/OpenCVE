"""Seed all five upstream repositories before enabling the OpenCVE DAGs."""
import os
import shutil
from pathlib import Path
import subprocess

ROOT = Path("/home/airflow/repositories")
REPOS = (
    "opencve/opencve-kb", "opencve/opencve-nvd", "opencve/opencve-redhat",
    "CVEProject/cvelistV5", "cisagov/vulnrichment",
)


def seed():
    packed = os.environ.get("FEED_STORAGE", "full") == "packed"
    for slug in REPOS:
        name = slug.split("/")[1]
        dest = ROOT / name
        url = f"https://github.com/{slug}.git"
        if not dest.exists():
            staging = ROOT / (name + ".partial")
            if staging.exists():
                raise SystemExit(f"Inspect interrupted checkout at {staging} before retrying")
            reserve = 2 if packed else 6
            if shutil.disk_usage(ROOT).free < reserve * 1024**3:
                raise SystemExit(f"Free more disk space before cloning {name}")
            cmd = ["git", "-c", "pack.threads=1", "-c", "core.deltaBaseCacheLimit=32m", "clone"]
            provider = name != "opencve-kb"
            if packed:
                cmd += ["--single-branch", "--no-tags", "--depth", "1" if provider else "96"]
                if provider:
                    cmd += ["--no-checkout"]
            print(f"Downloading {name} ({'packed' if packed else 'full'})", flush=True)
            subprocess.run([*cmd, url, str(staging)], check=True)
            if packed and provider:
                (staging / ".git" / "opencve-packed").touch()
            staging.rename(dest)
        if not (dest / ".git").is_dir():
            raise SystemExit(f"Unexpected directory at {dest}")
        subprocess.run(["git", "-C", str(dest), "rev-parse", "--verify", "HEAD"], check=True)
        # Existing volumes may have a marker with a previous project prefix.
        has_marker = any(p.is_file() for p in (dest / ".git").glob("*-packed"))
        if name != "opencve-kb" and has_marker != packed:
            raise SystemExit("Keep FEED_STORAGE consistent with the existing repositories volume")
        print(f"{name} ready", flush=True)


if __name__ == "__main__":
    seed()
