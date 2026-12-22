"""Clone the five standard full repositories before enabling the OpenCVE DAGs."""
from pathlib import Path
import subprocess

ROOT = Path("/home/airflow/repositories")
REPOS = (
    "opencve/opencve-kb", "opencve/opencve-nvd", "opencve/opencve-redhat",
    "CVEProject/cvelistV5", "cisagov/vulnrichment",
)


def seed():
    for slug in REPOS:
        name = slug.split("/")[1]
        dest = ROOT / name
        url = f"https://github.com/{slug}.git"
        if not dest.exists():
            staging = ROOT / (name + ".partial")
            if staging.exists():
                raise SystemExit(f"Inspect interrupted checkout at {staging} before retrying")
            subprocess.run(["git", "clone", url, str(staging)], check=True)
            staging.rename(dest)
        if not (dest / ".git").is_dir():
            raise SystemExit(f"Unexpected directory at {dest}")
        subprocess.run(["git", "-C", str(dest), "rev-parse", "--verify", "HEAD"], check=True)
        print(f"{name} ready", flush=True)


if __name__ == "__main__":
    seed()
