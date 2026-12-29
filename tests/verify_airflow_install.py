"""Run one real hourly sync with disposable local feeds on a fresh Actions runner."""

from datetime import date
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import deploy


def run(*args, source=None):
    return subprocess.run(
        ["docker", "compose", *args], cwd=deploy.ROOT, text=True, input=source,
        stdout=subprocess.PIPE, check=True, timeout=60,
    ).stdout.strip()


def sql(query):
    return run("exec", "-T", "postgres", "psql", "-XAt", "-U", "opencve", "-d", "opencve",
               "-v", "ON_ERROR_STOP=1", "-c", query)


def check_runner():
    project = os.environ.get("COMPOSE_PROJECT_NAME", "")
    if (os.getenv("GITHUB_ACTIONS") != "true" or not re.fullmatch(r"nightwatch-ci-\d+-\d+", project)
            or project != f"nightwatch-ci-{os.getenv('GITHUB_RUN_ID')}-{os.getenv('GITHUB_RUN_ATTEMPT')}"):
        raise SystemExit("Only run this test in a disposable Actions job")
    cfg = json.loads(run("config", "--format", "json"))
    for name in ("repositories", "postgres-db", "redis-data", "airflow-logs"):
        volume = cfg["volumes"][name]
        if volume.get("external") or volume["name"] != f"{project}_{name}":
            raise SystemExit("A dedicated test volume is required")
    if sql("""SELECT EXISTS (SELECT FROM opencve_cves) OR EXISTS (SELECT FROM opencve_organizations)
              OR EXISTS (SELECT FROM dag_run) OR EXISTS (SELECT FROM dag WHERE NOT is_paused)""") != "f":
        raise SystemExit("Expected a fresh database with paused workflows")
    return date.fromisoformat(os.environ["FIRST_RUN_DATE"]).isoformat()


# Create the upstream and downstream checkouts inside the shared test volume.
# The second CVE exists only at the local origin until the Celery worker fetches it.
FEEDS = """
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/opt/airflow")
from seed import REPOS, ROOT

if any(p for p in ROOT.iterdir() if p.name != ".worker-alive"):
    raise SystemExit("Expected an empty feed volume")
start = datetime.fromisoformat(os.environ["AIRFLOW__OPENCVE__START_DATE"]).replace(tzinfo=timezone.utc)
before, during = start - timedelta(hours=1), start + timedelta(minutes=30)
os.environ.update(GIT_ALLOW_PROTOCOL="file", GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
                  GIT_AUTHOR_EMAIL="fixture@example.invalid", GIT_COMMITTER_EMAIL="fixture@example.invalid")


def git(path, *args):
    subprocess.run(["git", "-C", str(path), *args], check=True)


def commit(path, stamp):
    os.environ["GIT_AUTHOR_DATE"] = os.environ["GIT_COMMITTER_DATE"] = stamp.isoformat()
    git(path, "add", ".")
    git(path, "commit", "-qm", "Synthetic record")


def cve(path, number, stamp):
    cid = f"CVE-2099-{number}"
    ts = stamp.isoformat()
    data = {"created": ts, "updated": ts, "title": "Training", "description": "Fixture",
            "weaknesses": [], "vendors": ["training","training$PRODUCT$console"]}
    record = {k: {"data": v} for k, v in data.items()}
    record["metrics"] = {"cvssV3_1": {"data": {"score": 9.0}}}
    record["changes"] = [{"id": "c0cfa7ad-55c9-4088-891a-cfaae6b19887", "created": ts,
                          "data": [{"type": "first_time", "details": {}}]}]
    (path / "2099").mkdir(exist_ok=True)
    (path / "2099" / (cid + ".json")).write_text(json.dumps({"cve": cid, "opencve": record}))


for slug in REPOS:
    name = slug.split("/")[1]
    src = ROOT / ".origins" / name
    src.mkdir(parents=True)
    git(src, "init", "-q", "-b", "main")
    (src / "README").write_text("Local smoke test")
    if name == "opencve-kb":
        cve(src, 10001, before)
    commit(src, before)
    git(ROOT, "clone", "-q", str(src), name)
    if name == "opencve-kb":
        cve(src, 10002, during)
        commit(src, during)
"""


def diagnostics():
    # Keep connection strings, environment values and raw task payloads out of CI.
    print(sql("""SELECT task_id, state FROM task_instance WHERE dag_id='opencve'
                 ORDER BY start_date LIMIT 20"""), flush=True)
    run_log = run("exec", "-T", "airflow-worker", "python", "-", source="""
from pathlib import Path
import re
for p in sorted(Path("/opt/airflow/logs/dag_id=opencve").rglob("*.log"))[:24]:
    with p.open("rb") as f:
        f.seek(max(0, p.stat().st_size - 10000))
        for line in f.read().decode(errors="replace").splitlines():
            if re.search(r"[A-Za-z]+Error|Exception|Traceback", line) and not re.search(
                    r"://|password|token|key|secret|authorization|credential|conn_id|smtp", line, re.I):
                print(re.sub(r"[a-zA-Z0-9_-]{32,}", "[redacted]", line)[:280])
""")
    print(run_log[-3000:], flush=True)


def verify(start):
    # Later catchup intervals can start before pause. Check the first hour only.
    query = f"""SELECT state FROM dag_run WHERE dag_id='opencve' AND run_type='scheduled'
                AND data_interval_start='{start}T00:00:00Z' AND data_interval_end='{start}T01:00:00Z'"""
    for _ in range(90):
        state = sql(query)
        if state == "success":
            break
        if state == "failed":
            raise SystemExit("Hourly import failed")
        time.sleep(4)
    else:
        raise SystemExit("Timed out waiting for the first scheduled interval")
    if sql("SELECT count(*) FROM opencve_cves") != "2" or sql("SELECT count(*) FROM opencve_changes") != "1":
        raise SystemExit("The initial catalog and incremental change did not converge")
    if sql("SELECT value->>'2099' FROM opencve_variables WHERE name='statistics_cves_yearly_counts'") != "2":
        raise SystemExit("The worker did not update statistics")
    project = sql("SELECT id FROM opencve_projects WHERE name='Monitoring'")
    redis = ("exec", "-T", "redis", "redis-cli", "--raw", "-n", "3")
    for prefix, marker in (("changes_details", "CVE-2099-10002"), ("subscriptions", project)):
        keys = run(*redis, "--scan", "--pattern", prefix + "_*").splitlines()
        if not marker or not any(marker in run(*redis, "JSON.GET", key) and int(run(*redis, "TTL", key)) > 0
                                 for key in keys):
            raise SystemExit(f"Missing Redis evidence for {prefix}")


def main():
    start = check_runner()
    run("exec", "-T", "airflow-scheduler", "python", "-", source=FEEDS)
    deploy.web("shell", "-c", """
from organizations.models import Organization
from projects.models import Project
Project.objects.create(organization=Organization.objects.create(name="Training"), name="Monitoring",
                       subscriptions={"vendors": ["training"], "products": []})
""")
    # Keep the external weakness feed and all other schedules paused.
    try:
        with patch.object(deploy, "DAGS", ("opencve",)):
            deploy.sync()
        verify(start)
    except (Exception, SystemExit):
        diagnostics()
        raise
    finally:
        deploy.compose("exec", "-T", "airflow-scheduler", "airflow", "dags", "pause", "opencve")
    print("Five local feeds, initial seed, hourly import, statistics and Redis subscriptions passed")


if __name__ == "__main__":
    main()
