"""Check the loopback Airflow operator account and health collector in disposable CI only."""
import json
import os
from pathlib import Path
import subprocess
from urllib.request import Request, urlopen


def check():
    if os.getenv("GITHUB_ACTIONS") != "true" or not os.getenv("COMPOSE_PROJECT_NAME", "").startswith("nightwatch-ci-"):
        raise SystemExit("Use only on a fresh CI runner.")
    env = dict(line.split("=", 1) for line in Path(".env").read_text().splitlines() if "=" in line)
    base = "http://127.0.0.1:8080"
    credentials = {"username": "airflow", "password": env["AIRFLOW_ADMIN_PASSWORD"]}
    login = Request(base + "/auth/token", data=json.dumps(credentials).encode(),
                    headers={"Content-Type": "application/json"})
    with urlopen(login, timeout=15) as response:
        token = json.load(response)["access_token"]
    request = Request(base + "/api/v2/dags", headers={"Authorization": "Bearer " + token})
    with urlopen(request, timeout=15) as response:
        workflows = {row["dag_id"] for row in json.load(response)["dags"]}
    assert {"opencve", "clean_reports", "summarize_reports", "check_smtp", "sync_weaknesses"} <= workflows
    print("Operator login and five workflows confirmed through the v2 API.")
    subprocess.run(["docker", "compose", "exec", "-T", "health-monitor", "python", "-"], check=True,
                   text=True, input="""
import os, time
from monitoring import probes, pipeline
for attempt in range(10):
    health = probes.http_probe("airflow")
    if health["ok"] and health.get("components") == {"scheduler": "healthy", "dag_processor": "healthy"}:
        break
    time.sleep(3)
else:
    raise SystemExit(f"Unhealthy API services: {health.get('components')}")
result = pipeline.inspect_database(os.environ["DATABASE_URL"], int(time.time()), True, False)
assert "tasks" in result and "error" not in result, sorted(result)
print("Airflow API, scheduler, DAG processor and metadata collector verified.")
""")


if __name__ == "__main__":
    check()
