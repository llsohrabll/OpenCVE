"""Additional web container heartbeat. Never let a telemetry error fail Django readiness."""
import json
import os
import runpy
import sqlite3
import sys
import time
from pathlib import Path

from .probes import probe
from .runner import collector_status
from .store import database, incident, previous


def cgroup(root=Path("/sys/fs/cgroup")):
    def read(name):
        return (root/name).read_text().strip()

    def usage(name):
        current = int(read(name+".current"))/2**20
        limit = read(name+".max")
        cap = "unlimited" if limit == "max" else f"{int(limit)/2**20:.0f} MiB"
        return f"{current:.0f} MiB / {cap}"

    quota, period = read("cpu.max").split()
    cpu_limit = "unlimited" if quota == "max" else f"{int(quota)/int(period):.2f} cores"
    cpu = int(dict(row.split() for row in read("cpu.stat").splitlines())["usage_usec"])
    return {"limit": cpu_limit, "cpu": cpu, "memory": usage("memory"),
            "swap": usage("memory.swap") if (root/"memory.swap.current").exists() else "unavailable"}


def signin_snapshot():
    # Keep the web health marker cheap and independent of private diagnostics.
    try:
        import django
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "opencve.conf.settings")
        django.setup()
        from users.management.commands.verify_login_protection import snapshot
        return snapshot()
    except Exception:
        return {"ready": False}


def heartbeat(ts):
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        last, _ = previous(db)
        if last and ts-last > 120:
            incident(db, ts, "collector", collector_status(last, ts))
    stats = cgroup()
    sign_in = stats["signin"] = signin_snapshot()
    with database() as db:
        incident(db, ts, "signin", {
            "name": "Sign-in protection",
            "level": "healthy" if sign_in["ready"] else "critical",
            "detail": "Ready" if sign_in["ready"] else "Sign-in protection is unavailable",
            "action": "Check the sign-in key, renderer, database and clock with verify_login_protection.",
        })
        old = db.execute("SELECT ts,data FROM web_sample WHERE id=1").fetchone()
        if old and 0 < ts-old[0] <= 120:
            delta = stats["cpu"]-json.loads(old[1])["cpu"]
            if delta >= 0:
                stats["cores"] = round(delta/(ts-old[0])/1000000, 3)
        db.execute("INSERT OR REPLACE INTO web_sample VALUES(1,?,?)", (ts, json.dumps(stats)))


if __name__ == "__main__":
    if sys.argv[1:] == ["public"]:
        if not os.getenv("PUBLIC_URL", "").startswith("https://"):
            sys.exit("Set PUBLIC_URL to the installation HTTPS origin.")
        result = probe("public")
        if result["detail"] == "Timeout":
            # A second bounded attempt tolerates cold DNS and TLS on an external host.
            print("First attempt timed out. Retrying once.")
            result = probe("public")
        print(result["detail"])
        sys.exit(0 if result["ok"] else 1)
    runpy.run_path("healthcheck.py", run_name="__main__")
    try:
        heartbeat(int(time.time()))
    except (OSError, sqlite3.Error, ValueError, KeyError):
        pass
