"""Run one independent collector per Compose installation."""
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from . import alerts
from .probes import SOURCES, REPOS, evaluate, probe
from .resources import host, disks
from .store import DAY, check, database, evidence, number, previous, save

CORE = ("django", "nginx", "redis", "airflow", "public")


def collector_status(last, ts):
    age = max(0, ts-last)
    level = "critical" if age > 300 else "warning" if age > 120 else "healthy"
    return check("Health collector", level, f"Sample gap {age} seconds",
                 "Check the health-monitor service and available storage.", ts=ts)


def service_observation(key, item, state):
    streaks = state.setdefault("streaks", {})
    if item["level"] in ("critical", "warning"):
        streaks[key] = streaks.get(key, 0)+1
        item["level"] = "critical" if streaks[key] >= 5 else "warning" if streaks[key] >= 2 else "unknown"
    else:
        streaks[key] = 0
    return item


def backup_check(db, ts):
    entries = dict(db.execute("SELECT name, ts FROM evidence"))
    stamp = entries.get("backup")
    plan = number("BACKUP_HOURS", 0, 0, 8760)*3600
    level = "disabled" if not plan else "unknown"
    if plan and stamp:
        level = "critical" if ts-stamp >= plan*2 else "warning" if ts-stamp >= plan else "healthy"
    return check("Backup evidence", level, f"Expected every {plan//3600} h" if plan else "Not configured",
                 "Verify the backup job and perform an isolated recovery test.", ts=ts,
                 success=stamp, restore=entries.get("restore"))


def monitor_airflow(state, ts, observations, raw):
    levels = {"healthy": "healthy", "degraded": "warning", "down": "critical"}
    messages = {"healthy": "Heartbeat current", "degraded": "Partial coverage", "down": "No live heartbeat"}
    for key, name in (("scheduler", "Airflow scheduler"), ("dag_processor", "Airflow DAG processor")):
        status = raw.get("components", {}).get(key)
        item = check(name, levels.get(status, "unknown"), messages.get(status, "Health API unavailable"),
                     "Inspect the Airflow API and the service logs.", ts=ts)
        state["services"][key] = observations[key] = service_observation(key, item, state)


def monitor_database(state, ts, metrics, observations):
    from .pipeline import inspect_database

    deep = ts-state.get("queried", 0) >= 300
    coverage = ts-state.get("coverage", {}).get("ts", 0) >= 3600
    services = state["services"]
    try:
        data = inspect_database(os.environ["DATABASE_URL"], ts, deep, coverage)
    except Exception as exc:
        print("Database observation unavailable", type(exc).__name__, flush=True)
        data = {"services": {"postgres": check("PostgreSQL", "critical", "Read check failed.",
                                               "Review database health and connection capacity.", ts=ts)}}
    if "error" in data:
        print("Workflow metadata unavailable", data["error"], flush=True)
    for key in ("postgres", "queue"):
        item = data["services"].get(key)
        if item is None:
            item = check("Airflow "+key, "unknown", "Metadata unavailable.",
                         "Check database connectivity and scheduler state.", ts=ts)
        if "size" in item:
            metrics["database"] = round(item["size"], 4)
        services[key] = observations[key] = service_observation(key, item, state)
    if "tasks" in data:
        state["tasks"] = data["tasks"]
        state["queried"] = ts
        for key, item in data["tasks"].items():
            observations["task_"+key] = item
        task = data["tasks"]["process"]
        if task.get("duration") is not None:
            metrics["duration"] = task["duration"]
        if task.get("interval"):
            metrics["lag"] = round((ts-task["interval"])/60, 2)
    if "deliveries" in data:
        for key in list(services):
            if key.startswith("delivery"):
                if key not in data["deliveries"]:
                    observations[key] = check(services[key]["name"], "disabled", "No recent deliveries.", "")
                del services[key]
        services.update(data["deliveries"])
        observations.update(data["deliveries"])
    if "coverage" in data:
        state["coverage"] = data["coverage"]
    if deep:
        level = "healthy" if "tasks" in data and "error" not in data else "warning"
        item = check("Import telemetry", level, "Airflow task records available." if level == "healthy"
                     else "Incomplete import evidence.", "Inspect the collector and database logs.", ts=ts)
        services["evidence"] = observations["evidence"] = item


def cycle(ts):
    with database(create=True) as db:
        last, state = previous(db)
        backup = backup_check(db, ts)
    if last and ts-last > 120:
        state["streaks"] = {}
    observations = {"collector": collector_status(last or ts, ts), "backup": backup}
    metrics = {}
    services = state.setdefault("services", {})
    services["backup"] = backup
    sources = state.setdefault("sources", {})
    try:
        resources = host(state, ts, metrics)
        resources.update(disks(ts, metrics))
        state["resources"] = resources
        observations.update(resources)
        item = check("Host telemetry", "healthy", "Read-only Linux counters.", "", ts=ts)
    except (OSError, ValueError, KeyError, IndexError, ZeroDivisionError):
        item = check("Host telemetry", "critical", "One or more host counters are unavailable.",
                     "Verify the read-only Linux mounts.", ts=ts)
    services["host"] = observations["host"] = item
    enabled = os.getenv("HEALTH_PROBES", "true").lower() == "true"
    due = []
    for key, (title, _) in SOURCES.items():
        old = sources.get(key, {})
        if not enabled:
            sources[key] = observations["source_"+key] = check(title, "disabled", "Probes disabled.", "", ts=ts)
        elif ts-old.get("ts", 0) >= 900 or old.get("level") == "disabled":
            due.append(key)
    # Limit upstream concurrency. Spread checks after the first complete baseline.
    if all(key in sources for key in SOURCES):
        due = due[:2]
    targets = list(CORE)+due
    if not enabled:
        targets.remove("public")
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {k: pool.submit(probe, k) for k in targets}
        monitor_database(state, ts, metrics, observations)
        for key, future in jobs.items():
            raw = future.result()
            target = sources if key in SOURCES else services
            item = evaluate(key, raw, target.get(key, {}))
            target[key] = item
            if key not in SOURCES or key == "cwe":
                observations["source_"+key if key == "cwe" else key] = item
            if key == "airflow":
                monitor_airflow(state, ts, observations, raw)
            if key == "public":
                expired = raw.get("expires")
                if expired:
                    days = (expired-ts)//DAY
                    level = "critical" if days < 7 else "warning" if days < 30 else "healthy"
                    services["tls"] = observations["tls"] = check(
                        "TLS certificate", level, f"{days} days remaining",
                        "Check the certificate renewal job.", ts=ts, expires=expired)
                elif raw["ok"] is None:
                    services.pop("tls", None)
                    observations["tls"] = check("TLS certificate", "disabled", "TLS probe unavailable.", "", ts=ts)
                elif "tls" in services:
                    services["tls"]["level"] = "unknown"
    if "public" not in targets:
        services.pop("tls", None)
        # The incident journal only advances on explicit observations.
        observations["tls"] = check("TLS certificate", "disabled", "Public probes disabled.", "", ts=ts)
        services["public"] = observations["public"] = check(
            "Public HTTPS", "disabled", "Public probes disabled.", "", ts=ts
        )
    if due or not enabled:
        affected = [it["name"] for key, it in sources.items() if key != "cwe" and it.get("ok") is False]
        if not enabled or any(key != "cwe" for key in due):
            levels = {it["level"] for key, it in sources.items() if key != "cwe"}
            worst = next(l for l in ("critical", "warning", "unknown", "healthy", "disabled") if l in levels)
            observations["git"] = check("GitHub feeds", worst, ", ".join(affected) or "No failed Git probes.",
                                        "Check shared network access and the affected Git sources.")
    try:
        age = max(0, ts-int((REPOS/".worker-alive").stat().st_mtime))
        worker = check("Airflow worker", "healthy" if age < 150 else "critical",
                       f"Celery replied {age} s ago", "Check worker and broker connectivity.", ts=ts)
    except OSError:
        worker = check("Airflow worker", "critical", "No Celery heartbeat.",
                       "Check the worker health check and repositories volume.", ts=ts)
    services["worker"] = observations["worker"] = service_observation("worker", worker, state)
    state["destinations"] = alerts.destinations()
    with database() as db:
        events = save(db, ts, state, metrics, observations)
    print(f"Saved {ts} · {len(events)} incident events", flush=True)
    result = alerts.notify(events)
    if result:
        with database() as db:
            _, current = previous(db)
            current["alert_delivery"] = dict(ts=ts, result=result)
            db.execute("UPDATE state SET data=? WHERE id=1", (json.dumps(current),))


def main():
    os.umask(0o077)
    mode = sys.argv[1:] or ["run"]
    if mode == ["check"]:
        with database() as db:
            last, _ = previous(db)
        sys.exit(0 if time.time()-last < 180 else 1)
    if mode in (["backup"], ["restore"]):
        with database() as db:
            evidence(db, mode[0], int(time.time()))
        return
    if mode == ["once"]:
        cycle(int(time.time()))
        return
    if mode != ["run"]:
        sys.exit("Use run, once, check, backup or restore")
    while True:
        start = time.monotonic()
        try:
            cycle(int(time.time()))
        except Exception as exc:
            print("Health cycle failed", type(exc).__name__, flush=True)
        time.sleep(max(1, 60-(time.monotonic()-start)))


if __name__ == "__main__":
    main()
