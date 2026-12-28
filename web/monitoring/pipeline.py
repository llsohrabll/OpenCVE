"""Read bounded operational evidence, never workflow logs, environment or task arguments."""
import json
import re
import time
from contextlib import closing

import psycopg2
from psycopg2.extras import RealDictCursor

from .probes import REPOS, SOURCES, local_head
from .store import check

TASKS = {"kb_refresh.fetch_"+key: key for key in SOURCES if key != "cwe"}
TASKS.update({"kb_refresh.process_kb": "process", "sync_weaknesses": "cwe"})


def epoch(dt):
    return int(dt.timestamp()) if dt else None


def task_status(key, data, dag, ts, seeded):
    last = data.get("interval")
    age = ts-last if last else None
    state = data.get("state") or "Waiting for first run"
    weekly = key == "cwe"
    due = dag.get("due") if dag else None
    level = "healthy"
    if not dag or not dag["is_active"] or dag["has_import_errors"]:
        state, level = "Workflow unavailable", "critical"
    elif dag["is_paused"]:
        state, level = ("Paused", "warning") if seeded else ("Initial setup", "disabled")
    elif not seeded and not weekly:
        state, level = "Initial import", "unknown"
    elif weekly:
        # The first scheduled interval can be well after the installation date.
        deadline = (last+7*86400) if last else min(filter(None, (data.get("attempt"), due)), default=None)
        late = ts-deadline if deadline else 0
        level = "critical" if late > 86400 else "warning" if late > 21600 else "healthy" if last else "unknown"
    elif age is None:
        age = ts-data["attempt"] if data.get("attempt") else ts-(due or ts)
        level = "critical" if age > 14400 else "warning" if age > 7200 else "unknown"
    elif age > 7200:
        level = "critical" if age > 14400 else "warning"
    if state in ("failed", "upstream_failed", "up_for_retry") and level != "critical":
        level = "warning"
    data["due"] = due
    detail = state.replace("_", " ").capitalize()
    if data.get("retries"):
        detail += f" · {data['retries']} retries"
    if data.get("duration") is not None:
        detail += f" · Last success took {data['duration']:.1f} s"
    if last:
        detail += f" · Interval lag {(ts-last)/3600:.1f} h"
    name = "KB processing" if key == "process" else SOURCES[key][0] + (" import" if weekly else " fetch")
    return check(name, level, detail, "Review the last failed task and its upstream dependencies in Airflow.",
                 ts=ts, **data)


def workflow(cursor, ts):
    cursor.execute("""SELECT dag_id, is_paused, is_active, has_import_errors, next_dagrun_create_after
                      FROM dag WHERE dag_id IN ('opencve','sync_weaknesses')""")
    dags = {r["dag_id"]: dict(r, due=epoch(r["next_dagrun_create_after"])) for r in cursor.fetchall()}
    cursor.execute("""SELECT EXISTS(SELECT 1 FROM opencve_variables
                      WHERE right(name,15)='_initial_import' AND value->>'complete'='true')
                      OR EXISTS(SELECT 1 FROM opencve_cves) AS seeded""")
    seeded = cursor.fetchone()["seeded"]
    cursor.execute("""
        WITH runs AS (
          SELECT t.task_id,t.state,t.try_number,t.end_date,t.duration,d.data_interval_end,
                 row_number() OVER (PARTITION BY t.task_id ORDER BY d.data_interval_end DESC) AS position,
                 row_number() OVER (PARTITION BY t.task_id,t.state ORDER BY d.data_interval_end DESC) AS latest
          FROM task_instance t JOIN dag_run d USING(dag_id,run_id)
          WHERE t.dag_id IN ('opencve','sync_weaknesses') AND t.task_id=ANY(%s)
          AND d.run_type='scheduled' AND d.data_interval_end IS NOT NULL)
        SELECT * FROM runs WHERE position=1 OR (state='success' AND latest=1)
    """, (list(TASKS),))
    tasks = {key: {} for key in TASKS.values()}
    for row in cursor.fetchall():
        info = tasks[TASKS[row["task_id"]]]
        if row["position"] == 1:
            info.update(state=row["state"], retries=max(0, (row["try_number"] or 0)-1),
                        attempt=epoch(row["data_interval_end"]))
        if row["state"] == "success":
            info.update(success=epoch(row["end_date"]), duration=row["duration"],
                        interval=epoch(row["data_interval_end"]))
    results = {}
    for key, info in tasks.items():
        dag = dags.get("sync_weaknesses" if key == "cwe" else "opencve")
        if key in SOURCES and key != "cwe":
            info["local"] = local_head(SOURCES[key][1])
        results[key] = task_status(key, info, dag, ts, seeded)
    process = results["process"]
    blocked = [SOURCES[k][0] for k in SOURCES if k != "cwe"
               and results[k].get("state") in ("failed", "up_for_retry")]
    if blocked:
        process["detail"] += " · Blocked by " + ", ".join(blocked)
    try:
        with (REPOS/".kb-processed.json").open() as f:
            report = json.loads(f.read(512))
        if (report["interval"] == process.get("interval") and
                re.fullmatch("[0-9a-f]{12}|unchanged", report["revision"])):
            process["detail"] += f" · {int(report['writes']):,} CVE writes · {report['revision']}"
    except (OSError, KeyError, ValueError, TypeError):
        pass
    return results


def coverage(cursor, ts):
    cursor.execute("""
        SELECT count(*) AS total, count(*) FILTER(WHERE
        coalesce(metrics#>>'{cvssV3_1,data,score}',metrics#>>'{cvssV4_0,data,score}',
                 metrics#>>'{cvssV3_0,data,score}') IS NOT NULL) AS cvss,
        count(metrics#>>'{epss,data,score}') AS epss,
        count(*) FILTER(WHERE EXISTS(SELECT FROM jsonb_array_elements_text(vendors) p
                                    WHERE strpos(p,'$PRODUCT$')>0)) AS product,
        count(*) FILTER(WHERE EXISTS(SELECT FROM jsonb_array_elements_text(weaknesses) c
                                    WHERE c ~ '^CWE-[1-9][0-9]*$')) AS cwe
        FROM opencve_cves WHERE created_at>=now()-interval '7 days' AND created_at<now()
    """)
    result = dict(cursor.fetchone(), ts=ts)
    cursor.execute("""SELECT count(*) AS kev, max(metrics#>>'{kev,data,dateAdded}') AS added
                      FROM opencve_cves WHERE metrics @> '{"kev":{}}'
                      AND metrics#>>'{kev,data,dateAdded}' IS NOT NULL""")
    result.update(cursor.fetchone())
    return result


def deliveries(cursor, ts):
    cursor.execute("""WITH status AS (
        SELECT status,created_at,details->>'channel' AS channel,
               row_number() OVER(PARTITION BY details->>'channel' ORDER BY created_at DESC) AS pos
        FROM opencve_automation_execution_results WHERE output_type='notification_sent'
          AND status IN ('failed','success') AND created_at>now()-interval '30 days')
        SELECT channel,max(created_at) AS latest, count(*) FILTER (WHERE status='failed') AS failures,
          count(*) AS attempts, bool_or(pos=1 AND status='failed') AS failed
        FROM status WHERE pos<=3 GROUP BY channel ORDER BY latest DESC LIMIT 20""")
    rows = cursor.fetchall()
    if not rows:
        return {"delivery": check("Project notifications", "disabled", "No deliveries in 30 days.", "", ts=ts)}
    import hashlib
    items = {}
    for row in rows:
        channel = row["channel"] or "Unknown"
        # Names may include recipient addresses or secrets. Use a stable, opaque identifier.
        alias = hashlib.sha256(channel.encode()).hexdigest()[:8]
        level = "warning" if row["failed"] and row["failures"] >= 2 else "healthy"
        detail = ("Failed" if row["failed"] else "Delivered") + f" · {row['failures']} of {row['attempts']} failed"
        items["delivery_"+alias] = check("Project channel "+alias, level, detail,
                                        "Review project notification executions.", ts=ts,
                                        observed=epoch(row["latest"]))
    return items


def inspect_database(dsn, ts, deep, with_coverage):
    start = time.monotonic()
    with closing(psycopg2.connect(dsn, connect_timeout=3, application_name="health-monitor",
                                  options="-c statement_timeout=6000 -c lock_timeout=1500")) as conn:
        conn.set_session(readonly=True, autocommit=True)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""SELECT pg_database_size(current_database()) AS bytes,
                current_setting('max_connections')::int AS capacity,
                (SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend') AS connections""")
            db = cur.fetchone()
            elapsed = round(1000*(time.monotonic()-start))
            ratio = db["connections"]/db["capacity"]
            pg = check("PostgreSQL", "critical" if ratio >= .95 else "warning" if ratio >= .85 else "healthy",
                       f"{db['connections']}/{db['capacity']} connections · {db['bytes']/2**30:.2f} GiB",
                       "Inspect connection use and database capacity.", ts=ts, ms=elapsed, size=db["bytes"]/2**30)
            services = {"postgres": pg}
            result = {"services": services}
            try:
                cur.execute("""SELECT (SELECT max(latest_heartbeat) FROM job WHERE job_type='SchedulerJob') AS beat,
                              (SELECT min(queued_dttm) FROM task_instance WHERE state='queued') AS queued""")
                row = cur.fetchone()
                beat = epoch(row["beat"])
                lag = max(0, ts-beat) if beat else None
                queue = max(0, ts-epoch(row["queued"])) if row["queued"] else 0
                services["scheduler"] = check("Airflow scheduler", "healthy" if lag is not None and lag < 90 else "critical",
                                              f"Heartbeat {lag} s ago" if beat else "No heartbeat",
                                              "Check scheduler logs and paused workflows.", ts=ts)
                services["queue"] = check("Airflow queue", "critical" if queue > 900 else "warning" if queue > 300 else "healthy",
                                          f"Oldest queued task {queue} s" if queue else "No waiting jobs",
                                          "Check worker capacity and broker connectivity.", ts=ts)
                if deep:
                    result["tasks"] = workflow(cur, ts)
                    result["deliveries"] = deliveries(cur, ts)
                if with_coverage:
                    result["coverage"] = coverage(cur, ts)
            except (psycopg2.Error, OSError, ValueError, KeyError) as exc:
                result["error"] = type(exc).__name__
            return result
