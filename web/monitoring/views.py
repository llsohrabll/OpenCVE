"""Private, snapshot-only system health view. No request path runs probes."""
import json
import sqlite3
import time
from datetime import datetime, timezone

from django.contrib import admin, messages
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponseBadRequest
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from .build_identity import RELEASE, installed_fingerprint
from .probes import SOURCES
from .runner import collector_status
from .store import DAY, SEVERITY, database, previous, update_incident

TABS = {"overview": "Overview", "sources": "CVE sources", "services": "Services", "incidents": "Incidents"}
RANGES = {"1h": (3600, 60), "24h": (DAY, 900), "7d": (7*DAY, 7200)}
METRICS = {"cpu": ("CPU busy", "%"), "ram": ("Available RAM", "%"), "swap": ("Swap used", "%"),
           "paging": ("Swap activity", " KiB/s"), "database": ("Database size", " GiB"),
           "duration": ("Import time", " s"), "lag": ("Interval lag", " min")}


def stamp(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%d %b %Y, %H:%M") if ts else "—"


def age(ts, now):
    if not ts:
        return "Awaiting sample"
    seconds = max(0, now-ts)
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds//60}m ago"
    return f"{seconds//3600}h ago"


def chart(db, now, span, metric, choices):
    length, step = RANGES[span]
    label, unit = choices[metric]
    end = now-now%step+step
    start = end-length
    # Merge older summaries with raw data at the last closed quarter-hour.
    split = now-now%900 if step >= 900 else start
    buckets = [[] for _ in range(length//step)]
    for table, lo, hi in (("rollup", start, split), ("history", max(start, split), end)):
        for row in db.execute(f"SELECT ts,data FROM {table} WHERE ts>=? AND ts<? ORDER BY ts", (lo, hi)):
            value = json.loads(row["data"]).get(metric)
            if value is not None:
                buckets[(row["ts"]-start)//step].append(value if isinstance(value, list) else [value]*3+[1])
    points = []
    for i, batch in enumerate(buckets):
        if not batch:
            points.append(None)
            continue
        count = sum(x[3] for x in batch)
        points.append(dict(ts=stamp(start+i*step), low=min(x[0] for x in batch), high=max(x[1] for x in batch),
                           mean=sum(x[2]*x[3] for x in batch)/count, count=count))
    data = [x for x in points if x]
    peak = max((x["high"] for x in data), default=0)
    floor = min((x["low"] for x in data), default=0)
    average = sum(x["mean"]*x["count"] for x in data)/max(1, sum(x["count"] for x in data))
    ceiling = 100 if unit == "%" else max(peak*1.1, 0.1)
    def display(value):
        return f"{value:,.2f}{unit}"
    for i, p in enumerate(points):
        if p:
            p.update(pos=round((i+.5)*100/len(points), 3),
                     height=round(100*p["mean"]/ceiling, 3),
                     avg=display(p["mean"]), minimum=display(p["low"]), maximum=display(p["high"]))
    return dict(name=label, peak=display(peak), floor=display(floor), average=display(average),
                ceiling=display(ceiling), start=stamp(start), end=stamp(now), step=step//60,
                data=data[::-1], width=round(71/len(points), 3))


def storage_trends(db, now, disks):
    series = {d["key"]: [] for d in disks}
    for ts, raw in db.execute("SELECT ts,data FROM rollup WHERE ts>=? ORDER BY ts", (now-8*DAY,)):
        summary = json.loads(raw)
        for key in series:
            if key in summary:
                series[key].append((ts, summary[key][2]))
    for disk in disks:
        entries = series[disk["key"]]
        if len(entries) < 7*80 or entries[-1][0]-entries[0][0] < 7*DAY:
            continue
        delta = (entries[0][1]-entries[-1][1])*DAY/(entries[-1][0]-entries[0][0])
        disk["growth"] = f"{delta:+.2f} GiB/day"
        if delta > .005:
            disk["remaining"] = f"{entries[-1][1]/delta:.1f} days at this rate"


def present(item, now, ttl):
    result = dict(item)
    for key in ("ts", "success", "interval", "attempt", "due", "observed", "expires", "restore"):
        result[key+"_label"] = stamp(item.get(key))
    result["age"] = age(item.get("ts"), now)
    if item.get("level") != "disabled" and now-item.get("ts", 0) > ttl:
        result.update(level="unknown", stale=True)
    return result


def display_data(db, now, tab, span, metric):
    ts, state = previous(db)
    if not ts:
        return {}
    collector = collector_status(ts, now)
    stale = now-ts > 120
    resources = {k: present(v, now, 120) for k, v in state.get("resources", {}).items()}
    disks = [dict(v, key=k) for k, v in resources.items() if k.startswith("disk_")]
    disks.sort(key=lambda d: (-SEVERITY[d["level"]], -d.get("percent", 0)))
    cards = []
    for key in ("cpu", "ram", "disk", "swap"):
        if key == "disk":
            disk = disks[0] if disks else {}
            cards.append(dict(disk, name="Storage free", key=disk.get("key", "cpu")))
        else:
            cards.append(dict(resources.get(key, {"name": key.upper()}), key=key))
    tasks = {k: present(v, now, 0 if stale else 720) for k, v in state.get("tasks", {}).items()}
    sources = []
    for key, (title, _) in SOURCES.items():
        remote = state.get("sources", {}).get(key, {"level": "unknown", "name": title})
        sources.append(dict(key=key, probe=present(remote, now, 0 if stale else 1500),
                            task=tasks.get(key, {"level": "unknown", "detail": "Awaiting task history"})))
    services = [present(v, now, 0 if stale else 720 if k.startswith(("delivery", "evidence")) else 150)
                for k, v in state.get("services", {}).items()]
    services.insert(0, present(collector, now, 120))
    checks = list(resources.values())+services+[s["probe"] for s in sources]+[s["task"] for s in sources]
    if "process" in tasks:
        checks.append(tasks["process"])
    active = []
    history = []
    for row in db.execute("""SELECT * FROM incidents WHERE recovered IS NULL
                             ORDER BY level='critical' DESC, started DESC"""):
        active.append(dict(row, start=stamp(row["started"]), ack_at=stamp(row["ack_time"]),
                           muted=stamp(row["mute_until"]) if row["mute_until"] > now else None))
    if tab == "incidents":
        for row in db.execute("""SELECT i.name,i.id,a.ts,a.actor,a.event FROM audit a JOIN incidents i
                                 ON i.id=a.incident ORDER BY a.ts DESC,a.rowid DESC LIMIT 100"""):
            history.append(dict(row, at=stamp(row["ts"])))
    level = max([i["level"] for i in checks+active], key=SEVERITY.get)
    coverage = state.get("coverage", {})
    coverage_rows = []
    if coverage.get("total"):
        for key in ("cvss", "epss", "product", "cwe"):
            n = coverage[key]
            coverage_rows.append(dict(name=key.upper() if key != "product" else "Product",
                                      count=f"{n:,}", percent=round(n*100/coverage["total"], 1)))
    ctx = dict(ts=stamp(ts), age=age(ts, now), level=level, stale=stale, cards=cards, disks=disks,
               unknown=sum(c["level"]=="unknown" for c in checks), active=active, audit=history,
               sources=sources, services=services, process=tasks.get("process"),
               reached=sum(s["probe"]["level"]=="healthy" for s in sources),
               coverage=coverage, coverage_rows=coverage_rows, covered_at=stamp(coverage.get("ts")),
               coverage_stale=now-coverage.get("ts", 0)>3900 or stale,
               destinations=state.get("destinations", []), delivery=state.get("alert_delivery", {}))
    container = db.execute("SELECT ts,data FROM web_sample WHERE id=1").fetchone()
    if container:
        ctx["container"] = dict(json.loads(container["data"]), at=stamp(container["ts"]),
                                stale=now-container["ts"]>120)
    if tab == "overview":
        choices = {**METRICS, **{d["key"]: ("Free space · "+d["labels"][0], " GiB")
                                 for d in disks if d.get("labels")}}
        if metric not in choices:
            metric = "cpu"
        storage_trends(db, now, disks)
        ctx.update(metric=metric, choices=choices, chart=chart(db, now, span, metric, choices))
    return ctx


@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def health(request):
    if not (request.user.is_active and request.user.is_staff and request.user.is_superuser):
        raise PermissionDenied
    if not request.health_page_enabled:
        raise Http404
    tab = request.GET.get("tab", "overview")
    span = request.GET.get("range", "1h")
    if tab not in TABS or span not in RANGES:
        return HttpResponseBadRequest("Unknown health view")
    context = {**admin.site.each_context(request), "title": "System health", "tab": tab,
               "tabs": TABS, "span": span, "ranges": RANGES,
               "web_release": RELEASE, "web_fingerprint": installed_fingerprint()}
    now = int(time.time())
    try:
        with database() as db:
            if request.method == "POST":
                key = request.POST.get("id", "")
                if not key.isascii() or not key.isdigit() or len(key) > 12:
                    return HttpResponseBadRequest("Invalid incident")
                actor = request.user.get_username()
                if not update_incident(db, now, int(key), actor, request.POST.get("action")):
                    return HttpResponseBadRequest("Invalid action or closed incident")
                messages.success(request, "Incident updated.")
                return redirect(reverse("system_health")+"?tab=incidents")
            context.update(display_data(db, now, tab, span, request.GET.get("metric", "cpu")))
    except (sqlite3.Error, OSError, json.JSONDecodeError):
        context["unavailable"] = True
    from dashboards.notify.views import health_rows
    from dashboards.notify.jobs import manager
    org = getattr(request, "current_organization", None)
    if org and manager(request.user, org):
        context.update(health_rows(org))
    return render(request, "admin/health.html", context)
