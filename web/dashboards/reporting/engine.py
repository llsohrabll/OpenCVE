"""Read-only replay of the selection and routing engines. No job creation."""
from collections import Counter, defaultdict
from copy import copy
from dataclasses import replace
from datetime import time
from types import SimpleNamespace
from zoneinfo import ZoneInfo
from dashboards import selection
from dashboards.ai import analysis, contract, jobs as ai, profile
from dashboards.ai.models import AIRun
from dashboards.notify import jobs, smart, stable_alerts
from dashboards.notify.models import NoticeRoute, Dispatch
from projects.models import Automation, Notification
from . import queue


def band(row):
    score = float(row.score or 0)
    return ("Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4
            else "Low" if score else "Unknown")


def new_kev(row):
    return any("kev" in m["event_times"] for m in row.matches)


def coverage(report):
    rows = report.rows
    return dict(matches=report.matched, distinct=len(rows), overlap=sum(len(r.matches)>1 for r in rows),
                critical=sum(band(r) == "Critical" for r in rows), kev=sum(map(new_kev,rows)),
                unscored=sum(band(r) == "Unknown" for r in rows), skipped=report.skipped_count)


def trends(report):
    groups = defaultdict(set)
    for r in report.rows:
        for m in r.matches:
            for k in m["keys"]:
                groups[("Vendor", k.split(" / ")[0])].add(r.cve.cve_id)
                if " / " in k:
                    groups[("Product", k)].add(r.cve.cve_id)
    return {k: len(v) for k,v in groups.items()}


def label(user):
    # Replace addresses and numeric handles with a stable local analyst ID.
    if not user:
        return "Unassigned"
    name = user.get_username()
    if name and "@" not in name and not any(ch.isdigit() for ch in name) and len(name) <= 48:
        return name
    return "Analyst " + str(user.pk)[:8]


def destination(r):
    return "Target " + jobs.fingerprint(r.recipient)[:8] if r.recipient_id else "Example A"


def due(r, stamp, kind, urgent):
    opts = dict(daily=kind=="daily", weekly=kind=="weekly")
    base = copy(r)
    base.quiet_start = None
    normal = jobs.schedule(r, stamp, **opts)
    actual = jobs.schedule(r, stamp, urgent=urgent, **opts)
    delay = normal > jobs.schedule(base, stamp, **opts)
    return actual, ("Bypass" if actual < normal else "Quiet" if delay else "Standard")


def scopes(ctx):
    projects = ctx["selected"]
    routes = defaultdict(list)
    enabled = set()
    for model in (Notification, Automation):
        enabled.update(model.objects.filter(project__in=projects, is_enabled=True).values_list("project_id",flat=True))
    if ctx["mode"] == "saved":
        for r in queue.bounded(NoticeRoute.objects.filter(project__in=projects, mode="smart",
                recipient__channel__organization=ctx["org"]).select_related("project__selection_policy",
                "recipient__channel__operator","reviewer","backup","owner").order_by("pk")):
            blocker = ""
            try:
                jobs.eligible(r, jobs.assignee(r))
                if not jobs.administer(r.recipient.channel.operator, r.recipient.channel):
                    blocker = "Channel authorization"
            except ai.Canceled as exc:
                blocker = str(exc)
            routes[r.project_id].append((r,blocker))
    items = []
    for p in projects:
        if ctx["mode"] != "saved":
            settings = {k:v[1] for k,v in smart.CONDITIONS.items()}
            settings.update(updates=False, patch=False, fallback=False, bypass=False, weekday=0)
            r = NoticeRoute(project=p, timezone=ctx["tz"], daily_at=time(8,30), mode="smart", automation=settings)
            routes[p.pk].append((r,""))
        policy = getattr(p,"selection_policy",None)
        keys = set(selection.project_subscription_vendor_keys(p))
        summary = selection.describe(selection.rules_for(p))
        items.append(dict(name=p.name, id=str(p.pk), legacy=p.pk in enabled,
            rules=summary, revision=getattr(policy,"revision",0), state=getattr(policy,"mode","Off"),
            modified=getattr(policy,"updated_at",None), scope=contract.digest(sorted(keys))[:10],
            keys=len(keys), routes=len(routes[p.pk])))
    ctx["scope"] = items
    return routes


def forecast(ctx, report):
    routes = scopes(ctx)
    stamp, ep = ctx["stamp"], ctx["endpoint"]
    ids = [r.cve.cve_id for r in report.rows]
    prior, attempts, existing, checked = defaultdict(list), Counter(), {}, set()
    if ep and ctx["admin"]:
        every = AIRun.objects.filter(endpoint=ep, project__in=ctx["selected"], cve_id__in=ids)
        runs = every.filter(kind="preview")
        today = stamp.replace(hour=0,minute=0,second=0,microsecond=0)
        attempts.update(queue.bounded(every.filter(kind__in=ai.METERED, created_at__gte=today).exclude(origin="shared").values_list("cve_id",flat=True)))
        for run in queue.bounded(runs.filter(revision=ep.revision, prompt_version=ep.prompt_version, signature=ep.verified,
                state="ok", draft__has_key="analysis_fa").only("cve_id","draft","evidence_hash","material_hash")):
            prior[run.cve_id].append(run)
        checked = set(every.filter(kind="stable", state="ok", revision=ep.revision, signature=ep.verified,
            material_hash=profile.current()).values_list("project_id", "evidence_hash"))
    if ctx["mode"]=="saved":
        for d in queue.bounded(Dispatch.objects.filter(route__project__in=ctx["selected"],channel__organization=ctx["org"],
                cve_id__in=ids).exclude(unique_key=None).select_related("review")):
            existing[d.unique_key] = d
    ctx["quota"] = ai.budget(ep) if ep and ctx["admin"] else None
    results = []
    for row in report.rows:
        cid = row.cve.cve_id
        if not contract.IDENTIFIER.fullmatch(cid):
            continue
        data = contract.evidence(row.cve)
        enriched = public = None
        for match in row.matches:
            p = match["project"]
            local = replace(row, matches=[match], latest=max(match["event_times"].values()))
            keys = {k for k in selection.strings(row.cve.vendors) if selection.label(k) in match["keys"]}
            for route, blocked in routes[p.pk]:
                if len(results) >= queue.MAX_ROWS:
                    raise queue.TooLarge
                action, reason = smart.decide(route, local, data, keys)
                if blocked:
                    action, reason = "off", blocked
                kind = action.removeprefix("ai_")
                stable = action == stable_alerts.ACTION
                draft = stable or action.startswith("ai_")
                source = data
                reusable = False
                material = held = ""
                if stable:
                    public = public or stable_alerts.forecast(row.cve)
                    held = public["held"]
                    material = contract.digest([str(p.pk), public["evidence"], stable_alerts.KIND])
                    reusable = (p.pk, public["evidence"]) in checked
                elif draft:
                    if enriched is None:
                        enriched = analysis.enrich(row.cve)
                    source = enriched
                    material = ai.reuse_key(p, source)
                    for run in prior[cid]:
                        if run.evidence_hash == contract.digest(source) or run.material_hash == material:
                            try:
                                contract.validate(contract.dump(run.draft),source)
                            except contract.InvalidOutput:
                                continue
                            reusable = True
                            break
                urgent = kind in ("instant", *smart.AUTOMATIC) and smart.urgent(SimpleNamespace(reason=reason))
                cutoff, timing = due(route,stamp,kind,urgent)
                dest = destination(route)
                provider = route.recipient.channel.provider if route.recipient_id else ctx["mode"]
                facts = smart.material(source)
                if kind=="patch":
                    facts["reference_event"] = local.latest.isoformat()
                purpose = "review" if draft else kind
                fingerprint = jobs.fingerprint(route.recipient) if route.recipient_id else dest
                unique = (stable_alerts.unique(fingerprint, cid, reason == stable_alerts.ESCALATION) if stable
                          else contract.digest([fingerprint, cid, facts, purpose]))
                old = existing.get(unique)
                status = "Withheld" if held else ""
                if old:
                    status = "Already " + old.state
                    if old.route_id == route.pk and old.state=="queued":
                        try:
                            jobs.inspect(old)
                            status = "Approved" if old.review_id else "Queued"
                            cutoff = old.due
                        except (ai.Canceled,contract.InvalidOutput):
                            status = "Recheck failed"
                results.append(dict(project=p.name, pid=str(p.pk), cid=cid, action=action, kind=kind, reason=reason,
                    revision=route.revision if route.recipient_id else 0, target=dest, provider=provider,
                    reviewer=label(route.reviewer), backup=label(route.backup) if route.backup_id else "",
                    route=str(route.pk), digest=kind in ("daily","weekly"), draft=draft, material=material,
                    reusable=reusable, unique=unique, status=status, attempts=attempts[cid], cutoff=cutoff,
                    local=cutoff.astimezone(ZoneInfo(route.timezone)).strftime("%d %b %H:%M %Z"), timing=timing))
    return results


def batches(rows):
    buckets = Counter()
    count = 0
    for r in rows:
        if not r["digest"]:
            count += 1
        else:
            buckets[(r["route"],r["provider"],r["target"],r["kind"],r["cutoff"])] += 1
    for (_,provider,*_), n in buckets.items():
        limit = 20 if provider=="smtp" else 3
        count += (n+limit-1)//limit
    return count


def totals(rows, quota):
    seen, drafts, new = set(), {}, set()
    ready, possible, output = [], [], []
    counters = Counter()
    # Already queued approvals take precedence over a projected duplicate.
    for item in sorted(rows,key=lambda x: x["status"] not in ("Approved","Queued")):
        r = item.copy()
        output.append(r)
        r.update(generation="", outcome="Dashboard", ready=False, included=False)
        if r["kind"] == "off":
            counters["off"] += 1
            continue
        if r["draft"]:
            key = r["material"]
            if r["status"] == "Withheld":
                r["outcome"] = "Withheld"
                counters["suppressed"] += 1
                continue
            if key in drafts:
                generation = "Shared" if drafts[key] != "Deferred" else "Deferred"
            elif r["reusable"]:
                generation = "Reusable"
            elif r["attempts"] >= 3 or (not r["attempts"] and r["cid"] not in new and quota is not None and len(new) >= quota):
                generation = "Deferred"
            else:
                generation = "New"
                if not r["attempts"]:
                    new.add(r["cid"])
            drafts.setdefault(key,generation)
            if generation=="Shared":
                counters["Shared"] += 1
            r["generation"] = generation
            counters["eligible"] += 1
            if r["kind"] not in smart.AUTOMATIC and not r["status"] and generation != "Deferred":
                counters["reviews"] += 1
        if r["unique"] in seen or r["status"] not in ("","Approved","Queued"):
            r["outcome"] = r["status"] or "Duplicate"
            counters["suppressed"] += 1
            continue
        seen.add(r["unique"])
        if r["generation"] == "Deferred":
            r["outcome"] = "Deferred"
            continue
        possible.append(r)
        r["included"] = True
        counters["digest" if r["digest"] else "instant"] += 1
        counters[r["timing"]] += 1
        if r["kind"] in smart.AUTOMATIC and not r["status"]:
            r["outcome"] = "Automatic after validation"
        elif r["draft"] and r["status"] != "Approved":
            r["outcome"] = "Needs approval"
        else:
            ready.append(r)
            r.update(ready=True, outcome=r["status"] or "Ready")
    counters.update(drafts.values())
    counters.update(drafts=len(drafts), ready=batches(ready), possible=batches(possible), items=len(possible))
    return counters, output
