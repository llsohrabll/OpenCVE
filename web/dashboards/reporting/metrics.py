"""Authorized source rows and derived measurements for screen and downloads."""
from collections import Counter, defaultdict
from datetime import timedelta
from decimal import Decimal
from math import ceil
from statistics import median
from django.db.models import Q
from dashboards.ai.jobs import METERED
from dashboards.ai.models import AIRun, AIDraftMatch
from dashboards.notify import auto_email
from dashboards.notify.models import Dispatch, AutomationMatch, NoticeReview
from dashboards.operations import Finding, Event
from dashboards.triage import CLOSED
from .models import DeliveryDay, ReviewAssignment
from .tracking import batches
from .queue import bounded
from .engine import label, destination


def elapsed(a,b):
    if a and b and b >= a:
        return round((b-a).total_seconds()/60, 2)


def percentiles(values):
    seq = sorted(x for x in values if x is not None)
    if seq:
        return [round(median(seq),2), seq[ceil(.95*len(seq))-1],len(seq)]
    return [None,None,0]


def table(ctx, key, title, columns, rows):
    ctx["tables"][key] = dict(key=key,title=title,headers=columns.split("|"),rows=bounded(rows))


def providers(ctx):
    ds = bounded(Dispatch.objects.filter(route__project__in=ctx["selected"],channel__organization=ctx["org"],
        created_at__gte=ctx["start"],created_at__lt=ctx["end"]).exclude(cve_id="").select_related(
        "route__project","channel","review").order_by("-created_at"))
    states = ["accepted","failed","uncertain","held","canceled","queued","working"]
    summaries, timelines, raw = [],[],[]
    for provider in sorted({d.channel.provider for d in ds}):
        rows = [d for d in ds if d.channel.provider==provider]
        counts = Counter(j.state for j in rows)
        counts.update(batches(rows))
        n = counts["terminal"]
        percent = round(counts["accepted_batches"]*100/n,2) if n else None
        summaries.append([provider,*[counts[k] for k in states],counts["accepted_batches"],n,percent,
                          counts["attempts"], sum(not j.message_id for j in rows if j.attempts)])
    elapsed_times = defaultdict(list)
    for d in ds:
        accepted = d.finished if d.state=="accepted" else None
        times = [elapsed(d.imported_at,accepted),elapsed(d.event_at,d.imported_at),
                 elapsed(d.review.run.finished_at,d.review.created_at) if d.review else None,
                 elapsed(d.created_at,d.quiet_until) if d.quiet_until else None]
        for name,value in zip(["Refresh to acceptance","Source to refresh","Review before submission",
                               "Wait until quiet hours end"],times):
            elapsed_times[name].append(value)
        raw.append([d.cve_id,d.route.project.name,d.channel.provider,d.kind,d.state,
            str(d.message_id) if d.message_id else None,d.attempts,d.created_at,d.due,d.submitted,d.finished,
            d.event_at,d.imported_at,*times,d.state in ("queued","held","working") and d.due < ctx["stamp"]])
    for key,values in elapsed_times.items():
        timelines.append([key,*percentiles(values)])
    table(ctx,"providers","Provider reliability","Provider|Accepted|Failed|Uncertain|Held|Canceled|Queued|Working|Accepted batches|Terminal|Acceptance %|Attempts|Untracked",summaries)
    table(ctx,"timing","Timing in minutes","Stage|Median|P95|Measured items",timelines)
    table(ctx,"dispatch","Delivery items","CVE|Project|Provider|Cadence|Status|Message ID|Attempts|Created|Due|First submission|Finished|Event|Refresh|To acceptance min|Source min|Review min|Quiet wait min|Overdue",raw)
    ctx["delivery"] = dict(items=len(ds),accepted=sum(d.state=="accepted" for d in ds),
        uncertain=sum(d.state=="uncertain" for d in ds),late=sum(r[-1] for r in raw))
    archive = DeliveryDay.objects.filter(project__in=ctx["selected"]).select_related("project").order_by("-day")
    table(ctx,"archive","Retained totals","UTC completion day|Project|Provider|Accepted|Failed|Canceled|Accepted batches|Terminal|Attempts",
        ([d.day,d.project.name,d.provider,*[d.totals.get(k,0) for k in
            ("accepted","failed","canceled","accepted_batches","terminal","attempts")]] for d in archive.iterator()))


def generation(ctx):
    org, ps, ep = ctx["org"],ctx["selected"],ctx["endpoint"]
    scope = Q(project__in=ps, kind__in=METERED)
    if ctx["full"] and ctx["admin"]:
        scope |= Q(project=None, kind="sample")
    runs = AIRun.objects.filter(scope, endpoint__organization=org,
        created_at__gte=ctx["start"],created_at__lt=ctx["end"]).select_related("project").order_by("-created_at")
    rates = bounded(ep.modelrate_set.order_by("-effective")) if ep and ctx["admin"] else []
    totals, amounts, checks = Counter(), Counter(), Counter()
    rows, elapsed_ms, ids = [],[],set()
    for r in bounded(runs):
        model = r.usage.get("model")
        calls = r.usage.get("calls",[])
        total_in = total_out = cost = currency = effective = None
        if calls and all(c is not None for c in calls):
            total_in, total_out = map(sum,zip(*calls))
            rate = next((p for p in rates if p.model==model and p.effective <= r.created_at.date()),None)
            if rate:
                currency, effective = rate.currency, rate.effective
                cost = (rate.input_per_million*total_in + rate.output_per_million*total_out)/Decimal(1000000)
        sample = r.kind=="sample"
        if r.kind=="stable":
            checks[r.state] += 1
        count = len(calls) if calls else (0 if r.origin=="shared" else None)
        if sample:
            totals["samples"] += 1
        else:
            ids.add(r.cve_id)
            if r.origin=="shared":
                totals["shared"] += 1
            else:
                totals[r.state] += 1
                totals["attempts"] += count or 0
                totals["unknown"] += count is None
                totals["retries"] += max(0,(count or 0)-1)
                totals["unpriced"] += cost is None
                if cost is not None:
                    amounts[currency] += cost
                elapsed_ms.append(r.elapsed_ms)
        rows.append([r.cve_id or "Sample",r.project.name if r.project_id else "Synthetic", r.created_at,
                     r.origin,r.state,r.revision,None if r.kind=="stable" else r.prompt_version,r.elapsed_ms,count,total_in,total_out,
                     cost,currency,effective])
    deferred = AIDraftMatch.objects.filter(rule__project__in=ps, rule__endpoint__organization=org,
        state="waiting",deferred_until__isnull=False,event__gte=ctx["start"],event__lt=ctx["end"]).select_related("rule__project")
    table(ctx,"deferred","Deferred requests","CVE|Project|Event|Deferred until",
          ([m.cve_id,m.rule.project.name,m.event,m.deferred_until] for m in deferred.iterator()))
    totals.update(distinct=len(ids),deferred=len(ctx["tables"]["deferred"]["rows"]))
    ctx["activity"] = totals
    ctx["cost"] = ", ".join(f"{n:.6f} {k}" for k,n in sorted(amounts.items())) if amounts else "Unknown"
    table(ctx,"activity","AI activity","Real CVEs|Known attempts|Retries|Unmeasured runs|Succeeded|Held|Failed|Shared|Deferred|Samples|Median ms|P95 ms|Measured runs|Priced subtotal|Unpriced runs",
        [[*[totals[k] for k in ("distinct","attempts","retries","unknown","ok","held","failed","shared","deferred")],
         totals["samples"] if ctx["admin"] and ctx["full"] else None,*percentiles(elapsed_ms),ctx["cost"],totals["unpriced"]]])
    done = checks["ok"]+checks["held"]
    table(ctx,"stable","Stable alert checks","Passed|Withheld|Withheld %|Failed calls",
        [[checks["ok"],checks["held"],round(100*checks["held"]/max(done,1),1),checks["failed"]]] if done or checks["failed"] else [])
    table(ctx,"runs","AI requests","CVE|Project|Created|Origin|State|Endpoint rev|Prompt rev|Elapsed ms|Attempts|Input tokens|Output tokens|Estimate|Currency|Rate date UTC",rows)


def reviews(ctx):
    scope = dict(route__project__in=ctx["selected"],route__recipient__channel__organization=ctx["org"])
    span = dict(created_at__gte=ctx["start"], created_at__lt=ctx["end"])
    queue = AutomationMatch.objects.filter(**scope, state="waiting",action__startswith="ai_", route__active=True
        ).exclude(action=auto_email.ACTION).select_related("route__project","route__reviewer","route__backup","route__recipient__channel").order_by("created_at")
    waiting = [[m.cve_id, m.route.project.name, label(m.route.reviewer),label(m.route.backup) if m.route.backup_id else "",
                destination(m.route), m.created_at, m.action] for m in bounded(queue) if m.revision==m.route.revision]
    table(ctx,"waiting","Open review queue","CVE|Project|Reviewer|Backup|Destination|Waiting since|Action",waiting)
    ctx["waiting"] = len(waiting)
    ctx["oldest"] = waiting[0][5] if waiting else None
    events = NoticeReview.objects.filter(**scope, **span,run__project__in=ctx["selected"],
        run__endpoint__organization=ctx["org"]).select_related("run","route__project","author","route__recipient__channel")
    raw, counts, delays = [], Counter(), []
    for r in bounded(events):
        decision = "approved" if r.state=="queued" else r.state
        counts[decision] += 1
        delay = elapsed(r.run.finished_at,r.created_at) if r.version==1 else None
        delays.append(delay)
        raw.append([r.run.cve_id,r.route.project.name,label(r.author),destination(r.route),decision,r.created_at,delay])
    table(ctx,"decisions","Review history","CVE|Project|Analyst|Destination|Decision|Time|First decision min",raw)
    table(ctx,"outcomes","Analyst decisions","Approved|Edited|Rejected|Open now|Median first min|P95 first min|Measured",
          [[counts["approved"],counts["edited"],counts["rejected"],len(waiting),*percentiles(delays)]])
    if ctx["admin"]:
        changes = ReviewAssignment.objects.filter(**scope, **span).select_related("route__project","actor","reviewer","backup")
        table(ctx,"assignments","Assignment log","Project|Revision|Date|Assigned by|Reviewer|Backup",
            ([a.route.project.name,a.revision,a.created_at,label(a.actor),label(a.reviewer),label(a.backup)] for a in changes.iterator()))


def findings(ctx):
    today = ctx["stamp"].astimezone(ctx["zone"]).date()
    base = Finding.objects.filter(active=True, asset__organization=ctx["org"], asset__project__in=ctx["selected"],
            asset__active=True).select_related("asset__project","owner","cve").order_by("priority","due","pk")
    changes = Counter(bounded(Event.objects.filter(finding__in=base, action="Reopened",created_at__gte=ctx["start"],
                            created_at__lt=ctx["end"]).values_list("finding_id",flat=True)))
    counts, records, owners, fixes = Counter(), [], {}, []
    for f in bounded(base):
        active = f.status not in CLOSED
        counts["confirmed"] += active and f.certainty=="confirmed"
        counts["suspected"] += active and f.certainty in ("review","unknown")
        due = active and f.due < today
        expiry = bool(f.status=="risk_accepted" and f.review_on and f.review_on <= today+timedelta(days=7))
        counts["late"] += due
        counts["expiry"] += expiry
        counts["assigned"] += active and f.owner_id is not None
        duration = elapsed(f.created_at, f.resolved) if f.status=="resolved" and f.resolved and ctx["start"]<=f.resolved<ctx["end"] else None
        fixes.append(duration)
        if active and f.certainty=="confirmed":
            owners.setdefault(f.cve.cve_id,(label(f.owner),f.due,f.status))
        records.append([f.cve.cve_id, f.asset.project.name,f.certainty,f.status,label(f.owner),f.due,due,
            f.review_on,expiry,changes[f.pk],duration,f.assigned,f.resolved,str(f.pk)])
    ctx["exposure"] = counts
    table(ctx,"risk","Asset outcomes","Confirmed open|Suspected open|Assigned open|Overdue|Reopened events|Exceptions due|Median fix min|P95 fix min|Measured",
        [[counts["confirmed"],counts["suspected"],counts["assigned"],counts["late"],changes.total(),counts["expiry"],*percentiles(fixes)]])
    table(ctx,"findings","Asset findings","CVE|Project|Evidence|Status|Owner|Due|Overdue|Review date|Expiring|Reopens|Fix min|Assigned|Resolved|Finding ID", records)
    return owners
