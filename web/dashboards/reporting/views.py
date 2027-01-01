"""On-demand management reports. Every request revalidates the full project set."""
from collections import Counter, defaultdict
from datetime import datetime, time, timedelta, timezone
from decimal import Decimal
from urllib.parse import urlencode
from zoneinfo import ZoneInfo
from django import forms
from django.core.paginator import Paginator
from django.http import Http404, HttpResponse
from django.shortcuts import render, redirect
from django.utils.timezone import now, override
from authorization.permissions import PROJECT_NOTIFICATIONS_VIEW
from authorization.policies import get_project_permissions
from dashboards import selection
from dashboards.workspace import private
from dashboards.governance.audit import log as journal
from dashboards.ai import jobs
from dashboards.ai.models import AIEndpoint
from dashboards.selection_views import sync_time
from dashboards.notify import smart
from . import engine, metrics, queue
from .metrics import table
from .models import ModelRate

WINDOWS = {"24h":"24 hours","7d":"7 days","30d":"30 days","week":"Last complete week"}
MODES = {"smtp":"Simulate email","telegram":"Simulate Telegram","bale":"Simulate Bale","element":"Simulate Element","saved":"Saved smart routes"}
ZONES = ("Asia/Tehran","UTC")
UTC = timezone.utc


class PriceForm(forms.Form):
    effective = forms.DateField(widget=forms.DateInput(attrs={"type":"date"}))
    currency = forms.RegexField(r"^[A-Z]{3}$",max_length=3,initial="USD")
    input_per_million = forms.DecimalField(max_digits=15,decimal_places=6,min_value=Decimal(0))
    output_per_million = forms.DecimalField(max_digits=15,decimal_places=6,min_value=Decimal(0))


def range_label(ctx, a,b):
    return " – ".join(x.astimezone(ctx["zone"]).strftime("%Y-%m-%d %H:%M") for x in (a,b))


def report(ctx):
    ps, start,end = ctx["selected"],ctx["start"],ctx["end"]
    current = selection.select(ps,start,end,preview=True,limit=queue.MAX_ROWS)
    previous = selection.select(ps,start-(end-start),start,preview=True,limit=queue.MAX_ROWS)
    c, old = map(engine.coverage,(current,previous))
    ctx.update(counts=c, prior=old, missing=current.incomplete, earlier_missing=previous.incomplete,
        sync=sync_time(), tables={}, projects_label=", ".join(p.name for p in ps))
    table(ctx,"coverage","Selection totals","Period|Matches|Distinct|Overlap|Critical|New KEV|Unscored|Excluded",
        [["Current",*c.values()],["Prior",*old.values()]])
    table(ctx,"exclusions","Excluded matches","Period|Reason|Project matches",
          ([when,reason,n] for when,obj in (("Current",current),("Prior",previous)) for reason,n in obj.skip_reasons))
    for key,source in (("records",current),("previous",previous)):
        table(ctx,key,"CVE matches" if key=="records" else "Prior matches",
            "CVE|Project|Risk|CVSS|EPSS %|New KEV|Overlap|Event|Reasons|Subscriptions",
            ([r.cve.cve_id,m["project"].name,engine.band(r),float(r.score) if r.score else None,r.epss,
              "Yes" if "kev" in m["event_times"] else "No","Yes" if len(r.matches)>1 else "No",
              max(m["event_times"].values()),", ".join(m["events"]),", ".join(m["keys"])]
             for r in source.rows for m in r.matches))
    trend, baseline = map(engine.trends,(current,previous))
    comparison = [[*k, trend.get(k,0),baseline.get(k,0),trend.get(k,0)-baseline.get(k,0)]
                  for k in sorted(set(trend)|set(baseline),key=lambda k:(-trend.get(k,0),k))]
    table(ctx,"trends","Coverage trends","Type|Subscription|Current|Prior|Change",comparison)
    ctx["trend"] = []
    for category in ("Vendor","Product"):
        vals = [r for r in comparison if r[0]==category][:5]
        top = max([v for r in vals for v in r[2:4]]+[1])
        ctx["trend"].append((category,[(r[1],r[2],r[3],round(r[2]*100/top),round(r[3]*100/top)) for r in vals]))
    forecast = engine.forecast(ctx,current)
    scopes = ctx["scope"]
    table(ctx,"scope","Selection scope","Project|Mode|Selection rev|Rules|Subscriptions|Scope ID|Policy updated|Smart routes|Legacy enabled",
        ([s[k] for k in ("name","state","revision","rules","keys","scope","modified","routes","legacy")] for s in scopes))
    groups = []
    for p in ps:
        groups.append((p.name,[r for r in forecast if r["pid"]==str(p.pk)],current.counts[p.pk],previous.counts[p.pk]))
    groups.append(("Combined",forecast,len(current.rows),len(previous.rows)))
    summaries = []
    alternatives = []
    columns = ["eligible","drafts","Reusable","Shared","New","Deferred","reviews","instant","digest","off",
               "suppressed","Quiet","Bypass","ready","possible"]
    for name,rows,n,prev in groups:
        totals, detailed = engine.totals(rows,ctx["quota"])
        summaries.append([name,n,prev,*[totals[k] for k in columns]])
        if rows is not forecast:
            alternatives.extend(detailed)
    ctx["totals"] = totals
    ctx["workload"] = [dict(name=r[0], cves=r[1],calls=r[7], shared=r[6],
                         reviews=r[9],ready=r[-2],possible=r[-1]) for r in summaries]
    table(ctx,"forecast","Workload forecast","Project|CVEs|Prior|AI items|Drafts|Reusable|Shared|New calls|Deferred|Decisions|Immediate|Digest items|Dashboard|Suppressed|Quiet|Bypass|Ready batches|If approved",summaries)
    for key, title, source in [("routes","Route decisions",detailed),("alone","Independent projects",alternatives)]:
        table(ctx,key,title,
            "CVE|Project|Rule rev|Destination|Provider|Reviewer|Backup|Action|Reason|Draft|Outcome|Route time|Cutoff UTC|Timing|Ready|Included|Decision needed",
            ([r[k] for k in ("cid","project","revision","target","provider","reviewer","backup","action","reason",
              "generation","outcome","local","cutoff","timing","ready","included")] +
              [r["draft"] and r["kind"] not in smart.AUTOMATIC and not r["status"] and r["generation"] != "Deferred"] for r in source))
    workloads = defaultdict(list)
    for r in detailed:
        if r["kind"]!="off":
            workloads[r["project"],r["reviewer"],r["target"],r["provider"],r["kind"],r["local"],r["cutoff"]].append(r)
    table(ctx,"schedule","Reviewer workload","Project|Analyst|Target|Provider|Cadence|Route time|Cutoff UTC|Decisions|Ready batches|If approved",
        ([*k,sum(r["draft"] and r["kind"] not in smart.AUTOMATIC and not r["status"] and r["generation"] != "Deferred" for r in v),engine.batches([r for r in v if r["ready"]]),
          engine.batches([r for r in v if r["included"]])] for k,v in workloads.items()))
    ctx["legacy"] = any(s["legacy"] for s in scopes)
    ctx["changed"] = [s["name"] for s in scopes if s["modified"] and s["modified"] >= start-(end-start)]
    metrics.providers(ctx)
    metrics.generation(ctx)
    metrics.reviews(ctx)
    owners = metrics.findings(ctx)
    ranked = sorted(current.rows,key=lambda r:(r.cve.cve_id in owners,engine.new_kev(r),r.kev,
                       float(r.score or 0),r.latest),reverse=True)[:5]
    top = []
    for r in ranked:
        cid = r.cve.cve_id
        owner,due,status = owners.get(cid,(None,None,"Check inventory"))
        action = ("بررسی وضعیت رفع آسیب‌پذیری" if owner else
                  "بررسی فوری نسخه‌های نصب‌شده" if r.kev or engine.band(r)=="Critical" else "تطبیق نسخه با موجودی")
        top.append([cid,engine.band(r),", ".join(sorted({k for m in r.matches for k in m["keys"]})),
            ", ".join(sorted({e for m in r.matches for e in m["events"]})),status,owner,due,action])
    ctx["top"] = top
    table(ctx,"priorities","Priority decisions","CVE|Risk|Scope|Change|Status|Owner|Due|Next decision",top)
    ctx["summary"] = (f'در این بازه، {c["distinct"]} آسیب‌پذیری یکتا با اشتراک‌های پروژه‌ها تطبیق داشت. '
        f'در بازهٔ قبل {old["distinct"]} مورد ثبت شده بود. '
        f'{c["critical"]} مورد بحرانی و {c["kev"]} مورد تازه‌افزوده به فهرست بهره‌برداری شناخته‌شده ثبت شد. '
        f'در حال حاضر {ctx["exposure"]["confirmed"]} یافتهٔ تأییدشده باز است و '
        f'مهلت رسیدگی به {ctx["exposure"]["late"]} یافته گذشته است.')
    ctx["gap"] = (f'Incomplete local history · {current.incomplete} current / {previous.incomplete} prior. '
        'Current subscriptions and rules replayed in both periods. Missing observations cannot establish zero activity.')
    ctx["meta"] = [["Organization",ctx["org"].name],["Projects",ctx["projects_label"]],["Period",ctx["period_label"]],
        ["Prior",ctx["prior_label"]],["Time zone",ctx["tz"]],["Scenario",MODES[ctx["mode"]]],
        ["Generated",ctx["stamp"]],["Last sync",ctx["sync"]],["Coverage",ctx["gap"]],["Summary",ctx["summary"]],
        ["Limits","Delivery items by creation date. Open findings and waiting queue as of generation. Retained counts by UTC completion day."],
        ["Quota",ctx["quota"]],["Routing","Immediate KEV and Critical, daily AI High, weekly Medium, otherwise dashboard. Simulations assume one recipient." if ctx["mode"]!="saved" else "Current smart routes replayed with authorization checks."]]


def authorized_context(user, org, params):
    """Revalidate current permissions before each request and again inside the worker."""
    from authorization.policies import get_active_membership, is_org_admin_or_owner
    from authorization.querysets import accessible_projects
    membership = get_active_membership(user, org)
    if not user.is_active or not membership or str(org.pk) != params["org"]:
        raise Http404
    projects = accessible_projects(user, org).filter(active=True)
    available = [p for p in projects.select_related("selection_policy").order_by("name", "pk")
                 if PROJECT_NOTIFICATIONS_VIEW in get_project_permissions(user, org, p)]
    ids = set(params["project"])
    selected = [p for p in available if not ids or str(p.pk) in ids]
    if ids and len(ids) != len(selected):
        raise Http404
    endpoint = AIEndpoint.objects.filter(organization=org).first()
    return dict(org=org, admin=is_org_admin_or_owner(membership), available=available, selected=selected,
                full=len(selected) == len(available), period=params["period"], tz=params["tz"],
                zone=ZoneInfo(params["tz"]), mode=params["mode"], endpoint=endpoint,
                periods=WINDOWS, modes=MODES, zones=ZONES)


def set_period(ctx, stamp):
    period, zone = ctx["period"], ctx["zone"]
    end = stamp
    if period == "week":
        day = stamp.astimezone(zone).date()
        end = datetime.combine(day - timedelta(days=day.weekday()), time(), zone).astimezone(UTC)
    span = timedelta(days={"24h": 1, "7d": 7, "week": 7, "30d": 30}[period])
    start = end - span
    ctx.update(stamp=stamp, start=start, end=end, period_label=range_label(ctx, start, end),
               prior_label=range_label(ctx, start - span, start))


def status_page(request, ctx, message, status, *, job=None):
    ctx.update(status_text=message, waiting_for=job and str(job.pk))
    response = render(request, "operations/analytics.html", ctx, status=status)
    if status in (202, 429, 503):
        response["Retry-After"] = "5" if status == 202 else "60"
    return response


@private
def analytics(request, ctx):
    org, q, stamp = ctx["org"], request.GET, now()
    period, tz, mode = q.get("period", "7d"), q.get("tz", ZONES[0]), q.get("mode", "smtp")
    fmt = q.get("format", "html")
    ids = q.getlist("project")
    if (period not in WINDOWS or tz not in ZONES or mode not in MODES or fmt not in ("html", "pdf", "xlsx")
            or q.get("org", str(org.pk)) != str(org.pk) or (fmt != "html" and (not ids or not q.get("org")))):
        raise Http404
    if q.get("apply") and not ids:
        return HttpResponse("Choose at least one project.", status=400)
    if len(ids) > queue.MAX_PROJECTS:
        return HttpResponse(f"Choose up to {queue.MAX_PROJECTS} projects.", status=400)
    params = dict(org=str(org.pk), project=ids, tz=tz, period=period, mode=mode)
    ctx.update(authorized_context(request.user, org, params))
    selected, ep = ctx["selected"], ctx["endpoint"]
    if not selected:
        return render(request, "operations/analytics.html", ctx)
    if len(selected) > queue.MAX_PROJECTS:
        ctx["selected"] = []
        return status_page(request, ctx, f"Choose up to {queue.MAX_PROJECTS} projects to build a report.", 200)
    params["project"] = [str(p.pk) for p in selected]
    can_price = bool(ep and jobs.manager(request.user, org))
    form = PriceForm(request.POST if request.method == "POST" else None, initial={"effective": stamp.date()})
    if request.method == "POST":
        if not can_price or request.POST.get("revision") != str(ep.revision) or fmt != "html":
            raise Http404
        if form.is_valid():
            _, created = ModelRate.objects.get_or_create(endpoint=ep, model=ep.model, effective=form.cleaned_data["effective"],
                defaults={**form.cleaned_data, "editor": request.user})
            if created:
                journal(org, request.user, "ai", "price", ep, revision=ep.revision)
                return redirect(request.get_full_path())
            form.add_error("effective", "A rate for this model and date is already recorded.")
    ctx.update(can_price=can_price, form=form, query=urlencode(params, doseq=True))
    if request.method == "HEAD":
        return HttpResponse(status=200)
    if "poll" in q:
        # A status poll never issues new work, downloads a file or writes audit events.
        job = queue.lookup(request.user, ctx, params, fmt, create=False)
        if not job or str(job.pk) != q["poll"]:
            return HttpResponse(status=409)
        return HttpResponse(status=202 if job.state in queue.ACTIVE else 204)
    try:
        job = queue.lookup(request.user, ctx, params, fmt)
    except queue.Busy:
        return status_page(request, ctx, "Report capacity is busy. Please retry in a minute.", 429)
    if job.state in queue.ACTIVE:
        label = "report" if job.kind == "html" else job.kind.upper() + " download"
        return status_page(request, ctx, f"Preparing your {label} in the background.", 202, job=job)
    if job.state == "limit":
        return status_page(request, ctx, "Report too large. Select fewer projects or a shorter period.", 422)
    if job.state != "ready":
        return status_page(request, ctx, "Report unavailable. Check your project access and retry in a minute.", 503)
    try:
        data = queue.read(job)
        if fmt != "html":
            set_period(ctx, job.source.created_at)
    except (queue.Busy, queue.ReportJob.DoesNotExist):
        return status_page(request, ctx, "Report expired. Reload to prepare a new copy.", 503)
    if fmt != "html":
        from .exports import MIME_TYPES
        response = HttpResponse(data, content_type=MIME_TYPES[fmt])
        response["Content-Disposition"] = f'attachment; filename="OpenCVE-{period}-{ctx["start"].date()}.{fmt}"'
        journal(org, request.user, "exports", fmt, count=job.count, mode=period, details=dict(projects=len(selected)))
        return response
    ctx.update(data)
    if can_price:
        ctx["rates"] = ep.modelrate_set.filter(model=ep.model).order_by("-effective")[:8]
    with override(ctx["zone"]):
        tables = ctx["tables"]
        key = q.get("detail","records")
        if key not in tables:
            raise Http404
        term = q.get("find","").strip()[:130]
        rows = tables[key]["rows"]
        if key == "routes" and q.get("scenario"):
            key = "alone"
            rows = [r for r in tables[key]["rows"] if r[1]==q["scenario"]]
        if key in ("routes","alone"):
            if q.get("filter")=="review":
                rows = [r for r in rows if r[-1]]
            if q.get("filter") in ("shared","new"):
                rows = [r for r in rows if r[9].lower()==q["filter"]]
        if key == "records" and q.get("filter") in ("kev","overlap"):
            column = 5 if q["filter"]=="kev" else 6
            rows = [r for r in rows if r[column]=="Yes"]
        if term:
            rows = [r for r in rows if any(term.casefold() in str(v).casefold() for v in r if v is not None)]
        ctx.update(detail=tables[key], find=term, page=Paginator(rows,40).get_page(q.get("page")))
        return render(request,"operations/analytics.html",ctx)
