"""Read-only, bounded analytics for the OpenCVE 3.1 project model."""
from collections import Counter
from datetime import timedelta, timezone
from dashboards.insights import LEVELS, VECTOR, PRIVILEGES, compare
from dashboards.project_stats import Report
from urllib.parse import urlencode

from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.http import Http404, HttpResponseBadRequest
from django.shortcuts import render
from django.utils.timezone import now
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

from authorization.querysets import accessible_projects
from cves.constants import PRODUCT_SEPARATOR as SEP
from cves.models import Cve
from users.models import UserTag


FEATURES = {"vpn": "VPN", "webadmin": "Web management", "identity": "Identity",
            "filesharing": "File sharing"}
TITLES = {"overview": "Overview", "compare": "Compare vendors", "kev": "Known exploitation"}


def human(value):
    return {"ios_xe": "IOS XE", "fortios": "FortiOS"}.get(value, value.replace("_", " ").title())


def pair_name(key):
    vendor, _, product = key.partition(SEP)
    return human(vendor) + " / " + (human(product) if product else "Unspecified product")


def url_for(params, **extra):
    return "?" + urlencode({**params, **extra}) + "#records"


@never_cache
@require_safe
@login_required
def company_page(request, mode):
    org = getattr(request, "current_organization", None)
    if not org or mode not in TITLES:
        raise Http404
    available = {p.name: p.subscriptions for p in
                 accessible_projects(request.user, org).filter(active=True)}
    if not available:
        raise Http404
    query = request.GET
    if any(len(query.getlist(k)) != 1 for k in query):
        return HttpResponseBadRequest("Use one value per filter.")
    filters, params, stale = [], {}, []
    def choose(key, label, options, default=""):
        value = query.get(key, default)
        if value not in dict(options):
            if key == "project":
                raise Http404
            stale.append(label)
            value = default
        params[key] = value
        filters.append(dict(name=key, label=label, options=options, value=value))
        return value

    project = choose("project", "Project", [("", "All accessible projects")] +
                     [(k, k) for k in available])
    scopes = [available[project]] if project else available.values()
    wide = {v for s in scopes for v in s.get("vendors", [])}
    exact = {p for s in scopes for p in s.get("products", [])}
    vendors = sorted(wide | {p.partition(SEP)[0] for p in exact})
    choices = [(v, human(v)) for v in vendors]
    stamp = now()
    if stamp.tzinfo:
        stamp = stamp.astimezone(timezone.utc)
    today = stamp.date()
    ctx = dict(title=TITLES[mode], org_name=org.name, filters=filters,
               refreshed_at=stamp.strftime("%d %b %Y, %H:%M UTC"),
               error="", subtitle="Project subscription matches")
    def show_error(message):
        ctx["error"] = message
        return render(request, "company/analytics.html", ctx)
    if not vendors:
        return show_error("This selection has no subscriptions. Choose another project or add a product in OpenCVE.")
    sides = {}
    if mode == "compare":
        left = choose("left", "Left vendor", choices,
                      "microsoft" if "microsoft" in vendors else vendors[0])
        other = next((v for v in vendors if v != left), left)
        right = choose("right", "Right vendor", choices,
                       "cisco" if "cisco" in vendors and left != "cisco" else other)
        if left == right:
            return show_error("Choose two different vendors. Select all accessible projects if needed.")
        sides = {"left": left, "right": right}
        selected = set(sides.values())
    else:
        vendor = choose("vendor", "Vendor", [("", "All subscribed vendors")] + choices)
        selected = {vendor} if vendor else set(vendors)
    wide &= selected
    exact = {k for k in exact if k.partition(SEP)[0] in selected}
    if mode != "compare":
        # Only explicit product subscriptions appear here. Vendor-wide matches
        # remain drillable through the product chart on the KEV page.
        pair = choose("product", "Subscribed product",
                      [("", "All matching products")] + [(k, pair_name(k)) for k in sorted(exact)])
        if pair:
            wide, exact = set(), {pair}

    known_tags = set(UserTag.objects.filter(user=request.user).values_list("name", flat=True))
    tag = choose("tag", "My feature tag", [("", "All CVEs")] + [
        (name, caption) for name, caption in FEATURES.items() if name in known_tags])
    order = choose("sort", "Rank groups by", [("count", "Most CVEs"), ("name", "Name A–Z")], "count")
    choose("av","Attack vector",VECTOR)
    choose("pr","Privileges required",PRIVILEGES)
    field, days, first = "updated_at", 0, None
    if mode != "kev":
        field = choose("date", "Date field", [("created_at", "Created"), ("updated_at", "Last updated")], "created_at")
        days = int(choose("days", "Period", [(str(d), f"{d} days") for d in (7,28,84)], "28"))
        first = today - timedelta(days=days - 1)
        kev_only = choose("kev", "Exploitation", [("", "All CVEs"), ("yes", "KEV only")]) == "yes"
        ctx["date_label"] = "Created" if field == "created_at" else "Updated"
        ctx["subtitle"] = f"{ctx['date_label']} · {first.isoformat()} through {today.isoformat()} UTC"
    else:
        kev_only = True
        ctx.update(date_label="Added to KEV", subtitle="CISA KEV · All ages, including older CVEs")
    if stale:
        return show_error("The following selections are unavailable in this scope. Check " +
                          ", ".join(stale) + " and choose Apply.")
    if set(query) - set(params) - {"chart", "key", "page"}:
        return HttpResponseBadRequest("Unexpected filter. Reset the page to try again.")

    cutoff = stamp.replace(hour=0,minute=0,second=0,microsecond=0) - timedelta(days=(days or 30)-1)
    report = Report(wide,exact,request.user,known_tags.intersection(FEATURES),params,
                    cutoff,stamp,field,mode=="kev")
    groups = report.counts()
    total = sum(groups["severity"].values())
    charts, links = [], {}
    def link(kind,key,caption=None):
        label = caption or {"added":"KEV additions","point":"CVSS and EPSS","product":"Product",
                            "heat":"Vendor severity"}[kind]
        key_text = pair_name(key) if kind=="product" else key.replace("|"," · ")
        links[kind,key] = label if caption else f"{label} · {key_text}"
        return url_for(params,chart=kind,key=key)
    def chart(kind,title,hint,counts,formatter,keys=None,maximum=None):
        if keys is None:
            keys = sorted(counts, key=lambda k:(0 if order=="name" else -counts[k],formatter(k).casefold(),k))[:10]
        peak = maximum or max(counts.values(),default=0) or 1
        bars = [dict(label=formatter(k), count=counts[k], percent=max(1,round(100*counts[k]/peak)) if counts[k] else 0,
                     href=link(kind,k,title+" · "+formatter(k)),
                     selected=query.get("chart")==kind and query.get("key")==k) for k in keys]
        charts.append(dict(title=title,hint=hint,bars=bars,kind="trend" if kind=="period" else "rank",
                           footer=f"Showing 10 of {len(counts)} groups." if len(counts)>len(bars) else ""))
    if sides:
        for v in sides.values():
            counts = Counter({k:n for k,n in groups["product"].items() if k.partition(SEP)[0]==v})
            chart("product",human(v),f'{groups["vendors"][v]} distinct CVEs · Shared product scale',
                  counts,pair_name,maximum=max(groups["product"].values(),default=1))
    else:
        if days:
            width = 1 if days==7 else 7
            labels = {}
            for i in range(days//width):
                day = first+timedelta(days=width*i)
                labels[str(i)] = day.strftime("%d %b")+((day+timedelta(days=6)).strftime(" – %d %b") if width>1 else "")
            chart("period","CVEs over time","UTC · Includes today",groups["period"],labels.get,list(labels))
        else:
            chart("product","Listed CVEs by product","All ages",groups["product"],pair_name)
        chart("vendors","CVEs by vendor","Distinct CVEs per vendor",groups["vendors"],human)
    chart("severity","Severity","CVSS 3.1, then 4.0, then 3.0",groups["severity"],str,LEVELS)
    if mode=="overview":
        chart("features","My feature tags","A CVE can have several tags",groups["features"],
              lambda k:FEATURES.get(k,"No feature tag"))
    heat = Counter()
    for k,n in groups["heat"].items():
        grade,_,v = k.partition("|")
        heat[v,grade] = n
    stats = compare(total,groups["prior"]["all"],groups["product"],groups["baseline"],heat,
                    groups["point"],groups["added"],cutoff.date(),today,link,
                    lambda k:pair_name(k) if SEP in k else human(k))
    stats["baseline"] = ((cutoff-(stamp-cutoff)).strftime("%d %b %Y, %H:%M")+cutoff.strftime(" – %d %b %Y, %H:%M UTC")) if days else ""
    kind,key = query.get("chart",""),query.get("key","")
    drill = links.get((kind,key),"")
    if ("chart" in query or "key" in query) and not drill:
        return show_error("That chart selection is no longer available. Apply the filters again.")
    if kind=="added":
        a,_,b=key.partition("|")
        count = sum(n for k,n in groups["added"].items() if a<=k<=b)
        ctx["date_label"] = "Added to KEV"
    else:
        count = groups[kind][key] if kind else total
    links = {**params,"chart":kind,"key":key} if drill else params
    page = Paginator(range(count),20).get_page(query.get("page"))
    records = report.records(kind,key,page.number,"added" if mode=="kev" else "") if count else []
    titles = dict(Cve.objects.filter(cve_id__in=[r[0] for r in records]).values_list("cve_id","title"))
    rows = [dict(cve_id=cid,title=titles.get(cid),date=added if ctx["date_label"]=="Added to KEV" else date.date().isoformat(),
                 score=f"{score:.1f} · v{version}" if score is not None else "",severity=grade,
                 kev=bool(added),vendor_text=", ".join(human(v) for v in sorted(names)))
            for cid,date,names,score,version,grade,added in records]
    ctx.update(charts=charts,total=total,kev_total=groups["kev"]["yes"],stats=stats,
               unscored_total=groups["severity"]["Unscored"],drill_label=drill,clear_url=url_for(params),
               record_count=count,records=rows,page_num=page.number,pages=page.paginator.num_pages,
               prev_url=url_for(links,page=page.number-1) if page.has_previous() else "",
               next_url=url_for(links,page=page.number+1) if page.has_next() else "")
    return render(request,"company/analytics.html",ctx)
