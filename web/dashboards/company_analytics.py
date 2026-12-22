"""Read-only, bounded analytics for the OpenCVE 3.1 project model."""
from collections import Counter
from datetime import timedelta, timezone
from math import isfinite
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
from users.models import CveTag, UserTag

LIMIT = 20000
SEVERITIES = ("Critical", "High", "Medium", "Low", "None", "Unscored")
FEATURES = {"vpn": "VPN", "webadmin": "Web management", "identity": "Identity",
            "filesharing": "File sharing"}
TITLES = {"overview": "Overview", "compare": "Compare vendors", "kev": "Known exploitation"}


def human(value):
    return {"ios_xe": "IOS XE", "fortios": "FortiOS"}.get(value, value.replace("_", " ").title())


def pair_name(key):
    vendor, _, product = key.partition(SEP)
    return human(vendor) + " / " + (human(product) if product else "Unspecified product")


def grade(raw):
    try:
        score = float(raw)
    except (TypeError, ValueError):
        return "Unscored", "—"
    if not isfinite(score) or score < 0 or score > 10:
        return "Unscored", "—"
    level = ("Critical" if score >= 9 else "High" if score >= 7 else
             "Medium" if score >= 4 else "Low" if score > 0 else "None")
    return level, f"{score:.1f}"


def matched_pairs(keys, vendor_subs, product_subs):
    """Keep actual pairs matching the visible scope. No Cartesian product."""
    pairs = {k for k in keys if SEP in k and
             (k in product_subs or k.partition(SEP)[0] in vendor_subs)}
    named = {k.partition(SEP)[0] for k in pairs}
    return pairs | ((set(keys) & vendor_subs) - named)


def aggregate(rows, mode, sides, period, first, order):
    charts = []
    def counts(field):
        return Counter(val for row in rows for val in row["groups"][field])

    def make(field, title, hint, formatter, categories=None, scale=None):
        totals = counts(field)
        if categories is None:
            ranking = (lambda k: (formatter(k).casefold(), k)) if order == "name" else (
                lambda k: (-totals[k], formatter(k).casefold(), k))
            categories = sorted(totals, key=ranking)[:10]
        maximum = scale or max(totals.values(), default=0) or 1
        bars = [dict(key=key, label=formatter(key), count=totals[key],
                     percent=max(1, round(100 * totals[key] / maximum)) if totals[key] else 0)
                for key in categories]
        extra = len(totals) - len(bars)
        charts.append(dict(field=field, title=title, hint=hint, bars=bars,
                           kind="trend" if field == "period" else "rank",
                           footer=f"Showing 10 of {len(totals)} groups." if extra > 0 else ""))
    if mode == "compare":
        maximum = max((max(counts(k).values(), default=0) for k in sides), default=0)
        for field, vendor in sides.items():
            n = sum(bool(r["groups"][field]) for r in rows)
            make(field, human(vendor), f"{n} distinct CVEs · Shared product scale",
                 pair_name, scale=maximum)
    elif mode == "kev":
        make("vendors", "Listed CVEs by vendor", "All ages · Distinct CVEs", human)
        make("products", "Listed CVEs by product", "All ages · Distinct CVEs", pair_name)
    else:
        width = 1 if period == 7 else 7
        labels = {}
        for i in range(period // width):
            start = first + timedelta(days=width * i)
            end = start + timedelta(days=width-1)
            labels[str(i)] = start.strftime("%d %b") + (end.strftime(" – %d %b") if width > 1 else "")
        make("period", "CVEs over time", "UTC · Oldest first · Includes today",
             labels.get, list(labels))
        make("vendors", "CVEs by vendor", "Distinct CVEs per vendor", human)
    make("severity", "Severity", "CVSS 3.1 · One rating per CVE", str, SEVERITIES)
    if mode == "overview":
        make("features", "My feature tags", "Personal labels · A CVE can have several tags",
             lambda key: FEATURES.get(key, "No feature tag"))
    return charts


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
        ctx.update(date_label="Updated", subtitle="CISA KEV · All ages, including older CVEs")
    if stale:
        return show_error("The following selections are unavailable in this scope. Check " +
                          ", ".join(stale) + " and choose Apply.")
    if set(query) - set(params) - {"chart", "key", "page"}:
        return HttpResponseBadRequest("Unexpected filter. Reset the page to try again.")

    match_keys = sorted(wide | exact)
    qs = Cve.objects.filter(vendors__has_any_keys=match_keys) if match_keys else Cve.objects.none()
    if first:
        cutoff = stamp.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
        qs = qs.filter(**{field+"__gte": cutoff, field+"__lte": stamp})
    if tag:
        qs = qs.filter(cve_tags__user=request.user, cve_tags__tags__contains=[tag]).distinct()
    if kev_only:
        qs = qs.filter(metrics__kev__data__dateAdded__isnull=False)
    qs = qs.order_by("-"+field, "cve_id").values_list(
        "cve_id", "title", field, "vendors", "metrics__cvssV3_1__data__score",
        "metrics__kev__data__dateAdded")[:LIMIT+1]
    rows = []
    for i, (cid, title, timestamp, keys, raw_score, kev_date) in enumerate(qs.iterator(chunk_size=500)):
        if i >= LIMIT:
            return show_error(f"More than {LIMIT:,} matches. Narrow the scope before plotting.")
        pairs = matched_pairs(keys, wide, exact)
        names = {p.partition(SEP)[0] for p in pairs}
        day = (timestamp.astimezone(timezone.utc) if timestamp.tzinfo else timestamp).date()
        severity, score = grade(raw_score)
        groups = dict(vendors=names, products=pairs, severity={severity})
        if first:
            groups["period"] = {str((day - first).days // (1 if days == 7 else 7))}
        for side, vendor in sides.items():
            groups[side] = {p for p in pairs if p.partition(SEP)[0] == vendor}
        rows.append(dict(cve_id=cid, title=title or "Title unavailable",
                         vendor_text=", ".join(human(v) for v in sorted(names)),
                         date=day.isoformat(), score=score, severity=severity,
                         kev=bool(kev_date), groups=groups))

    if mode == "overview":
        lookup = {row["cve_id"]: set() for row in rows}
        if known_tags.intersection(FEATURES) and lookup:
            assignments = CveTag.objects.filter(user=request.user, cve__cve_id__in=list(lookup))
            for cid, tags in assignments.values_list("cve__cve_id", "tags"):
                lookup[cid].update(set(tags or []) & known_tags & set(FEATURES))
        for row in rows:
            row["groups"]["features"] = lookup[row["cve_id"]] or {"untagged"}
    charts = aggregate(rows, mode, sides, days, first, order)
    details, drill = rows, ""
    for chart in charts:
        for bar in chart["bars"]:
            group, key = chart["field"], bar["key"]
            bar["href"] = url_for(params, chart=group, key=key)
            bar["selected"] = query.get("chart") == group and query.get("key") == key
            if bar["selected"]:
                details = [row for row in rows if key in row["groups"][group]]
                drill = chart["title"] + " · " + bar["label"]
    if ("chart" in query or "key" in query) and not drill:
        return show_error("That chart selection is no longer available. Apply the filters again.")
    links = dict(params)
    if drill:
        links.update(chart=query["chart"], key=query["key"])
    page = Paginator(details, 20).get_page(query.get("page", 1))
    ctx.update(charts=charts, total=len(rows), kev_total=sum(r["kev"] for r in rows),
               unscored_total=sum(r["severity"]=="Unscored" for r in rows),
               drill_label=drill, clear_url=url_for(params), record_count=len(details),
               records=page.object_list, page_num=page.number, pages=page.paginator.num_pages,
               prev_url=url_for(links, page=page.number-1) if page.has_previous() else "",
               next_url=url_for(links, page=page.number+1) if page.has_next() else "")
    return render(request, "company/analytics.html", ctx)
