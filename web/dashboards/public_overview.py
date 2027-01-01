"""Nightwatch. Read-only public overview, isolated from account data."""
import math
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from unicodedata import normalize
from threading import Lock
from typing import NamedTuple
from urllib.parse import urlencode

from django.core.paginator import Paginator
from django.http import HttpResponse
from django.shortcuts import render
from django.urls import reverse
from django.utils.timezone import now
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

from cves.constants import PRODUCT_SEPARATOR
from cves.models import Cve, Weakness
from cves.templatetags.opencve_extras import epss_exact_display
from dashboards.insights import PRIVILEGES, VECTOR, compare, dimensions, point, rating, with_day
from dashboards.operations import RuleSet
from dashboards.ecosystems import ECOSYSTEMS, GROUPS, classify

DEFAULT_PERIOD = "24h"
PERIODS = {"24h": (24, 1, "24 hours"), "7d": (84, 2, "7 days"), "30d": (30, 24, "30 days")}
LEVELS = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
          "none": "None", "unscored": "Unscored"}
KEY_VENDORS = {
    "microsoft": "Microsoft", "cisco": "Cisco", "fortinet": "Fortinet", "apple": "Apple",
    "google": "Google", "linux": "Linux", "apache": "Apache", "redhat": "Red Hat",
}
VENDORS = {
    **KEY_VENDORS, "paloaltonetworks": "Palo Alto Networks", "vmware": "VMware",
    "oracle": "Oracle", "adobe": "Adobe", "mozilla": "Mozilla", "ibm": "IBM", "dell": "Dell",
    "ivanti": "Ivanti", "citrix": "Citrix", "wordpress-extensions": "WordPress extensions",
    "hpe": "HPE", "sap": "SAP", "juniper": "Juniper", "f5": "F5", "amazon": "Amazon",
}
ALIASES = {"red_hat": "redhat", "apache_software_foundation": "apache",
           "palo_alto_networks": "paloaltonetworks", "palo_alto": "paloaltonetworks",
           "microsoft_corporation": "microsoft", "cisco_systems": "cisco"}
CWE_ID = re.compile(r"CWE-[1-9][0-9]{0,9}")
# Placeholders in public records that name no vendor or product.
UNNAMED = {"", "*", "n/a", "unknown", "unspecified"}
# Long hardware lists stay complete on the CVE page. Bound the page preview only.
NAMES_SHOWN = 200


class Entry(NamedTuple):
    cid: str
    time: object
    vendors: frozenset
    groups: frozenset
    weaknesses: tuple
    epss: float | None
    level: str
    score: str
    version: str
    kev: bool
    text: str
    products: frozenset
    av: str
    pr: str
    added: str


def fold(value):
    return " ".join(normalize("NFKC", value).casefold().replace("_", " ").replace("-", " ").split())


def fetch_entries(start, end, rules=(), kev_only=False):
    base = (with_day(Cve.objects.all()).filter(added__range=(start,end)) if kev_only else
            Cve.objects.filter(created_at__gte=start, created_at__lt=end))
    rows = base.order_by(
        "-created_at", "cve_id"
    ).values_list("cve_id", "created_at", "vendors", "title", "description",
                  "weaknesses", "metrics__epss__data__score",
                  "metrics__kev__data__dateAdded", "metrics__cvssV3_1__data__score",
                  "metrics__cvssV4_0__data__score", "metrics__cvssV3_0__data__score",
                  "metrics__cvssV3_1__data__vector","metrics__cvssV4_0__data__vector","metrics__cvssV3_0__data__vector")
    # Intern repeated vendor sets for the worker lifetime of this snapshot.
    firms, platforms = {}, {}
    for cid, date, keys, title, desc, weaknesses, epss, kev, *scores in rows.iterator(chunk_size=400):
        names, pairs = set(), []
        for key in keys or ():
            vendor, sep, product = key.partition(PRODUCT_SEPARATOR)
            name = vendor.casefold()
            if name:
                names.add(ALIASES.get(name, name))
            if sep:
                pairs.append((name, product))
        names = frozenset(names)
        groups = classify(pairs, title, desc, rules)
        selected = rating(*scores[:3])
        vector = dict(zip(("3.1","4.0","3.0"), scores[3:])).get(selected[2])
        products = frozenset(v+PRODUCT_SEPARATOR+p for v,p in pairs)
        cwes = tuple(sorted({k for k in weaknesses or () if isinstance(k, str) and CWE_ID.fullmatch(k)}))
        # A plain substring index. No query syntax, dynamic regex or user-supplied SQL.
        parts = [cid, (title or "")[:512], *(name_for(k) for k in names), *names, *(p for _, p in pairs)]
        text = "\n".join(fold(part) for part in parts if part)
        yield Entry(cid, date.astimezone(timezone.utc), firms.setdefault(names, names),
                    platforms.setdefault(groups, groups), cwes, probability(epss),
                    *selected, bool(kev), text, products, *dimensions(vector), (kev or "")[:10])


_recent = None
_older = {}
_refresh_lock = Lock()
DAY = timedelta(days=1)


def snapshot(cutoff, start):
    """Cache fixed, disjoint time bands per worker. Searches never create cache keys."""
    global _recent
    week = cutoff - 7*DAY
    rules = RuleSet.objects.filter(name="public").values_list("enabled",flat=True).first() or []
    # Each worker holds at most one fixed set of bands. Never queue requests
    # behind a slow database refresh or let an older request rewind the cache.
    if not _refresh_lock.acquire(blocking=False):
        return None
    try:
        if _recent is not None and _recent[0] > cutoff:
            return None
        if _recent is None or _recent[0] != cutoff or _recent[3] != rules:
            entries = tuple(fetch_entries(week, cutoff, rules))
            latest = Cve.objects.order_by("-updated_at").values_list("updated_at", flat=True).first()
            _recent = (cutoff, entries, latest.astimezone(timezone.utc) if latest else None, rules,
                       tuple(fetch_entries((cutoff.date()-90*DAY).isoformat(),cutoff.date().isoformat(),rules,True)))
            _older.clear()
        result = _recent[1]
        end = week
        for days in (14,30,60,90,120,180):
            if start >= end:
                break
            if days not in _older:
                _older[days] = tuple(fetch_entries(cutoff - days*DAY, end, rules))
            result += _older[days]
            end = cutoff - days*DAY
        return result, _recent[2], _recent[4]
    finally:
        _refresh_lock.release()


def resolve_range(query, cutoff):
    period = query.get("period", DEFAULT_PERIOD)
    fields = {}
    if period in PERIODS:
        count, hours, label = PERIODS[period]
        return period, cutoff-count*timedelta(hours=hours), cutoff, "Last "+label, fields
    if period == "custom":
        duration = query.get("amount", "")
        unit = query.get("unit", "")
        if not re.fullmatch(r"[1-9][0-9]{0,3}", duration) or unit not in {"hours","days","weeks"}:
            raise ValueError
        total = int(duration)*{"hours":1,"days":24,"weeks":168}[unit]
        if total > 2160:
            raise ValueError
        fields = {"amount":duration, "unit":unit}
        label = "Last "+duration+" "+(unit[:-1] if duration=="1" else unit)
        return period, cutoff-timedelta(hours=total), cutoff, label, fields
    if period == "dates":
        def parse(key):
            value = query.get(key,"")
            if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",value):
                raise ValueError
            return datetime.strptime(value,"%Y-%m-%d").replace(tzinfo=timezone.utc)
        first, last = parse("start"), parse("end")
        if first > last or first < cutoff - 90*DAY or last > cutoff:
            raise ValueError
        fields = {"start":first.date().isoformat(), "end":last.date().isoformat()}
        label = first.strftime("%d %b %Y") if first == last else first.strftime("%d %b %Y")+last.strftime(" – %d %b %Y")
        return period, first, min(last+DAY,cutoff), label, fields
    raise ValueError


def bucket_settings(period, delta):
    if period in PERIODS:
        mins = PERIODS[period][1]*60
    else:
        mins = next(m for m in (5,10,15,30,60,120,180,360,720,1440,2880,4320)
                    if delta <= timedelta(minutes=32*m))
    step = timedelta(minutes=mins)
    caption = (f"{mins}-minute" if mins < 60 else "Hourly" if mins == 60 else
               f"{mins//60}-hour" if mins < 1440 else "Daily" if mins==1440 else f"{mins//1440}-day")
    n = max(1, math.ceil(delta/step))
    stride = {"24h":3, "7d":12, "30d":5}.get(period, max(1, math.ceil(n/7)))
    return step, n, caption, stride


def search_input(query):
    if any(len(query.getlist(key)) != 1 for key in query):
        raise ValueError
    term = query.get("term","")
    if len(term) > 80:
        raise ValueError
    term = normalize("NFKC",term)
    if len(term)>80 or any(not c.isalnum() and c not in " ._+/#:&@()-" for c in term):
        raise ValueError
    term = " ".join(term.split())
    if term and not any(c.isalnum() for c in term):
        raise ValueError
    if len(query.get("scope","")) > 180 or len(query.get("page","")) > 8:
        raise ValueError
    return term


def name_for(key):
    return VENDORS.get(key, key.replace("_", " ").title())


def nice_ceiling(values):
    peak = max(values, default=0)
    base = 10 ** max(0, math.floor(math.log10(max(peak / 4, 1))))
    return next(4 * base * step for step in (1, 1.25, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10)
                if base * step == int(base * step) and 4 * base * step >= peak)


def line(values, top=None):
    """Sample centers aligned with the clickable time buckets. No smoothing or invented points."""
    top = top or max(max(values), 1)
    n = len(values)
    path = " ".join(f"{(i+.5)*1000/n:.2f},{100-100*v/top:.2f}" for i, v in enumerate(values))
    return dict(points=path, area=f"{500/n:.2f},100 {path} {1000-500/n:.2f},100",
                flat=not any(values))


def fmt(value):
    return f"{int(value):,}"


def pct(count, total):
    share = 100 * count / total if total else 0
    return "<0.1%" if 0 < share < 0.1 else f"{share:.1f}%"


EPSS_BANDS = {
    "epss50": "50% and above",
    "epss10": "10% to <50%",
    "epss1": "1% to <10%",
    "epss0": "Below 1%",
    "epssna": "No score",
}


def probability(raw):
    try:
        score = float(raw)
    except (TypeError, ValueError):
        return None
    return score if 0 <= score <= 1 else None


def epss_band(score):
    if score is None:
        return "epssna"
    return "epss50" if score >= .5 else "epss10" if score >= .1 else "epss1" if score >= .01 else "epss0"


def ecosystem_charts(entries, ticks, bucket, scope, link):
    """Compare the full period on independent scales, one count per CVE per group."""
    size = len(ticks)
    series = {k: [0]*size for eco in ECOSYSTEMS.values() for k in (eco.product, eco.mention)}
    urgent, exploited = Counter(), Counter()
    for row in entries:
        if not row.groups:
            continue
        i = bucket(row)
        for key in row.groups:
            if key in series:
                series[key][i] += 1
            if key in ECOSYSTEMS:
                if row.level in ("critical", "high"):
                    urgent[key] += 1
                if row.kev:
                    exploited[key] += 1

    charts = []
    for key, eco in ECOSYSTEMS.items():
        products, mentions = series[eco.product], series[eco.mention]
        peak = max(a+b for a, b in zip(products, mentions))
        bars = []
        for tick, a, b in zip(ticks, products, mentions):
            bars.append(dict(
                tick=tick, product=fmt(a), mention=fmt(b), count=fmt(a+b),
                product_h=round(a*100/(peak or 1), 4), mention_h=round(b*100/(peak or 1), 4),
                url=link("#records", scope=key, slot=tick["i"]),
            ))
        active = scope in (key, eco.product, eco.mention) or (key == "windows" and scope.startswith("win"))
        charts.append(dict(
            key=key, name=eco.name, examples=eco.examples, active=active,
            url=link(scope=key), bars=bars, total=fmt(sum(products) + sum(mentions)), peak=peak,
            products=fmt(sum(products)), mentions=fmt(sum(mentions)),
            product_url=link("#records", scope=eco.product), mention_url=link("#records", scope=eco.mention),
            urgent=fmt(urgent[key]), urgent_url=link("#records", scope=key, level="urgent"),
            kev=fmt(exploited[key]), kev_url=link("#records", scope=key, level="kev"),
        ))
    return charts


# Compact chart labels for common IDs when the catalog has no readable name.
# The CVE detail page retains the original identifier and provider text.
CWE_LABELS = {
    "CWE-20": "Invalid input handling", "CWE-22": "Path traversal",
    "CWE-59": "Unsafe link handling", "CWE-73": "User-controlled file path",
    "CWE-74": "Injection", "CWE-77": "Command injection",
    "CWE-78": "OS command injection", "CWE-79": "Cross-site scripting (XSS)",
    "CWE-80": "Basic cross-site scripting", "CWE-89": "SQL injection",
    "CWE-94": "Code injection", "CWE-119": "Buffer access error",
    "CWE-120": "Unchecked buffer copy", "CWE-121": "Stack buffer overflow",
    "CWE-122": "Heap buffer overflow", "CWE-125": "Out-of-bounds read",
    "CWE-190": "Integer overflow", "CWE-193": "Off-by-one error",
    "CWE-200": "Sensitive data exposure", "CWE-266": "Incorrect privilege assignment",
    "CWE-269": "Privilege management error", "CWE-284": "Access control failure",
    "CWE-285": "Authorization failure", "CWE-287": "Authentication failure",
    "CWE-295": "Certificate validation error", "CWE-306": "Missing authentication",
    "CWE-319": "Unencrypted sensitive data in transit", "CWE-346": "Origin validation error",
    "CWE-347": "Signature verification error", "CWE-348": "Reliance on a less trusted source",
    "CWE-352": "Cross-site request forgery", "CWE-362": "Race condition",
    "CWE-366": "Thread race condition", "CWE-367": "Check/use race condition",
    "CWE-400": "Uncontrolled resource use", "CWE-407": "Excessive algorithm complexity",
    "CWE-416": "Use after free", "CWE-434": "Unsafe file upload",
    "CWE-476": "Null pointer dereference", "CWE-502": "Unsafe deserialization",
    "CWE-601": "Open redirect", "CWE-617": "Reachable assertion",
    "CWE-639": "User-controlled key bypass", "CWE-693": "Protection mechanism failure",
    "CWE-770": "Unbounded resource allocation", "CWE-772": "Unreleased resource",
    "CWE-787": "Out-of-bounds write", "CWE-825": "Expired pointer access",
    "CWE-835": "Infinite loop", "CWE-843": "Type confusion",
    "CWE-862": "Missing authorization", "CWE-863": "Incorrect authorization",
    "CWE-908": "Uninitialized resource", "CWE-918": "Server-side request forgery",
}


def risk_charts(rows, link):
    scores = Counter(epss_band(row.epss) for row in rows)
    bands = [
        dict(key=key, label=label, count=fmt(scores[key]), url=link("#records", level=key),
             share=pct(scores[key], len(rows)), width=round(100*scores[key]/(len(rows) or 1), 4))
        for key, label in EPSS_BANDS.items()
    ]
    counts = Counter(code for row in rows for code in row.weaknesses)
    codes = sorted(counts, key=lambda code: (-counts[code], code))[:5]
    missing = [code for code in codes if code not in CWE_LABELS]
    names = dict(Weakness.objects.filter(cwe_id__in=missing).values_list("cwe_id", "name"))
    top = [
        dict(code=code, label=CWE_LABELS.get(code) or names.get(code) or "View matching CVEs", count=fmt(counts[code]),
             width=round(100*counts[code]/counts[codes[0]], 4), url=link("#records", level=code))
        for code in codes
    ]
    return dict(
        epss_bands=bands, scored=fmt(len(rows)-scores["epssna"]), weaknesses=top,
        classified=fmt(sum(bool(row.weaknesses) for row in rows)), selected_count=fmt(len(rows)),
    )


def in_band(row, level):
    if level == "kev":
        return row.kev
    if level == "urgent":
        return row.level in ("critical", "high")
    if level in EPSS_BANDS:
        return epss_band(row.epss) == level
    if level.startswith("CWE-"):
        return level in row.weaknesses
    return row.level == level


def affected(row):
    """Names from the public vendor and product fields. Never infer one from the text."""
    products, named = {}, set()
    for pair in row.products:
        vendor, _, product = pair.partition(PRODUCT_SEPARATOR)
        vendor = ALIASES.get(vendor, vendor)
        if fold(product) in UNNAMED:
            continue
        named.add(vendor)
        label, firm = name_for(product), name_for(vendor)
        # "Linux Kernel" already names its vendor.
        if fold(vendor) not in UNNAMED and not (fold(label) + " ").startswith(fold(firm) + " "):
            label = firm + " · " + label
        products[fold(label)] = label
    vendors = {fold(name_for(key)): name_for(key) for key in row.vendors - named if fold(key) not in UNNAMED}
    ordered = [group[key] for group in (products, vendors) for key in sorted(group)]
    return ordered, max(len(products or vendors) - 1, 0)


def record(row, title, scope):
    selected = next((eco for key, eco in ECOSYSTEMS.items() if scope in (key, eco.mention)), None)
    # Catalog entries can have multiple affected products. Keep the preview stable.
    labels, additional = affected(row)
    return dict(
        product=labels[0] if labels else "Unknown",
        additional=additional,
        affected=labels[:NAMES_SHOWN], unlisted=max(len(labels) - NAMES_SHOWN, 0),
        cvss_pct=round(float(row.score or 0) * 10, 2),
        epss_pct=round((row.epss or 0) * 100, 4),
        row=row, title=title, severity=LEVELS[row.level],
        mention=selected and selected.mention in row.groups,
        products=[eco.name for eco in ECOSYSTEMS.values() if eco.product in row.groups],
        epss=epss_exact_display(row.epss) if row.epss is not None else "",
    )


@require_safe
@never_cache
def overview(request):
    stamp = now().astimezone(timezone.utc)
    cutoff = stamp.replace(minute=stamp.minute // 5 * 5, second=0, microsecond=0)
    query = request.GET
    try:
        term = search_input(query)
        period, start, end, caption, fields = resolve_range(query, cutoff)
    except ValueError:
        return render(request,"nightwatch/invalid.html",status=400)
    step, n, interval, stride = bucket_settings(period, end-start)
    av, pr = query.get("av",""), query.get("pr","")
    if av not in dict(VECTOR) or pr not in dict(PRIVILEGES):
        return render(request,"nightwatch/invalid.html",status=400)
    def vector_ok(row):
        return (not av or row.av == av) and (not pr or row.pr == pr)
    prior_start = start-(end-start)
    data = snapshot(cutoff, prior_start)
    if data is None:
        return HttpResponse(
            "The overview is refreshing. Please retry in five seconds.",
            status=503, content_type="text/plain", headers={"Retry-After": "5"},
        )
    entries, latest, listed = data
    in_period = [row for row in entries if start <= row.time < end and vector_ok(row)]
    vendor_counts = Counter(k for row in in_period for k in row.vendors)
    common = [k for k, v in vendor_counts.most_common(24) if k not in VENDORS]
    vendor_options = {**VENDORS, **{k: name_for(k) for k in common}}
    choices = {"all": "All CVEs", **GROUPS, **{"v."+k: v for k, v in vendor_options.items()}}
    scope = query.get("scope", "all")
    if term:
        exact = {fold(v):k for k,v in choices.items()}
        exact.update({key: key for key in (*ECOSYSTEMS, "win10", "win11")})
        exact["linux (vendor)"] = "v.linux"
        scope = exact.get(fold(term),"all")
        if scope!="all" or fold(term)=="all cves":
            term = ""
    if scope not in choices:
        # A vendor suggested by a longer period may have no entries in a shorter one.
        if scope.startswith("v.") and (scope[2:] in vendor_counts or
                re.fullmatch(r"[a-z0-9][a-z0-9_.+ -]{0,79}",scope[2:])):
            choices[scope] = name_for(scope[2:])
        else:
            return render(request,"nightwatch/invalid.html",status=400)
    needle = fold(term)
    scope_label = term or choices[scope]
    if scope == "v.linux":
        scope_label = "Linux (vendor)"
    rank = "top" if query.get("rank") == "top" else "key"
    sort = "name" if query.get("sort") == "name" else "count"
    root = reverse("public_overview")

    def link(anchor="", **override):
        values = dict(period=period, scope=scope, rank=rank, sort=sort, term=term, av=av, pr=pr)
        if "period" not in override:
            values.update(fields)
        if "scope" in override:
            values.pop("term")
        values.update(override)
        defaults = dict(scope="all", rank="key", sort="count", page=1)
        return root + "?" + urlencode({k: v for k, v in values.items()
                                        if v != defaults.get(k) and v != ""}) + anchor

    def matches(row):
        if needle:
            return needle in row.text
        if scope == "all":
            return True
        return scope[2:] in row.vendors if scope.startswith("v.") else scope in row.groups

    def bucket(row):
        return (row.time - start) // step

    rows = [row for row in in_period if matches(row)]
    prior = [r for r in entries if prior_start <= r.time < start and vector_ok(r) and matches(r)]
    # KEV has day precision. Use the UTC calendar dates touched by the selected range.
    day1 = start.date()
    day2 = max(day1, (end-timedelta(microseconds=1)).date())
    added = [r for r in listed if day1.isoformat() <= r.added <= day2.isoformat() and matches(r) and vector_ok(r)]
    added.sort(key=lambda r:r.added, reverse=True)
    stats = compare(len(rows), len(prior), Counter(p for r in rows for p in r.products),
                    Counter(p for r in prior for p in r.products),
                    Counter((v,LEVELS[r.level]) for r in rows for v in r.vendors),
                    Counter(k for r in rows if (k:=point(r.score,r.epss))), Counter(r.added for r in added),
                    day1, day2, lambda kind,key:link("#records",chart=kind,key=key),
                    lambda s:" / ".join(name_for(k) for k in s.split(PRODUCT_SEPARATOR)))
    stats["baseline"] = prior_start.strftime("%d %b %Y, %H:%M")+start.strftime(" – %d %b %Y, %H:%M UTC")
    bands = Counter(row.level for row in rows)
    values = {k: [0]*n for k in ("all", "critical", "high", "kev")}
    for row in rows:
        i = bucket(row)
        values["all"][i] += 1
        if row.level in ("critical", "high"):
            values[row.level][i] += 1
        if row.kev:
            values["kev"][i] += 1
    cards = []
    for key, title in (("all", "Total CVEs"), ("critical", "Critical"), ("high", "High severity"),
                       ("kev", "Known exploited")):
        cards.append(dict(key=key, title=title, count=fmt(sum(values[key])), **line(values[key]),
                          url=link("#records", level=key if key != "all" else "")))

    top = int(nice_ceiling(values["all"]))
    scale = [fmt(top - i*top//4) for i in range(5)]
    ticks = []
    for i, count in enumerate(values["all"]):
        a = start + step*i
        b = min(a + step, end)
        label = (a.strftime("%H:%M") if end-start <= DAY else
                 a.strftime("%d %b %Hh") if step*stride < DAY else a.strftime("%d %b").lstrip("0"))
        when = a.strftime("%d %b %H:%M") + " – " + b.strftime(
            "%H:%M" if a.date() == b.date() else "%d %b %H:%M") + " UTC"
        critical, high = values["critical"][i], values["high"][i]
        ticks.append(dict(i=i, count=fmt(count), when=when, label=label,
                          critical=critical, high=high, other=count-critical-high,
                          major=i % stride == 0, minor=i % (stride*2) == 0,
                          height=round(count*100/top, 4), url=link("#records", slot=i)))
    legend, offset = [], 0
    for key, title in LEVELS.items():
        count = bands[key]
        if key == "none" and not count:
            continue
        size = count * 100 / len(rows) if rows else 0
        legend.append(dict(key=key, title=title, count=fmt(count), pct=pct(count, len(rows)),
                           size=round(size, 5), offset=round(-offset, 5),
                           url=link("#records", level=key)))
        offset += size

    names = list(KEY_VENDORS) if rank == "key" else [k for k, _ in vendor_counts.most_common(8)]
    names.sort(key=lambda k: (0 if sort == "name" else -vendor_counts[k], name_for(k).casefold()))
    peak = max((vendor_counts[k] for k in names), default=0) or 1
    vendors = [dict(name=name_for(k), count=fmt(vendor_counts[k]), active=scope == "v."+k,
                    width=round(100*vendor_counts[k]/peak, 4), url=link(scope="v."+k)) for k in names]
    levels = {**LEVELS, "kev": "Known exploited", "urgent": "Critical or high",
              **{key: "EPSS · " + label for key, label in EPSS_BANDS.items()}}
    level = query.get("level", "")
    if CWE_ID.fullmatch(level):
        levels[level] = CWE_LABELS.get(level, level)
    if level not in levels:
        level = ""
    slot = next((t for t in ticks if str(t["i"]) == query.get("slot")), None)
    matches_list = [row for row in rows if (not slot or bucket(row) == slot["i"])
                    and (not level or in_band(row, level))]
    kind, key = query.get("chart",""),query.get("key","")
    drill = ""
    if kind == "added" and re.fullmatch(r"[0-9-]{10}\|[0-9-]{10}",key):
        a,b = key.split("|")
        matches_list = [r for r in added if a <= r.added <= b]
        drill = f"KEV additions · {a} – {b}"
    elif kind == "point":
        matches_list = [r for r in rows if point(r.score,r.epss) == key]
        drill = next((v["label"] for v in stats["points"] if v["url"]==link("#records",chart=kind,key=key)), "")
    elif kind == "product":
        matches_list = [r for r in rows if key in r.products]
        drill = " / ".join(name_for(k) for k in key.split(PRODUCT_SEPARATOR))
    elif kind == "heat":
        grade,_,v = key.partition("|")
        matches_list = [r for r in rows if LEVELS[r.level] == grade and v in r.vendors]
        drill = name_for(v)+" · "+grade
    if kind and (not drill or len(key)>512):
        return render(request,"nightwatch/invalid.html",status=400)
    orders = {"new": "Newest", "cvss": "Highest CVSS", "epss": "Highest EPSS"}
    order = query.get("order", "new")
    if order not in orders:
        order = "new"
    if order == "epss":
        matches_list.sort(key=lambda r: r.epss if r.epss is not None else -1, reverse=True)
    if order == "cvss":
        matches_list.sort(key=lambda r: float(r.score or -1), reverse=True)
    page = Paginator(matches_list, 10).get_page(query.get("page"))
    titles = {cid: (" ".join((title or "").split()) or " ".join((description or "").split())
                    or "Summary unavailable")[:420]
              for cid, title, description in Cve.objects.filter(
                  cve_id__in=[r.cid for r in page]).values_list("cve_id", "title", "description")}
    records = [record(r, titles.get(r.cid, "Summary unavailable"), scope) for r in page]

    def page_url(num, ordering=order):
        return link("#records", page=num, chart=kind, key=key if kind else "", level=level, slot=slot["i"] if slot else "",
                    order=ordering if ordering != "new" else "")

    recent = cutoff.date()
    ecosystems = ecosystem_charts(in_period,ticks,bucket,scope,link)
    return render(request, "nightwatch/overview.html", {
        "period": period, "caption": caption, "scope": scope, "scope_label": scope_label,
        "term":term, "range_fields":list(fields.items()), "custom":period not in PERIODS,
        "amount":fields.get("amount","14"), "unit":fields.get("unit","days"),
        "earliest": (recent-89*DAY).isoformat(),"today":recent.isoformat(),
        "first_date":fields.get("start",(recent-6*DAY).isoformat()), "last_date":fields.get("end",recent.isoformat()),
        "cutoff":cutoff,
        "default_period_url": link(period=DEFAULT_PERIOD), "default_period_label": PERIODS[DEFAULT_PERIOD][2],
        "periods": [(k, v[2], link(period=k)) for k, v in PERIODS.items()],
        "start": start, "end": end, "latest": latest, "stale": not latest or cutoff-latest > timedelta(hours=6),
        "platforms": list(GROUPS.items()),
        "ecosystems": ecosystems[:6], "extra_ecosystems": ecosystems[6:],
        "expanded": any(e["active"] for e in ecosystems[6:]), "stats": stats, "drill": drill,
        "kev_list": kind=="added", "vectors":VECTOR, "privileges": PRIVILEGES, "av":av, "pr":pr,
        "period_count": fmt(len(in_period)), "feed_level": level,
        "other_count": fmt(len(rows)-bands["critical"]-bands["high"]),
        **risk_charts(rows, link),
        "companies": sorted([("v."+k, v if k != "linux" else "Linux (vendor)") for k, v in vendor_options.items()], key=lambda pair: pair[1].casefold()),
        "reset": link(scope="all"), "cards": cards, "plot": line(values["all"], top), "scale": scale,
        "ticks": ticks, "interval": interval,
        "legend": legend, "urgent_pct": pct(bands["critical"]+bands["high"], len(rows)),
        "rank": rank, "sort": sort, "vendors": vendors, "key_url": link("#vendors", rank="key"),
        "top_url": link("#vendors", rank="top"),
        "sort_url": link("#vendors", sort="count" if sort == "name" else "name"),
        "order": order, "orders": [(k, v, page_url(1, k)) for k, v in orders.items()],
        "records": records, "record_count": fmt(len(matches_list)), "level": levels.get(level),
        "slot": slot, "clear": link("#records"), "pages": fmt(page.paginator.num_pages),
        "page": fmt(page.number), "previous": page_url(page.number-1) if page.has_previous() else "",
        "next": page_url(page.number+1) if page.has_next() else "",
    })
