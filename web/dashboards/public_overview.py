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
from django.shortcuts import render
from django.urls import reverse
from django.utils.timezone import now
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

from cves.constants import PRODUCT_SEPARATOR
from cves.models import Cve

PERIODS = {"24h": (24, 1, "24 hours"), "7d": (28, 6, "7 days"), "30d": (30, 24, "30 days")}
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
WINDOWS = {
    "windows": "Windows ecosystem", "winproduct": "Windows products", "winserver": "Windows Server",
    "win11": "Windows 11", "win10": "Windows 10", "winother": "Other Windows products",
    "wintext": "Windows mentions only",
}
WINDOW_RE = re.compile(r"(?<![a-z0-9])(?:windows(?![a-z])|win(?:32|64|10|11)|winserver|winrt|winlogon|winhttp|winrm|winsock|winnt|winload|winpe)(?![a-z])", re.I)
FAMILIES = {
    "winserver": re.compile(r"(?:windows|win)[\W_]*server", re.I),
    "win10": re.compile(r"(?:windows|win)[\W_]*10(?!\d)", re.I),
    "win11": re.compile(r"(?:windows|win)[\W_]*11(?!\d)", re.I),
}


def windows_matches(products, title, description):
    """Match products across vendors. Keep broader text-only associations separate."""
    named = [p for p in products if WINDOW_RE.search(p)]
    if named:
        families = {k for k, rx in FAMILIES.items() if any(rx.search(p) for p in named)}
        return frozenset({"windows", "winproduct"} | (families or {"winother"}))
    if WINDOW_RE.search(title or "") or WINDOW_RE.search(description or ""):
        return frozenset(("windows", "wintext"))
    return frozenset()


def rating(*scores):
    for version, raw in zip(("3.1", "4.0", "3.0"), scores):
        try:
            value = float(raw)
        except (ValueError, TypeError):
            continue
        if not 0 <= value <= 10:
            continue
        level = ("critical" if value >= 9 else "high" if value >= 7 else "medium" if value >= 4
                 else "low" if value > 0 else "none")
        return level, f"{value:.1f}", version
    return "unscored", "", ""


class Entry(NamedTuple):
    cid: str
    time: object
    vendors: frozenset
    windows: frozenset
    level: str
    score: str
    version: str
    kev: bool
    text: str


def fold(value):
    return " ".join(normalize("NFKC", value).casefold().replace("_", " ").replace("-", " ").split())


def fetch_entries(start, end):
    rows = Cve.objects.filter(created_at__gte=start, created_at__lt=end).order_by(
        "-created_at", "cve_id"
    ).values_list("cve_id", "created_at", "vendors", "title", "description",
                  "metrics__kev__data__dateAdded", "metrics__cvssV3_1__data__score",
                  "metrics__cvssV4_0__data__score", "metrics__cvssV3_0__data__score")
    # Intern repeated vendor sets for the worker lifetime of this snapshot.
    firms, platforms = {}, {}
    for cid, date, keys, title, desc, kev, *scores in rows.iterator(chunk_size=400):
        names, products = set(), []
        for key in keys or ():
            vendor, sep, product = key.partition(PRODUCT_SEPARATOR)
            name = vendor.casefold()
            if name:
                names.add(ALIASES.get(name, name))
            if sep:
                products.append(product)
        names = frozenset(names)
        win = windows_matches(products, title, desc)
        # A plain substring index. No query syntax, dynamic regex or user-supplied SQL.
        parts = [cid, (title or "")[:512], *(name_for(k) for k in names), *names, *products]
        text = "\n".join(fold(part) for part in parts if part)
        yield Entry(cid, date.astimezone(timezone.utc), firms.setdefault(names, names),
                    platforms.setdefault(win, win), *rating(*scores), bool(kev), text)


_recent = _older = None
_refresh_lock = Lock()
DAY = timedelta(days=1)


def snapshot(cutoff, start):
    # Fixed time bands per worker. A custom search never generates its own cache entry.
    global _recent, _older
    split = cutoff - 30*DAY
    with _refresh_lock:
        if _recent is None or _recent[0] != cutoff:
            _older = None
            entries = tuple(fetch_entries(split, cutoff))
            latest = Cve.objects.order_by("-updated_at").values_list("updated_at", flat=True).first()
            _recent = (cutoff, entries, latest.astimezone(timezone.utc) if latest else None)
        if start < split and _older is None:
            _older = tuple(fetch_entries(cutoff - 90*DAY, split))
        return _recent[1] + (_older if start < split else ()), _recent[2]


def resolve_range(query, cutoff):
    period = query.get("period", "7d")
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
    stride = {"24h":3, "7d":4, "30d":5}.get(period, max(1, math.ceil(n/7)))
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
    entries, latest = snapshot(cutoff, start)
    in_period = [row for row in entries if start <= row.time < end]
    vendor_counts = Counter(k for row in in_period for k in row.vendors)
    win_counts = Counter(k for row in in_period for k in row.windows)
    common = [k for k, v in vendor_counts.most_common(24) if k not in VENDORS]
    vendor_options = {**VENDORS, **{k: name_for(k) for k in common}}
    choices = {"all": "All CVEs", **WINDOWS, **{"v."+k: v for k, v in vendor_options.items()}}
    scope = query.get("scope", "all")
    if term:
        exact = {fold(v):k for k,v in choices.items()}
        exact.update({"windows":"windows", "win10":"win10","win11":"win11"})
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
    rank = "top" if query.get("rank") == "top" else "key"
    sort = "name" if query.get("sort") == "name" else "count"
    root = reverse("public_overview")

    def link(anchor="", **override):
        values = dict(period=period, scope=scope, rank=rank, sort=sort, term=term)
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
        return scope[2:] in row.vendors if scope.startswith("v.") else scope in row.windows

    def bucket(row):
        return (row.time - start) // step

    rows = [row for row in in_period if matches(row)]
    bands = Counter(row.level for row in rows)
    values = {k: [0]*n for k in ("all", "critical", "high", "kev", "winproduct", "wintext")}
    for row in rows:
        i = bucket(row)
        values["all"][i] += 1
        if row.level in ("critical", "high"):
            values[row.level][i] += 1
        if row.kev:
            values["kev"][i] += 1
    for row in in_period:
        if row.windows:
            values["winproduct" if "winproduct" in row.windows else "wintext"][bucket(row)] += 1
    cards = []
    for key, title in (("all", "Total CVEs"), ("critical", "Critical"), ("high", "High severity"),
                       ("kev", "Known exploited")):
        cards.append(dict(key=key, title=title, count=fmt(sum(values[key])), **line(values[key]),
                          url=link("#records", level=key if key != "all" else "")))

    top = int(nice_ceiling(values["all"]))
    scale = [fmt(top - i*top//4) for i in range(5)]
    ticks = []
    max_win = max((x+y for x, y in zip(values["winproduct"], values["wintext"])), default=0) or 1
    for i, count in enumerate(values["all"]):
        a = start + step*i
        b = min(a + step, end)
        label = (a.strftime("%H:%M") if end-start <= DAY else
                 a.strftime("%d %b %Hh") if step*stride < DAY else a.strftime("%d %b").lstrip("0"))
        when = a.strftime("%d %b %H:%M") + " – " + b.strftime(
            "%H:%M" if a.date() == b.date() else "%d %b %H:%M") + " UTC"
        products, text = values["winproduct"][i], values["wintext"][i]
        ticks.append(dict(i=i, count=fmt(count), when=when, label=label,
                          major=i % stride == 0, minor=i % (stride*2) == 0,
                          height=round(count*100/top, 4), url=link("#records", slot=i),
                          product=products, text=text, win_count=fmt(products+text),
                          product_h=round(products*100/max_win, 4), text_h=round(text*100/max_win, 4),
                          win_url=link("#records", scope="windows", slot=i)))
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
    win_parts = [dict(key=k, name=v, count=fmt(win_counts[k]), url=link(scope=k))
                 for k, v in (("winproduct", "Product matches"), ("wintext", "Text mentions only"))]
    levels = {**LEVELS, "kev": "Known exploited"}
    level = query.get("level", "")
    if level not in levels:
        level = ""
    slot = next((t for t in ticks if str(t["i"]) == query.get("slot")), None)
    matches_list = [row for row in rows if (not slot or bucket(row) == slot["i"])
                    and (not level or (row.kev if level == "kev" else row.level == level))]
    page = Paginator(matches_list, 10).get_page(query.get("page"))
    titles = {cid: (title or description or "No summary available")[:420]
              for cid, title, description in Cve.objects.filter(
                  cve_id__in=[r.cid for r in page]).values_list("cve_id", "title", "description")}
    records = [dict(row=r, title=titles.get(r.cid, ""), severity=LEVELS[r.level],
                    wintext="wintext" in r.windows and scope in WINDOWS) for r in page]

    def page_url(num):
        return link("#records", page=num, level=level, slot=slot["i"] if slot else "")

    recent = cutoff.date()
    return render(request, "nightwatch/overview.html", {
        "period": period, "caption": caption, "scope": scope, "scope_label": scope_label,
        "term":term, "range_fields":list(fields.items()), "custom":period not in PERIODS,
        "amount":fields.get("amount","14"), "unit":fields.get("unit","days"),
        "earliest": (recent-89*DAY).isoformat(),"today":recent.isoformat(),
        "first_date":fields.get("start",(recent-6*DAY).isoformat()), "last_date":fields.get("end",recent.isoformat()),
        "cutoff":cutoff,
        "periods": [(k, v[2], link(period=k)) for k, v in PERIODS.items()],
        "start": start, "end": end, "latest": latest, "stale": not latest or cutoff-latest > timedelta(hours=6),
        "platforms": list(WINDOWS.items()),
        "companies": sorted([("v."+k, v) for k, v in vendor_options.items()], key=lambda pair: pair[1].casefold()),
        "reset": link(scope="all"), "cards": cards, "plot": line(values["all"], top), "scale": scale,
        "ticks": ticks, "interval": interval,
        "legend": legend, "urgent_pct": pct(bands["critical"]+bands["high"], len(rows)),
        "rank": rank, "sort": sort, "vendors": vendors, "key_url": link("#vendors", rank="key"),
        "top_url": link("#vendors", rank="top"),
        "sort_url": link("#vendors", sort="count" if sort == "name" else "name"),
        "win_parts": win_parts, "win_total": fmt(win_counts["windows"]), "win_url": link(scope="windows"),
        "records": records, "record_count": fmt(len(matches_list)), "level": levels.get(level),
        "slot": slot, "clear": link("#records"), "pages": fmt(page.paginator.num_pages),
        "page": fmt(page.number), "previous": page_url(page.number-1) if page.has_previous() else "",
        "next": page_url(page.number+1) if page.has_next() else "",
    })
