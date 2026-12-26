"""Common scoring, presentation and drill keys for public and project analytics."""
import re
from bisect import bisect_right
from collections import Counter
from datetime import timedelta

from django.db.models import TextField
from django.db.models.expressions import RawSQL

VERSIONS = (("cvssV3_1","3.1"),("cvssV4_0","4.0"),("cvssV3_0","3.0"))
LEVELS = ("Critical","High","Medium","Low","None","Unscored")
VECTOR = [("", "All vectors"),("N","Network"),("A","Adjacent"),("L","Local"),("P","Physical"),("?","Unknown")]
PRIVILEGES = [("", "All privileges"),("N","None"),("L","Low"),("H","High"),("?","Unknown")]
KEV_DAY = "left(metrics #>> '{kev,data,dateAdded}', 10)"


def with_day(qs):
    return qs.annotate(added=RawSQL(KEV_DAY, [], output_field=TextField()))


def rating(*scores):
    for (_, version), raw in zip(VERSIONS, scores):
        if not re.fullmatch(r"[0-9]{1,2}(?:\.[0-9]+)?", str(raw)):
            continue
        value = float(raw)
        if value > 10:
            continue
        level = ("critical" if value >= 9 else "high" if value >= 7 else "medium" if value >= 4
                 else "low" if value > 0 else "none")
        return level, f"{value:.1f}", version
    return "unscored", "", ""


def dimensions(vector):
    def get(key, options):
        values = re.findall(r"(?:^|/)" + key + r":([^/]+)", vector or "")
        return values[0] if len(values) == 1 and values[0] in dict(options) else "?"
    return get("AV", VECTOR), get("PR", PRIVILEGES)


def change(count, before):
    if not before:
        return "New" if count else "0%"
    return f"{100 * (count - before) / before:+.1f}%"


# Unequal probability intervals keep the low end legible on recent CVEs.
EPSS_BOUNDS = (0, .0001, .001, .005, .01, .02, .05, .1, .25, .5)


def point(score, epss):
    if score in (None,"") or epss is None:
        return ""
    return f"{min(9,int(float(score)))}-{bisect_right(EPSS_BOUNDS,epss)-1}"


def compare(total, prior, products, baseline, heat, points, additions, start, end, link, label):
    """The plot uses selectable score cells, including the upper endpoints."""
    top = sorted(products, key=lambda k: (baseline[k]-products[k], -products[k], k))[:7]
    ranked = [dict(name=label(key), count=products[key], before=baseline[key],
                   change=change(products[key],baseline[key]), url=link("product",key))
              for key in top]
    peak = max(heat.values(), default=1)
    vendors = Counter()
    for (vendor, _), n in heat.items():
        vendors[vendor] += n
    matrix = [
        (label(vendor), [dict(n=heat[vendor,level], level=level,
                              weight=round(heat[vendor,level]*80/peak)+8,
                              url=link("heat", level+"|"+vendor)) for level in LEVELS])
        for vendor in sorted(vendors, key=lambda v: (-vendors[v], v))[:8]
    ]
    scatter = []
    for key,count in sorted(points.items()):
        x,y = map(int,key.split("-"))
        low,high=EPSS_BOUNDS[y],(EPSS_BOUNDS+(1,))[y+1]
        scatter.append(dict(x=x*10+5,y=95-y*10,n=count,
                            size=round(7+15*(count/max(points.values()))**.5),
                            label=f"CVSS {x}–{x+1} · EPSS {low*100:g}–{high*100:g}% · {count:,} CVEs",
                            url=link("point",key)))
    days = (end-start).days+1
    width = max(1,(days+29)//30)
    bars = []
    for i in range(0,days,width):
        first = start + timedelta(days=i)
        last = min(end,first+timedelta(days=width-1))
        n = sum(additions[(first+timedelta(days=d)).isoformat()] for d in range((last-first).days+1))
        key = first.isoformat()+"|"+last.isoformat()
        bars.append(dict(n=n,label=first.strftime("%d %b")+(last.strftime(" – %d %b") if last!=first else ""),
                         url=link("added",key)))
    peak = max([bar["n"] for bar in bars]+[1])
    for bar in bars:
        bar["height"] = round(100*bar["n"]/peak)
    return dict(trends=ranked, heatmap=matrix, levels=LEVELS, points=scatter,
                coverage=sum(points.values()), count=total, previous=prior, delta=change(total,prior),
                bars=bars, added=sum(b["n"] for b in bars), first=start, last=end,
                added_url=link("added",start.isoformat()+"|"+end.isoformat()))
