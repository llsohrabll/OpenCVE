"""Read-only public evidence and organization-scoped runtime decisions."""
from collections import defaultdict
from uuid import UUID

from django.core.paginator import Paginator
from django.db.models import Q
from django.http import Http404, HttpResponseNotAllowed
from django.shortcuts import render

from cves.models import Cve
from dashboards import workspace
from . import network
from .vendor_models import VendorFeed
from .vendors import ACTIONS, PUBLISHERS, current_rows, stale


def present(item):
    feed = item.revision.feed
    return {
        "source": feed.source, "checked": feed.checked, "stale": stale(feed),
        "network_source": feed.source in network.NAMES,
        "record_url": (network.CVE_API + item.cve if feed.source in network.CNA else
                       item.revision.url if feed.source == "cisco" else ""),
        "action_label": ACTIONS[item.action],
        **{k: getattr(item, k) for k in (
            "cve", "vendor", "product", "identity", "branch", "action", "fixed",
            "kb", "advisory", "url", "restart", "note", "extra")},
    }


def public_fixes(cve):
    # No tenant, asset, subscription or user data enters the public detail page.
    rows = current_rows().filter(cve=cve.cve_id).order_by(
        "-revision__published", "-kb", "product", "branch", "pk")
    return {"official_count": rows.count(),
            "official_patches": [present(row) for row in rows[:20]]}


def summary():
    groups = defaultdict(list)
    for feed in VendorFeed.objects.filter(enabled=True).select_related("current"):
        groups[feed.source].append(feed)
    for code, label in PUBLISHERS.items():
        group = groups[code]
        checked = min((f.checked for f in group if f.checked), default=None)
        yield dict(code=code, label=label, count=sum(f.current.total for f in group if f.current),
                   checked=checked, enabled=bool(group), error=any(f.error for f in group),
                   stale=any(stale(f) for f in group if f.current))


def add_links(entries):
    local = set(Cve.objects.filter(cve_id__in={i["cve"] for i in entries}).values_list("cve_id", flat=True))
    for item in entries:
        item["local"] = item["cve"] in local


def installations(assets, rows):
    from .verification import assess, evidence_for
    from . import distro, msrc

    results = []
    for asset in assets:
        data = asset.data
        evidence = evidence_for(asset)
        windows = data.get("vendor") == "microsoft"
        installed = data.get("build") if windows else data.get("version")
        result = dict(asset=asset, installed=installed or data.get("version"), active="",
                      observed=None, matches=[], overflow=False)
        if evidence:
            result.update(installed=evidence.installed, active=evidence.active, observed=evidence.collected)
        platform = data.get("platform") or ""
        publisher = network.ALIASES.get(data.get("vendor"))
        if publisher:
            query = rows.filter(revision__feed__source=publisher,
                                product_key=data.get("product", ""), branch=platform)
        elif windows:
            query = rows.filter(revision__feed__source="msrc")
            if platform.lower().startswith("msrc:"):
                query = query.filter(identity=platform[5:])
            else:
                query = query.filter(product_key=data.get("product", ""))
        else:
            query = rows.filter(product_key=data.get("product", ""), branch=platform,
                                revision__feed__source__in=("debian", "redhat"))
        adapter = network if publisher else msrc if windows else distro
        # Bounded per-asset history. Exact vendor scope is checked again in Python.
        for item in query.order_by("-cve", "-revision__published", "pk")[:101]:
            row = present(item)
            if not adapter.matches(row, data):
                continue
            if len(result["matches"]) >= 100:
                result["overflow"] = True
                break
            result["matches"].append(row)
        for row in result["matches"]:
            row.update(assess(asset, row, evidence))
        results.append(result)
    add_links([m for r in results for m in r["matches"]])
    return results


@workspace.private
def patches(request, ctx):
    if request.method == "POST":
        return HttpResponseNotAllowed(["GET", "HEAD"])
    tab = request.GET.get("tab", "advisories")
    source = request.GET.get("source", "")
    project = request.GET.get("project", "")
    q = request.GET.get("q", "").strip()
    if (source and source not in PUBLISHERS) or tab not in ("advisories", "installations") or len(q) > 96:
        raise Http404
    rows = current_rows()
    if source:
        rows = rows.filter(revision__feed__source=source)
    if tab == "advisories":
        if q:
            rows = rows.filter(Q(cve__icontains=q) | Q(product__icontains=q) |
                               Q(vendor__icontains=q) | Q(kb__icontains=q) |
                               Q(branch__icontains=q) | Q(advisory__icontains=q) |
                               Q(fixed__icontains=q) | Q(identity=q))
        rows = rows.order_by("-cve", "vendor", "product", "branch", "pk")
        page = Paginator(rows, 30).get_page(request.GET.get("page"))
        page.object_list = [present(r) for r in page.object_list]
        add_links(page.object_list)
    else:
        assets = workspace.scoped(ctx).select_related("project").order_by("code")
        if project:
            try:
                ident = UUID(project)
            except ValueError:
                raise Http404
            if not ctx["projects"].filter(pk=ident).exists():
                raise Http404
            assets = assets.filter(project_id=ident)
        if q:
            assets = assets.filter(Q(code__icontains=q) | Q(data__product__icontains=q))
        page = Paginator(assets, 8).get_page(request.GET.get("page"))
        page.object_list = installations(page.object_list, rows)
    ctx.update(tab=tab, q=q, source=source, project=project, sources=list(summary()), page=page)
    return render(request, "operations/patches.html", ctx)
