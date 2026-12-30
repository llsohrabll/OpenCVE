"""Microsoft Security Update Guide CVRF v3 JSON, with product-scoped KBs.

A Microsoft product ID can be composite (including a component and its host).
Never split it or use a KB number, CPE build or a URL as version evidence.
https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API
"""
import re


_MONTH = re.compile(r"[0-9]{4}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)")
_PRODUCT = re.compile(r"[0-9]{1,12}(?:-[0-9]{1,12}){0,5}")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_KB = re.compile(r"(?:KB\s*)?([1-9][0-9]{5,7})", re.I)
_BUILD = re.compile(r"(?:0|[1-9][0-9]{0,6})(?:\.(?:0|[1-9][0-9]{0,6})){3}")
_WINDOWS = re.compile(r"^windows_(?:10|11|server_(?:2016|2019|2022|2025))(?:_|$)")


def _norm(value):
    return re.sub(r"\s+", "_", value.strip().casefold()) if isinstance(value, str) else ""


def _text(value, limit):
    if isinstance(value, dict):
        value = value.get("Value", "")
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > limit or "\x00" in value:
        raise ValueError("msrc_invalid_value")
    return " ".join(value.split())


def _list(parent, key, limit=10000):
    items = parent.get(key, []) if isinstance(parent, dict) else None
    if not isinstance(items, list) or len(items) > limit:
        raise ValueError("msrc_invalid_list")
    return items


def _product_ids(item, names):
    if item.get("GroupID"):
        raise ValueError("msrc_unsupported_group")
    ids = _list(item, "ProductID", 5000)
    if any(not isinstance(pid, str) or pid not in names for pid in ids):
        raise ValueError("msrc_unknown_product")
    return set(ids)


def _kb(value):
    match = _KB.fullmatch(_text(value, 5000))
    return "KB" + match[1] if match else ""


def _metadata(remedy, kb):
    # Microsoft spells this field Supercedence. Preserve only explicit,
    # directly stated product-scoped relationships, never derived ordering.
    supersedes = _kb(remedy.get("Supercedence"))
    extra = {"subtype": _text(remedy.get("SubType"), 120)}
    if kb and supersedes and kb != supersedes:
        extra["supersedes"] = [supersedes]
    if kb:
        extra["catalog"] = "https://www.catalog.update.microsoft.com/Search.aspx?q=" + kb
    return extra


def _claim(cve, advisory, pid, name, remedy, affected):
    # CVRF numeric code 2 is Vendor Fix. Type 3 is a reference and cannot
    # supply an independent fix. Missing remediation is not proof of no fix.
    fixed = _text(remedy.get("FixedBuild"), 240)
    kb = _kb(remedy.get("Description"))
    restart = {"yes": True, "no": False}.get(_text(remedy.get("RestartRequired"), 40).lower())
    extra = _metadata(remedy, kb)
    url = "https://msrc.microsoft.com/update-guide/vulnerability/" + cve
    issue = ""
    if not affected:
        issue = "Confirm product applicability in the publisher advisory."
    elif not (fixed or kb):
        issue = "No exact KB or fixed build in this product record."
    elif kb:
        # Some component advisories link to a parent package with a different
        # numeric KB. Retain the article but require review of the relationship.
        supplied = _text(remedy.get("URL"), 4000)
        refs = re.findall(r"[?&]q=(KB[0-9]+)(?:&|$)", supplied, re.I)
        if any(ref.upper() != kb for ref in refs):
            issue = "The article and catalog identify different packages. Review the vendor guidance."
            extra.pop("catalog", None)
        else:
            url = "https://support.microsoft.com/help/" + kb[2:]
    if _norm(name).startswith("windows_") and _BUILD.fullmatch(fixed):
        branch = "Windows build " + fixed.rsplit(".", 1)[0]
    else:
        branch = "MSRC product " + pid
    return dict(cve=cve, advisory=advisory, identity=pid, vendor="Microsoft",
                product=name, branch=branch, fixed=fixed, kb=kb, url=url,
                action="review" if issue else "update", restart=restart,
                note=issue or extra["subtype"], extra=extra)


def parse_msrc(doc, wanted=None):
    """Yield scoped vendor claims. Malformed product relationships fail the snapshot."""
    try:
        month = _text(doc["DocumentTracking"]["Identification"]["ID"], 16)
        products = _list(doc["ProductTree"], "FullProductName", 20000)
    except (TypeError, KeyError):
        raise ValueError("msrc_invalid_document") from None
    if not _MONTH.fullmatch(month) or not products or not doc.get("Vulnerability"):
        raise ValueError("msrc_invalid_document")
    names = {}
    for item in products:
        if not isinstance(item, dict):
            raise ValueError("msrc_invalid_product")
        pid = _text(item.get("ProductID"), 100)
        name = _text(item.get("Value"), 380)
        if not _PRODUCT.fullmatch(pid) or not name or (pid in names and names[pid] != name):
            raise ValueError("msrc_invalid_product")
        names[pid] = name
    total = 0
    for vuln in _list(doc, "Vulnerability", 20000):
        if not isinstance(vuln, dict):
            raise ValueError("msrc_invalid_record")
        cve = _text(vuln.get("CVE"), 100)
        if not _CVE.fullmatch(cve) or (wanted is not None and cve not in wanted):
            continue
        affected, conflicting, handled = set(), set(), set()
        for status in _list(vuln, "ProductStatuses"):
            if not isinstance(status, dict):
                raise ValueError("msrc_invalid_status")
            target = affected if status.get("Type") == 3 else conflicting
            target.update(_product_ids(status, names))
        for remedy in _list(vuln, "Remediations"):
            if not isinstance(remedy, dict):
                raise ValueError("msrc_invalid_remedy")
            if remedy.get("Type") != 2:
                continue
            scope = _product_ids(remedy, names)
            total += len(scope)
            if total > 200000:
                raise ValueError("msrc_claim_limit")
            for pid in sorted(scope):
                yield _claim(cve, month, pid, names[pid], remedy,
                             pid in affected and pid not in conflicting)
            handled.update(scope)
        missing = affected - handled
        total += len(missing)
        if total > 200000:
            raise ValueError("msrc_claim_limit")
        for pid in sorted(missing):
            yield _claim(cve, month, pid, names[pid], {}, pid not in conflicting)


def matches(claim, data):
    """Match exact official labels or a narrow product family plus its MSRC ID."""
    name, product = _norm(claim.get("product")), _norm(data.get("product"))
    if (not name or not product or data.get("package") or _norm(data.get("vendor")) != "microsoft"
            or _norm(claim.get("vendor")) != "microsoft"):
        return False
    platform = _norm(data.get("platform"))
    if platform.startswith("msrc:"):
        if platform != "msrc:" + str(claim.get("identity")):
            return False
        family = _WINDOWS.match(name)
        return product == name or bool(family and product == family[0].rstrip("_"))
    if name != product:
        return False
    if platform in ("", name, "windows" if name.startswith("windows_") else ""):
        return True
    return (platform in {"x64", "x86", "arm64"}
            and f"_{platform}-based_" in name)


def compare(claim, version):
    """Return build ordering only for the same standard Windows servicing branch.

    The caller must match the product and require independent installation and
    activation evidence. Ordering alone does not imply a KB replacement.
    """
    extra = claim.get("extra") or {}
    if (claim.get("action") != "update" or not _WINDOWS.match(_norm(claim.get("product")))
            or extra.get("subtype") not in {"Security Update", "Monthly Rollup"}
            or not claim.get("kb") or "-" in str(claim.get("identity", ""))):
        return None
    target = claim.get("fixed", "")
    if not all(isinstance(v, str) and _BUILD.fullmatch(v) for v in (version, target)):
        return None
    lhs, rhs = (tuple(map(int, v.split("."))) for v in (version, target))
    if lhs[:3] != rhs[:3] or lhs[:2] != (10, 0):
        return None
    return (lhs > rhs) - (lhs < rhs)
