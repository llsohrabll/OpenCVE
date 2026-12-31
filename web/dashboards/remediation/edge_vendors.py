"""Product and release claims from the publisher's CVE Record Format 5 container.

Never guess a fixed release from the next patch number. A publisher link and an
affected interval are useful for review even if the upgrade is not unambiguous.
"""
import re
from collections import defaultdict

CNA_IDS = {
    "fortinet": "6abe59d8-c742-4dff-8ce8-9b0ca1073da8",
    "paloalto": "d6c1279f-00f6-4ef7-9217-f89ffe703ec0",
}
_VENDORS = {"fortinet": "Fortinet", "paloalto": "Palo Alto Networks"}
_FORTI = re.compile(
    r"https://(?:www\.fortiguard\.com|fortiguard\.com|fortiguard\.fortinet\.com)"
    r"/psirt/(FG-IR-[0-9]{2}-[0-9]{3,6})/?"
)
_PART = r"(?:0|[1-9][0-9]{0,4})"
_VERSION = rf"{_PART}\.{_PART}\.{_PART}"
_HOTFIX = re.compile(rf"({_VERSION})(?:-h([1-9][0-9]{{0,4}}))?")
_PRODUCT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9 +._()/:-]{0,149}")


def _items(parent, field):
    items = parent.get(field, [])
    if not isinstance(items, list) or len(items) > 512 or not all(isinstance(i, dict) for i in items):
        raise ValueError("Malformed publisher list")
    return items


def _publisher(source, doc):
    if (source not in CNA_IDS or not isinstance(doc, dict) or doc.get("dataType") != "CVE_RECORD"
            or not re.fullmatch(r"5\.[0-9]+(?:\.[0-9]+)?", str(doc.get("dataVersion")))):
        raise ValueError("Unsupported publisher record")
    try:
        meta = doc["cveMetadata"]
        cna = doc["containers"]["cna"]
        cve = meta["cveId"]
        if (meta["state"] != "PUBLISHED" or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,15}", cve)
                or meta["assignerOrgId"] != CNA_IDS[source]
                or cna["providerMetadata"]["orgId"] != CNA_IDS[source]):
            raise ValueError("Unexpected publisher or record state")
    except (TypeError, KeyError) as exc:
        raise ValueError("Malformed CVE metadata") from exc
    refs = [r.get("url") for r in _items(cna, "references") if isinstance(r.get("url"), str)]
    if source == "fortinet":
        advisories = {m[1] for url in refs if (m := _FORTI.fullmatch(url))}
        if len(advisories) != 1:
            raise ValueError("Expected one FortiGuard advisory")
        advisory = advisories.pop()
        return cna, cve, advisory, "https://fortiguard.fortinet.com/psirt/" + advisory
    url = "https://security.paloaltonetworks.com/" + cve
    if url not in refs:
        raise ValueError("Missing Palo Alto Networks bulletin for this CVE")
    return cna, cve, cve, url


def _branch(version):
    if isinstance(version, str) and _HOTFIX.fullmatch(version):
        return version.rsplit(".", 1)[0]
    return ""


def _fortinet(product, branch, row, solutions):
    # The end of Fortinet's affected range is inclusive. Only use the upgrade
    # explicitly assigned to this product and release line in the solution.
    lower, upper = row["version"], row.get("lessThanOrEqual", row["version"])
    scheme = row.get("versionType", "semver" if "lessThanOrEqual" not in row else "")
    if (scheme != "semver" or row.get("changes") or "lessThan" in row
            or not re.fullmatch(_VERSION, lower) or not isinstance(upper, str)
            or not re.fullmatch(_VERSION, upper) or _branch(upper) != branch):
        return None
    recommendation = re.compile(
        rf"Upgrade to {re.escape(product)} version ({_VERSION}) or (?:above|later)\.?", re.I
    )
    fixes = {m[1] for line in solutions.splitlines()
             if (m := recommendation.fullmatch(line.strip())) and _branch(m[1]) == branch}
    if len(fixes) != 1:
        return None
    fixed = fixes.pop()
    if not int(lower.split(".")[2]) <= int(upper.split(".")[2]) < int(fixed.split(".")[2]):
        return None
    return fixed, {"scheme": "fortinet", "lower": lower, "upper": upper}, (
        f"Publisher range {lower} through {upper}. Check the supported upgrade path and prerequisites."
    )


def _panos(product, branch, row, solutions):
    # PAN-OS can have distinct backports on many maintenance builds in one
    # release. Keep the latest explicitly recommended build and list alternatives.
    if (product != "PAN-OS" or row.get("versionType") != "custom" or "lessThanOrEqual" in row
            or not isinstance(row.get("lessThan"), str)):
        return None
    changes = _items(row, "changes")
    if not changes or any(c.get("status") != "unaffected" or _branch(c.get("at")) != branch
                          for c in changes):
        return None
    fixes = {c["at"] for c in changes}
    # Newer publisher records list several comma-delimited, maintenance-specific
    # boundaries. Require all of them to appear as unaffected transitions.
    bounds = {v.strip() for v in row["lessThan"].split(",")}
    if len(fixes) > 40 or not bounds.issubset(fixes):
        return None

    def order(version):
        build, hotfix = _HOTFIX.fullmatch(version).groups()
        return int(build.rsplit(".", 1)[1]), int(hotfix or 0)

    ranked = sorted(fixes, key=order)
    fixed = ranked.pop()
    if order(row["version"]) >= order(fixed):
        return None
    # Status transitions alone can also describe exclusions. Require the
    # named fix to appear in explicit upgrade or fixed-release advice.
    def advised(version):
        escaped = re.escape(version)
        return re.search(
            rf"(?:\bupgrade to (?:PAN-OS )?{escaped}|\bfixed in PAN-OS "
            rf"(?:{_VERSION}(?:-h[0-9]+)?, (?:and )?PAN-OS ){{0,25}}{escaped})"
            rf"(?=$|[\s,;]|\.(?:\s|$))", solutions, re.I
        )

    if not advised(fixed):
        return None
    ranked = [version for version in ranked if advised(version)]
    note = "Check configuration prerequisites and maintenance-specific hotfixes in the vendor advisory."
    if ranked:
        note += " Other named fixes include " + ", ".join(ranked) + "."
    return fixed, {"scheme": "panos", "lower": row["version"], "maintenance": fixed.split("-")[0],
                   "alternatives": ranked}, note


def parse(source, doc):
    """Yield bounded claims using only the originating vendor's CNA fields."""
    cna, cve, advisory, url = _publisher(source, doc)
    vendor = _VENDORS[source]
    solutions = "\n".join(s["value"] for s in _items(cna, "solutions")
                          if s.get("lang") in ("en", "eng", "en-US") and isinstance(s.get("value"), str))
    groups = defaultdict(list)
    for item in _items(cna, "affected"):
        product = item.get("product")
        if (item.get("vendor") != vendor or not isinstance(product, str)
                or not _PRODUCT.fullmatch(product) or product != product.strip()):
            continue
        restricted = any(item.get(k) for k in ("platforms", "modules", "programFiles", "programRoutines"))
        for row in _items(item, "versions"):
            branch = _branch(row.get("version"))
            if branch:
                groups[product, branch].append((row, restricted))

    for (product, branch), statuses in groups.items():
        if not any(r.get("status") == "affected" for r, _ in statuses):
            continue
        result = None
        if len(statuses) == 1 and not statuses[0][1]:
            resolver = _fortinet if source == "fortinet" else _panos
            result = resolver(product, branch, statuses[0][0], solutions)
        fixed, extra, note = result or ("", {}, "Review the publisher's product and upgrade guidance.")
        yield dict(cve=cve, vendor=vendor, identity=product, product=product, branch=branch,
                   fixed=fixed, kb="", advisory=advisory, url=url, action="update" if result else "review",
                   note=note, restart=None, extra=extra)
