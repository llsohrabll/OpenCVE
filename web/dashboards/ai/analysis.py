"""Public CNA evidence and server-owned labels for Persian briefings."""
import re
from typing import NamedTuple

from . import contract


def clean(value, size):
    if not isinstance(value, str):
        return ""
    return contract.public_text("".join(c for c in value if c.isprintable() or c.isspace()), size)


def dictionaries(value, limit):
    if isinstance(value, list):
        yield from (row for row in value[:limit] if isinstance(row, dict))


def version_ranges(cna):
    """Report CNA assertions literally. An upper bound alone does not establish a fix."""
    for product in dictionaries(cna.get("affected"), 12):
        label = " ".join(clean(product.get(k), 70) for k in ("vendor", "product")).strip()
        if not label or label.lower() in ("n/a", "n/a n/a"):
            continue
        for row in dictionaries(product.get("versions"), 10):
            if row.get("status") != "affected":
                continue
            start = clean(row.get("version"), 60)
            if not start or start.lower() in ("n/a", "unknown", "unspecified"):
                continue
            upper = clean(row.get("lessThan"), 60)
            inclusive = clean(row.get("lessThanOrEqual"), 60)
            if upper and inclusive:
                continue
            if row.get("changes"):
                # Never flatten disjoint intervals into one broad vulnerable range.
                continue
            value = start + (" to before " + upper if upper else " through " + inclusive if inclusive else "")
            if value not in ("*", "0", "-"):
                yield label + " · " + value


ADVISORIES = {
    "msrc.microsoft.com": ("Microsoft", "/update-guide/"),
    "www.cisco.com": ("Cisco", "/c/en/us/support/docs/csa/"),
    "sec.cloudapps.cisco.com": ("Cisco", "/security/center/content/CiscoSecurityAdvisory/"),
    "access.redhat.com": ("Red Hat", "/errata/"),
    "ubuntu.com": ("Ubuntu", "/security/"),
    "security.paloaltonetworks.com": ("Palo Alto Networks", "/CVE-"),
    "www.fortiguard.com": ("Fortinet", "/psirt/"),
    "security.advisories.freebsd.org": ("FreeBSD", "/advisories/"),
}


def official(cna):
    from urllib.parse import urlsplit
    for ref in dictionaries(cna.get("references"), 80):
        url = ref.get("url")
        if not isinstance(url, str) or not re.fullmatch(r"https://[a-zA-Z0-9._/-]{5,240}", url) or ".." in url:
            continue
        parsed = urlsplit(url)
        source = ADVISORIES.get(parsed.netloc)
        if source and parsed.path.startswith(source[1]):
            yield source[0], url


def delta(cve):
    """Only take typed pairs from local KB changes. Never send the raw diff."""
    from dashboards.selection import mapping, VERSIONS, strings, number
    try:
        log = mapping(mapping(cve.kb_json).get("opencve")).get("changes")
    except (AttributeError, OSError, TypeError, ValueError, RecursionError):
        return
    if not isinstance(log, list):
        return
    for entry in sorted(dictionaries(log, 100), key=lambda x: str(x.get("created", "")), reverse=True):
        for item in dictionaries(entry.get("data"), 40):
            d = mapping(item.get("details"))
            if item.get("type") == "cpes":
                def values(key):
                    return " | ".join(sorted(x for x in strings(d.get(key))
                        if re.fullmatch(r"cpe:2\.3:[aho]:[a-zA-Z0-9_.:~*+-]{3,170}", x))[:2])
                before, after = values("removed"), values("added")
                if before and after and before != after:
                    return ("CPE", before, after)
            if item.get("type") == "metrics":
                for key, version in VERSIONS:
                    change = mapping(mapping(d.get("updated")).get(key))
                    a, b = [number(mapping(change.get(k)).get("score"), 10) for k in ("old", "new")]
                    if a is not None and b is not None and a != b:
                        return ("CVSS " + str(version), str(a), str(b))


def enrich(cve):
    """Keep local paths, hyperlinks, contacts and unrelated provider metadata out of requests."""
    record = contract.evidence(cve)
    pair = delta(cve)
    if pair:
        kind, before, after = pair
        record["change"] = "Latest available local comparison, not necessarily the previous alert. See S2."
        record["evidence"].append(dict(id="S2", publisher="OpenCVE", kind="change",
            date=record["updated_at"][:10], before=before, after=after,
            excerpt=f"{kind} · previous: {before} · current: {after}"))
    try:
        feed = cve.mitre_json
        if feed.get("cveMetadata", {}).get("cveId") != record["cve_id"]:
            return record
        cna = feed.get("containers", {}).get("cna", {})
        if not isinstance(cna, dict):
            return record
    except (AttributeError, OSError, KeyError, TypeError, ValueError):
        return record
    if record["record_status"] != "published":
        return record

    def add(kind, text):
        if text:
            record["evidence"].append(dict(id="S" + str(len(record["evidence"]) + 1),
                kind=kind, publisher="CVE Program · CNA", date=dated, excerpt=text))

    if not pair:
        record["change"] = "Previous verified values unavailable. Do not infer prior versions."
    dated = clean(feed.get("cveMetadata", {}).get("dateUpdated"), 10)
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", dated):
        dated = record["updated_at"][:10]
    versions = list(dict.fromkeys(version_ranges(cna)))
    if versions:
        add("affected", " | ".join(versions[:6]))
    for kind in ("solutions", "workarounds"):
        items = [clean(row.get("value"), 560) for row in dictionaries(cna.get(kind), 8)
                 if str(row.get("lang", "")).lower().startswith(("en", "fa"))]
        add(kind, " ".join(x for x in items if x)[:800])
    tags = {tag for ref in dictionaries(cna.get("references"), 80)
            for tag in (ref.get("tags") if isinstance(ref.get("tags"), list) else [])
            if isinstance(tag, str) and tag in ("patch", "vendor-advisory", "mitigation")}
    conflicting = False
    for product in dictionaries(cna.get("affected"), 12):
        rows = list(dictionaries(product.get("versions"), 30))
        ranges = {}
        for v in rows:
            key = clean(v.get("version"), 60)
            ranges.setdefault(key, set()).add(clean(v.get("status"), 16))
        if any({"affected","unaffected"} <= values for values in ranges.values()):
            conflicting = True
    if conflicting:
        add("conflict", "Conflicting version statements. Analyst confirmation required.")
    if tags:
        add("references", "CNA reference tags only, no verified fix version: " + ", ".join(sorted(tags)))
    return record


class Severity(NamedTuple):
    label: str
    marker: str
    background: str
    foreground: str
    tint: str
    ink: str


CRITICAL = Severity("بحرانی", "\U0001f534", "#b91c32", "#ffffff", "#fff1f2", "#94152a")
HIGH = Severity("زیاد", "\U0001f7e1", "#facc15", "#362900", "#fffbdf", "#705200")
MEDIUM = Severity("متوسط", "\U0001f535", "#1856b5", "#ffffff", "#eff6ff", "#19488a")
LOW = Severity("کم", "\U0001f7e2", "#14734b", "#ffffff", "#ebfaf2", "#105c3d")
UNSCORED = Severity("نامشخص", "\u26aa", "#475569", "#ffffff", "#f1f5f9", "#334155")


def severity_theme(record):
    """Use only the catalog score. KEV is a separate urgency signal."""
    if record.get("record_status") == "withdrawn":
        return UNSCORED._replace(label="اصلاحیه")
    try:
        score = float((record.get("cvss") or {}).get("score"))
    except (ValueError, TypeError):
        return UNSCORED
    if not 0 <= score <= 10:
        return UNSCORED
    if score == 0:
        return UNSCORED._replace(label="بدون شدت")
    return CRITICAL if score >= 9 else HIGH if score >= 7 else MEDIUM if score >= 4 else LOW


def severity(record):
    return severity_theme(record).label


def references(record):
    cid = record["cve_id"]
    result = [("CVE Program", "https://www.cve.org/CVERecord?id=" + cid),
              ("NVD", "https://nvd.nist.gov/vuln/detail/" + cid)]
    if record.get("kev"):
        result.append(("CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + cid))
    return result


def gaps(record):
    kinds = {piece.get("kind") for piece in record["evidence"]}
    if record["record_status"] == "withdrawn":
        return ["این رکورد پس گرفته شده است. تصمیم پیشین را بازبینی کنید."]
    missing = []
    if "affected" not in kinds:
        missing.append("بازهٔ نسخه‌های متأثر را با اطلاعیهٔ سازنده تطبیق دهید.")
    if "solutions" not in kinds:
        missing.append("برای تأیید وصله و نسخهٔ اصلاحی به اطلاعیهٔ سازنده مراجعه کنید.")
    if not record.get("kev"):
        missing.append("نبود شواهد در داده‌های فعلی KEV به معنی نبود بهره‌برداری نیست.")
    return missing


def context(record, draft):
    from dashboards.notify.render import mail_card, previews

    from cves.models import Cve
    links = references(record)
    try:
        feed = Cve(cve_id=record["cve_id"]).mitre_json
        if feed.get("cveMetadata", {}).get("cveId") == record["cve_id"]:
            links.extend(list(dict.fromkeys(official(feed["containers"]["cna"])))[:4])
    except (AttributeError, OSError, TypeError, ValueError, KeyError):
        pass
    return dict(brief=draft, source=record, severity=severity(record), links=links,
                cautions=gaps(record), previews=previews(record, draft), card=mail_card(record, draft))


def explicit_claims(fields, record):
    """Block common unsupported assertions. Human review remains mandatory."""
    facts = " ".join(str(entry.get(k) or "") for entry in record["evidence"]
                     if entry.get("kind") != "references" for k in ("title", "excerpt"))
    output = " ".join(fields.values())
    if re.search(r"\bRCE\b|اجرای کد از راه دور", output, re.I) and not re.search(
            r"\bRCE\b|remote(?:ly)? (?:arbitrary )?code execution|remotely execute|اجرای کد از راه دور", facts, re.I):
        raise contract.InvalidOutput("Source does not establish remote code execution.")
    if not record.get("kev") and re.search(r"در فهرست (?:CISA )?KEV (?:وجود دارد|ثبت شده|قرار دارد)", output, re.I):
        raise contract.InvalidOutput("Unsupported KEV assertion.")
    if not re.search(r"\b(?:fix(?:ed|es)?|patch(?:es|ed)?|upgrade|update to|resolved)\b|وصله|رفع شده", facts, re.I):
        if re.search(r"(?:وصله|به‌روزرسانی) منتشر شده|رفع شده است|نسخهٔ? اصلاحی \d", output):
            raise contract.InvalidOutput("The supplied evidence does not establish a fix.")
