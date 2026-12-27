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


def enrich(cve):
    """Keep local paths, hyperlinks, contacts and unrelated provider metadata out of requests."""
    record = contract.evidence(cve)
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
                kind=kind, publisher="CVE Program · CNA", date=record["updated_at"][:10], excerpt=text))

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

    return dict(brief=draft, source=record, severity=severity(record), links=references(record),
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
