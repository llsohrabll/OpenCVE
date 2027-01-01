"""Official fixes for Persian AI emails, built from accepted public publisher rows.

The model never supplies a version, KB or link. Nothing here reads inventory,
projects or recipients. Call this again right before sending.
"""
import re

from .vendor_models import VendorFeed
from .vendors import PUBLISHERS, current_rows, stale

LIMIT = 8
SCAN = 400
KB = re.compile(r"KB[1-9][0-9]{5,7}")
TAIL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{2,119}")
SUPPORT = "https://support.microsoft.com/help/"
CATALOG = "https://www.catalog.update.microsoft.com/Search.aspx?q="
MSRC = "https://msrc.microsoft.com/update-guide/vulnerability/"
# Exact publisher pages. Each must end in this row's own CVE or advisory ID.
PAGES = {
    "debian": ("https://security-tracker.debian.org/tracker/",),
    "redhat": ("https://access.redhat.com/errata/", "https://access.redhat.com/security/cve/"),
    "cisco": ("https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/",),
    "fortinet": ("https://fortiguard.fortinet.com/psirt/",),
    "paloalto": ("https://security.paloaltonetworks.com/",),
    "juniper": ("https://supportportal.juniper.net/",),
}
# Broadcom pages use a document number that differs from the VMSA identifier.
BROADCOM = re.compile(r"https://support\.broadcom\.com/web/ecx/support-content-notification/-/external/"
                      r"content/SecurityAdvisories/0/[1-9][0-9]{3,8}")

FIX, WORKAROUND, NO_FIX, OPEN = "fix", "workaround", "no_fix", "open"
STATUS = {
    FIX: "سازنده برای این شاخه اصلاحیه منتشر کرده است.",
    WORKAROUND: "فقط راهکار موقت اعلام شده است. این راهکار جایگزین وصله نیست.",
    NO_FIX: "سازنده برای این شاخه وصله‌ای منتشر نکرده است.",
    OPEN: "برای این شاخه هنوز وصله‌ای در منابع بررسی‌شده تأیید نشده است.",
}
RESTART = {True: "راه‌اندازی مجدد سیستم لازم است.", False: "به راه‌اندازی مجدد نیاز ندارد.",
           None: "نیاز به راه‌اندازی مجدد در منبع مشخص نشده است."}


def printable(value, size):
    return " ".join("".join(c if c.isprintable() else " " for c in value).split())[:size]


def links(source, row, state):
    """Omit a target that is not the publisher's own page for this exact row."""
    if source == "msrc":
        found = []
        if state == FIX and KB.fullmatch(row.kb):
            if row.url == SUPPORT + row.kb[2:]:
                found.append([row.kb, row.url])
            if row.extra.get("catalog") == CATALOG + row.kb:
                found.append(["Microsoft Update Catalog", CATALOG + row.kb])
        return [*found, ["Microsoft Security Response Center", MSRC + row.cve]]
    if source == "vmware":
        valid = BROADCOM.fullmatch(row.url)
    else:
        valid = any(row.url == base + tail for base in PAGES.get(source, ())
                    for tail in (row.cve, row.advisory) if TAIL.fullmatch(tail))
    return [[PUBLISHERS[source] + " · " + printable(row.advisory, 120), row.url]] if valid else []


def entry(row):
    source = row.revision.feed.source
    state = (FIX if row.action == "update" and (row.fixed or row.kb) else
             {"workaround": WORKAROUND, "no_fix": NO_FIX}.get(row.action, OPEN))
    vendor, product = printable(row.vendor, 64), printable(row.product, 200)
    if not (product.casefold() + " ").startswith(vendor.casefold() + " "):
        product = vendor + " · " + product
    fixed = state == FIX
    return dict(state=state, status=STATUS[state], product=product, branch=printable(row.branch, 160),
                fixed=printable(row.fixed, 120) if fixed else "", kb=row.kb if fixed else "",
                restart=RESTART[row.restart] if fixed else "", links=links(source, row, state))


def section(cve_id):
    """Return None until a source has been imported, so existing emails stay unchanged."""
    if not VendorFeed.objects.filter(enabled=True, current__isnull=False).exists():
        return None
    entries, outdated = [], False
    rows = current_rows().filter(cve=cve_id).exclude(action="not_affected")
    for row in rows.order_by("vendor", "product", "branch", "kb", "fingerprint")[:SCAN]:
        if stale(row.revision.feed):
            # A late source cannot confirm a fix. Say so instead of repeating old guidance.
            outdated = True
        else:
            entries.append(entry(row))
    order = (FIX, WORKAROUND, NO_FIX, OPEN)
    entries.sort(key=lambda item: order.index(item["state"]))
    return dict(entries=entries[:LIMIT], more=max(len(entries) - LIMIT, 0), outdated=outdated,
                unconfirmed="" if entries else STATUS[OPEN])


def attach(record):
    """Keep the evidence record and its digest unchanged. Only the message copy gains a section."""
    found = section(record["cve_id"]) if record["record_status"] == "published" else None
    return dict(record, remedies=found) if found else record
