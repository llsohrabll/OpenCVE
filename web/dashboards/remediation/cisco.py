"""Cisco PSIRT CSAF 2.0. Only explicit first-fixed tables establish patch versions.

Cisco's product_status.known_affected enumerates releases, not a contiguous
vulnerable range. Do not infer a fixed release from gaps or a vendor_fix URL.
Source: https://www.cisco.com/.well-known/csaf/provider-metadata.json
"""
from collections import defaultdict
import re


_ADVISORY = re.compile(r"cisco-sa-[a-zA-Z0-9][a-zA-Z0-9-]{1,119}")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,15}")
_ADVISORY_BASE = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/"
# Two-column 'First Fixed Release' tables in Cisco's flattened Fixed Software notes.
# Each accepted heading has an explicit product binding. Never apply one table
# to other products, e.g. appliances or clients mentioned in the same advisory.
_HEADINGS = {
    "Cisco Catalyst SD-WAN Software Release": {"Cisco Catalyst SD-WAN Manager"},
    "Cisco UCS Central Software": {"Cisco Unified Computing System Central Software"},
    "Cisco ISE Release": {"Cisco Identity Services Engine Software"},
    "Cisco ISE or ISE-PIC Release": {"Cisco Identity Services Engine Software",
                                     "Cisco ISE Passive Identity Connector"},
}
_RELEASE = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}")
_SUFFIX = re.compile(r"(?:\.[0-9]{1,5}){1,3}|\([0-9]{1,3}[a-z]?\)| Patch [0-9]{1,3}")


def latest(raw, limit=3):
    """Bounded selection in publisher index order. Never follow arbitrary links."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > 2 * 1024 * 1024:
        raise ValueError("Invalid Cisco index")
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError("Invalid Cisco discovery limit")
    seen = set()
    for line in raw.decode("ascii").splitlines():
        if not re.fullmatch(r"20[0-9]{2}/cisco-sa-[a-z0-9][a-z0-9-]{1,119}\.json", line):
            continue
        if line in seen or "/cisco-sa-notice-" in line:
            continue
        seen.add(line)
        yield "cisco:" + line[:-5]
        if len(seen) == limit:
            return
    if not seen:
        raise ValueError("Empty Cisco index")


def _name(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 220 or not value.isprintable():
        raise ValueError("Invalid Cisco label")
    return value.strip()


def _objects(node, key, maximum=10000):
    items = node.get(key, [])
    if not isinstance(items, list) or len(items) > maximum or not all(isinstance(i, dict) for i in items):
        raise ValueError("Invalid Cisco collection")
    return items


def _products(tree):
    products = {}
    for vendor in _objects(tree, "branches"):
        if vendor.get("category") != "vendor" or vendor.get("name") != "Cisco":
            continue
        for family in _objects(vendor, "branches"):
            if family.get("category") != "product_family":
                continue
            product = _name(family["name"])
            if "product" in family and not family.get("branches"):
                entry = family["product"]
                pid = _name(entry["product_id"])
                if pid in products or _name(entry["name"]) != product:
                    raise ValueError("Ambiguous Cisco product family")
                products[pid] = (product, "Unspecified release", "")
            for train in _objects(family, "branches"):
                if train.get("category") != "product_version":
                    continue
                branch = _name(train["name"])
                for leaf in _objects(train, "branches"):
                    if leaf.get("category") != "service_pack":
                        continue
                    entry = leaf["product"]
                    pid = _name(entry["product_id"])
                    version = _name(entry["name"])
                    if pid in products or version != _name(leaf["name"]) or len(products) >= 20000:
                        raise ValueError("Ambiguous Cisco product identity")
                    products[pid] = (product, branch, version)
    # A software release installed on a particular platform is a separate
    # product ID. Preserve that condition even for manual-review rows.
    for rel in _objects(tree, "relationships", 25000):
        if rel.get("category") != "installed_on":
            continue
        software = products.get(rel.get("product_reference"))
        if not software or not software[2]:
            continue
        product, branch, version = software
        name = rel["full_product_name"]
        pid = _name(name["product_id"])
        prefix = f"{product} {version} when installed on "
        label = name["name"]
        if (not isinstance(label, str) or not label.startswith(prefix)
                or pid in products or not rel.get("relates_to_product_reference")):
            continue
        hardware = _name(label[len(prefix):])
        if len(branch) + len(hardware) + 4 <= 240:
            products[pid] = (product, f"{branch} on {hardware}", version)
    return products


def _fixed_table(notes):
    lines = []
    for note in notes:
        if note.get("title") == "Fixed Software":
            text = note["text"]
            if not isinstance(text, str) or len(text) > 300000:
                raise ValueError("Invalid Cisco fix statement")
            lines.extend(line.strip() for line in text.splitlines() if "First Fixed Release" in line)
    if len(lines) != 1:
        return {}
    header, delimiter, body = lines[0].partition("  First Fixed Release          ")
    if not delimiter or header not in _HEADINGS:
        return {}
    result, seen = {}, set()
    for row in body.split("      "):
        branch, sep, fixed = row.partition("  ")
        if not sep or not _RELEASE.fullmatch(branch):
            continue
        if branch in seen:
            return {}  # Repeated branches can indicate another product or servicing channel.
        seen.add(branch)
        if fixed.startswith(branch) and _SUFFIX.fullmatch(fixed[len(branch):]):
            for product in _HEADINGS[header]:
                result[product, branch] = fixed
    return result


def parse(doc):
    meta = doc["document"]
    publisher = meta["publisher"]
    tracking = meta["tracking"]
    advisory = _name(tracking["id"])
    if (meta.get("category") != "csaf_security_advisory" or meta.get("csaf_version") != "2.0"
            or publisher.get("category") != "vendor" or publisher.get("namespace") != "https://cisco.com"
            or publisher.get("name") not in {"Cisco", "Cisco PSIRT"} or tracking.get("status") != "final"
            or not _ADVISORY.fullmatch(advisory)):
        raise ValueError("Unrecognized Cisco advisory")
    products = _products(doc["product_tree"])
    general = _objects(meta, "notes", 500)
    total = 0
    for vuln in _objects(doc, "vulnerabilities", 500):
        cve = vuln.get("cve") or ""
        if not _CVE.fullmatch(cve):
            continue
        status = vuln["product_status"]
        affected = status.get("known_affected", [])
        if not isinstance(affected, list) or len(affected) > 20000:
            raise ValueError("Invalid Cisco status")
        total += len(affected)
        if total > 100000:
            raise ValueError("Too many Cisco product statements")
        conflict = set()
        for key in ("known_not_affected", "under_investigation", "fixed", "first_fixed"):
            conflict.update(status.get(key, []))
        by_release = defaultdict(set)
        for pid in affected:
            if pid in conflict:
                raise ValueError("Conflicting Cisco product status")
            if pid in products:
                product, branch, version = products[pid]
                by_release[product, branch].add(version)
        table = _fixed_table(general + _objects(vuln, "notes", 500))
        for (product, branch), versions in sorted(by_release.items()):
            fixed = table.get((product, branch), "")
            # Some multi-CVE tables name an aggregate fix that another
            # statement in the same advisory still lists as affected.
            disputed = fixed in versions
            if disputed:
                fixed = ""
            # Keep exact membership separate from version ordering. The JSON
            # field is bounded. Never retain a misleading partial list.
            members = sorted(versions - {""})
            if sum(len(v) + 4 for v in members) > 3500 or not all(v.isascii() for v in members):
                members = []
                fixed = ""
            note = "Confirm the exact release and update path in Cisco's advisory or Software Checker."
            if fixed:
                note = "First fixed release for this train. Confirm model, deployment and upgrade path."
            elif disputed:
                note = "Conflicting release information. Confirm the applicable fix with Cisco."
            yield {
                "cve": cve, "vendor": "Cisco", "identity": re.sub(r"\s+", "_", product.casefold()),
                "product": product, "branch": branch, "advisory": advisory,
                "url": _ADVISORY_BASE + advisory, "kb": "", "fixed": fixed, "restart": None,
                "action": "update" if fixed else "review",
                "note": note,
                "extra": {"affected_versions": members, "unspecified": not members and branch == "Unspecified release"},
            }
