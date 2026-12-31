"""VMware CNA CVE v5 records cross-checked against Broadcom response matrices.

Only reviewed rows can become updates. Match the live CNA to the document,
product, affected release and boundary. NSX has a separate revision pin.
A range end alone is not a patch, e.g. a bundled component may have its own
build. Review additional matrices before expanding the confirmed subset.
"""
import re

ORG_ID = "dcf2e128-44bd-42ed-91e8-88f912c1401d"
_BASE = "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/"
_REFERENCE = re.compile(
    r"https?://support\.broadcom\.com/(?:web/ecx/support-content-notification/-/external/content/"
    r"SecurityAdvisories|group/ecx/support-content-view/-/support-content/Security%20Advisories)"
    r"/(?:0|VMSA-[a-z0-9.,_-]{1,420})/([1-9][0-9]{3,8})/?", re.I | re.ASCII)
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,15}")
_ESXI = re.compile(r"ESXi[0-9]{2}(U[0-9]+)[a-z]+-([0-9]+)")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+() /,-]{0,139}")

# Source for each entry is _BASE + its numeric Broadcom document ID.
# (CVE suffixes, product, release, fixed version, optional required OS).
# Excludes asynchronous rollups, workaround KBs and bundle-to-component fixes.
_MATRIX = {
    "24280": ("VMSA-2024-0010", (
        ((22267, 22269, 22270), "Workstation", "17.x", "17.5.2", None),
        ((22268,), "Workstation", "17.x", "17.5.2", "Windows"),
        ((22267, 22268, 22269, 22270), "Fusion", "13.x", "13.5.2", "MacOS"),
    )),
    "25390": ("VMSA-2025-0004", (
        ((22224, 22225, 22226), "ESXi", "8.0", "ESXi80U3d-24585383", None),
        ((22224, 22225, 22226), "ESXi", "8.0", "ESXi80U2d-24585300", None),
        ((22224, 22225, 22226), "ESXi", "7.0", "ESXi70U3s-24585291", None),
        ((22224, 22226), "Workstation", "17.x", "17.6.3", None),
        ((22226,), "Fusion", "13.x", "13.6.3", None),
    )),
    "25717": ("VMSA-2025-0010", (
        ((41225, 41228), "vCenter Server", "8.0", "8.0 U3e", None),
        ((41225,), "vCenter Server", "7.0", "7.0 U3v", None),
        ((41226, 41227, 41228), "ESXi", "8.0", "ESXi80U3se-24659227", None),
        ((41226, 41227, 41228), "ESXi", "7.0", "ESXi70U3sv-24723868", None),
        ((41227,), "Workstation", "17.x", "17.6.3", None),
    )),
    "35877": ("VMSA-2025-0013", (
        ((41236, 41237, 41238, 41239), "ESXi", "8.0", "ESXi80U3f-24784735", None),
        ((41236, 41237, 41238, 41239), "ESXi", "8.0", "ESXi80U2e-24789317", None),
        ((41236, 41237, 41238, 41239), "ESXi", "7.0", "ESXi70U3w-24784741", None),
        ((41236, 41237, 41238, 41239), "Workstation", "17.x", "17.6.4", None),
        ((41236, 41237, 41238, 41239), "Fusion", "13.x", "13.6.4", None),
        ((41239,), "Tools", "13.x.x", "13.0.1.0", "Windows"),
    )),
    "36149": ("VMSA-2025-0015", (
        ((41244, 41245), "Aria Operations", "8.18.x", "8.18.5", None),
    )),
    "36947": ("VMSA-2026-0001", (
        ((22719, 22720, 22721), "Aria Operations", "8.18.x", "8.18.6", None),
    )),
    "38017": ("VMSA-2026-0006", (
        ((41703,), "ESX", "8.0", "ESXi80U3i-25205845", None),
        ((41703,), "Workstation", "25H2", "26H1", None),
        ((41703,), "Fusion", "25H2", "26H1", None),
    )),
}


# VMSA-2025-0012.1 lists NSX fixes but the corresponding VMware CVE
# records contain no upper bound. Require the exact reviewed CNA revision
# and scope. The 4.2.1 maintenance line has a distinct package.
_NSX_REVISIONS = {
    "CVE-2025-22243": "2025-06-04T19:31:36.548Z",
    "CVE-2025-22244": "2025-06-04T19:32:17.006Z",
    "CVE-2025-22245": "2025-06-04T19:32:42.328Z",
}
_NSX_SCOPE = [{"defaultStatus": "unaffected", "product": "VMware NSX", "vendor": "VMware",
               "versions": [{"status": "affected", "version": "VMware NSX 4.0.x, VMware NSX 4.1.x, VMware NSX 4.2.x"}]}]
_NSX_FIXES = {"4.2.x": "4.2.2.1", "4.2.1.x": "4.2.1.4", "4.1.x": "4.1.2.6", "4.0.x": "4.1.2.6"}


def _label(value):
    if not isinstance(value, str) or not _LABEL.fullmatch(value):
        raise ValueError("Invalid VMware product, platform or release")
    return " ".join(value.split())


def _records(value, maximum=120):
    if not isinstance(value, list) or not 1 <= len(value) <= maximum:
        raise ValueError("Expected a bounded VMware record list")
    if not all(isinstance(row, dict) for row in value):
        raise ValueError("Invalid VMware record")
    return value


def _identity(doc):
    try:
        meta = doc["cveMetadata"]
        cve = meta["cveId"]
        cna = doc["containers"]["cna"]
        if (meta["state"] != "PUBLISHED" or meta["assignerOrgId"] != ORG_ID
                or cna["providerMetadata"]["orgId"] != ORG_ID or not _CVE.fullmatch(cve)):
            raise ValueError("Expected a published VMware CVE")
    except (TypeError, KeyError) as exc:
        raise ValueError("Incomplete VMware CVE") from exc

    ids = set()
    for ref in _records(cna.get("references"), 300):
        url = ref.get("url")
        if isinstance(url, str) and (match := _REFERENCE.fullmatch(url)):
            ids.add(match[1])
    if len(ids) != 1:
        raise ValueError("Missing or conflicting Broadcom advisory identities")
    return cve, cna, ids.pop()


def _claim(cve, document, product, release, os_name, version, eligible):
    advisory, matrix = _MATRIX.get(document, ("Broadcom " + document, ()))
    boundary = version.get("lessThan")
    confirmed = (eligible and "lessThanOrEqual" not in version and "changes" not in version
                 and any(cve in {f"CVE-{advisory[5:9]}-{number}" for number in suffixes}
                         and (product, release, boundary) == (name, line, patch)
                         and (not required or required == os_name)
                         for suffixes, name, line, patch, required in matrix))
    extra = {"scheme": "vmware", "release": release, "platform": os_name,
             "matrix_confirmed": confirmed}
    branch = release
    fixed = boundary if confirmed else ""
    if confirmed:
        if build := _ESXI.fullmatch(fixed):
            branch += " " + build[1]
            extra["build"] = build[2]
        elif product == "vCenter Server":
            branch += " " + fixed.split()[1].rstrip("abcdefghijklmnopqrstuvwxyz")
    if os_name != "Any":
        branch += " (" + os_name + ")"
    note = ("Fixed version confirmed in the Broadcom response matrix and VMware CVE record."
            if confirmed else "Review the Broadcom response matrix for component and release requirements.")
    return dict(cve=cve, vendor="VMware", product=product, identity=product, branch=branch,
                action="update" if confirmed else "review", fixed=fixed, kb="", advisory=advisory,
                url=_BASE + document, restart=None, note=note, extra=extra)


def parse(doc):
    """Read only the VMware-issued container and never fetch embedded links."""
    cve, cna, document = _identity(doc)
    if (document == "25738" and cve in _NSX_REVISIONS and cna.get("affected") == _NSX_SCOPE
            and cna["providerMetadata"].get("dateUpdated") == _NSX_REVISIONS[cve]):
        for line, patch in _NSX_FIXES.items():
            yield dict(cve=cve, vendor="VMware", product="NSX", identity="NSX", branch=line,
                       action="update", fixed=patch, kb="", advisory="VMSA-2025-0012.1",
                       url=_BASE + document, restart=None,
                       note="Use the NSX maintenance line in the Broadcom matrix. Check 4.2.1.x separately.",
                       extra={"scheme": "vmware", "release": line, "platform": "Any",
                              "matrix_confirmed": True})
        return
    rows = []
    for item in _records(cna.get("affected")):
        raw = _label(item.get("product"))
        if item.get("vendor") != "VMware" and not (
            str(item.get("vendor")).upper() in ("NA", "N/A") and raw.startswith("VMware ")
        ):
            continue
        product = raw.removeprefix("VMware ")
        platforms = item.get("platforms", ["Any"])
        if not isinstance(platforms, list) or not 1 <= len(platforms) <= 16:
            raise ValueError("Invalid VMware platform list")
        versions = _records(item.get("versions"))
        for version in versions:
            if version.get("status") != "affected":
                continue
            value = _label(version.get("version"))
            releases = [v.strip() for v in value.split(",") if v.strip()]
            if not releases:
                raise ValueError("Missing affected VMware release")
            # A list or component-specific condition cannot be safely split
            # into independent automatic fix decisions.
            eligible = (len(releases) == 1 and (item.get("defaultStatus") == "unaffected"
                        or (document == "36947" and product == "Aria Operations"
                            and item.get("defaultStatus") == "affected"))
                        and not any(item.get(k) for k in ("modules", "programFiles", "programRoutines", "cpes"))
                        and not any(other.get("version") == value and other.get("status") != "affected"
                                    for other in versions))
            for release in releases:
                release = release.removeprefix("VMware " + product + " ")
                for platform in platforms:
                    rows.append(_claim(cve, document, product, release, _label(platform), version, eligible))
                    if len(rows) > 2000:
                        raise ValueError("Too many VMware scope combinations")
    if not rows:
        raise ValueError("No supported VMware product scope")
    yield from rows
