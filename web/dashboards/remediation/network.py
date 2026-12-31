"""Public network and virtualization publishers. No customer URLs, devices or credentials."""
import re
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from dashboards.inventory import normalize
from . import cisco, edge_vendors, juniper, vmware

NAMES = {"cisco": "Cisco", "fortinet": "Fortinet", "paloalto": "Palo Alto Networks",
         "vmware": "VMware", "juniper": "Juniper Networks"}
HOSTS = {"cisco": {"sec.cloudapps.cisco.com"},
         "fortinet": {"fortiguard.fortinet.com", "www.fortiguard.com", "fortiguard.com"},
         "paloalto": {"security.paloaltonetworks.com"},
         "vmware": {"support.broadcom.com"}, "juniper": {"supportportal.juniper.net"}}
CNA = {**edge_vendors.CNA_IDS, "vmware": "dcf2e128-44bd-42ed-91e8-88f912c1401d",
       "juniper": "8cbe9d5a-a066-4c94-8978-4b15efeae968"}
CATALOG = {"fortinet": "fortinet", "paloalto": "paloaltonetworks",
           "vmware": "vmware", "juniper": "juniper"}
CISCO = "https://www.cisco.com/.well-known/csaf/"
INDEX = CISCO + "index.txt"
CVE_API = "https://cveawg.mitre.org/api/cve/"
# Small starting set for new installations. Refresh actual upstream documents,
# never populate the database with demonstration or hardcoded patch rows.
STARTERS = (
    "cisco:2026/cisco-sa-sdwan-webauth-xr8beuuu",
    "cisco:2026/cisco-sa-ise-cert-me9bd5go",
    "fortinet:CVE-2024-21762", "fortinet:CVE-2026-24858",
    "paloalto:CVE-2024-3400", "paloalto:CVE-2026-0256",
    "vmware:CVE-2025-22224", "vmware:CVE-2025-22245",
    "juniper:CVE-2025-60006", "juniper:CVE-2025-52950",
)
ALIASES = {key: key for key in NAMES}
ALIASES.update(palo_alto_networks="paloalto", paloaltonetworks="paloalto",
               palo_alto="paloalto", juniper_networks="juniper", cisco_systems="cisco")


def parse(source, target, doc):
    if source == "cisco":
        tracking = doc["document"]["tracking"]
        if tracking["id"].lower() != target.split("/")[1]:
            raise ValueError("Unexpected Cisco advisory")
        published = tracking["current_release_date"]
        rows = cisco.parse(doc)
    else:
        meta = doc["cveMetadata"]
        author = doc["containers"]["cna"]["providerMetadata"]
        if (doc.get("dataType") != "CVE_RECORD" or not str(doc["dataVersion"]).startswith("5.")
                or meta["cveId"] != target or meta["state"] != "PUBLISHED"
                or meta["assignerOrgId"] != CNA[source] or author["orgId"] != CNA[source]):
            raise ValueError("CVE identifier, state or publisher mismatch")
        published = meta["dateUpdated"]
        if source == "vmware":
            rows = vmware.parse(doc)
        elif source == "juniper":
            rows = juniper.parse(doc)
        else:
            rows = edge_vendors.parse(source, doc)
    date = parse_datetime(published)
    if not date or timezone.is_naive(date):
        raise ValueError("Expected publisher timestamp with time zone")
    return rows, date


def matches(row, data):
    """Labels are publisher-specific. Never match on a short product substring."""
    source = row.get("source")
    return (source in NAMES and not row.get("extra", {}).get("unspecified")
            and ALIASES.get(data.get("vendor")) == source
            and row.get("vendor") == NAMES[source] and not data.get("package")
            and bool(row.get("product")) and data.get("product") == normalize(row["product"])
            and bool(row.get("branch")) and data.get("platform") == row["branch"])


def dotted(text):
    if isinstance(text, str) and re.fullmatch(r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}", text):
        return tuple(map(int, text.split(".")))


def affected(row, version):
    """Only positively enumerated versions or a bounded publisher interval."""
    if not isinstance(version, str) or not version:
        return False
    extra = row.get("extra", {})
    if row["source"] == "cisco":
        return version in extra.get("affected_versions", ())
    if row["source"] == "fortinet":
        actual, low, high = map(dotted, (version, extra.get("lower"), extra.get("upper")))
        return bool(actual and low and high and low[:2] == high[:2] and low <= actual <= high)
    if row["source"] == "paloalto":
        # Compare hotfix numbers only on the *same* maintenance build.
        target = re.fullmatch(r"([0-9]+\.[0-9]+\.[0-9]+)-h([0-9]{1,5})", row["fixed"])
        current = re.fullmatch(r"([0-9]+\.[0-9]+\.[0-9]+)(?:-h([0-9]{1,5}))?", version)
        return bool(target and current and target[1] == current[1] == extra.get("maintenance")
                    and not extra.get("alternatives") and extra.get("lower") in (current[1], version)
                    and int(current[2] or 0) < int(target[2]))
    return False


def decision(row, installed, evidence):
    """A named vendor remedy is not a generic upgrade ordering rule."""
    fixed = row["fixed"]
    if affected(row, installed):
        return "update", "The publisher lists this installed release as affected. Check prerequisites first."
    if not fixed or installed != fixed:
        return "review", "Confirm the release and servicing path. A different build may have its own fix."
    if not evidence:
        return "review", "This is a named fix. Signed installation and activation evidence is required."
    if evidence.active != fixed:
        if affected(row, evidence.active):
            return "activation", "The installed fix is present but an affected version is still running."
        return "review", "The running version does not confirm activation of this exact fix."
    if row["source"] == "vmware" and not row["extra"].get("matrix_confirmed"):
        return "review", "Confirm the build in the Broadcom response matrix."
    return "verified", "Signed observations match the named fixed release for this product and branch."
