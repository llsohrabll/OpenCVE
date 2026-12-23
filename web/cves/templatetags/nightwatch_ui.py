"""Presentation helpers. Use only database fields already fetched by OpenCVE."""
from collections import defaultdict
from django import template
from cves.constants import PRODUCT_SEPARATOR
from dashboards.public_overview import rating, name_for

register = template.Library()

@register.simple_tag
def nw_rating(cve):
    level, value, version = rating(*(metric.get("score") if metric else None for metric
                                   in (cve.cvssV3_1, cve.cvssV4_0, cve.cvssV3_0)))
    return {"level": level, "value": value, "version": version,
            "tab": "cvss" + version.replace(".", "")}

def product_text(key):
    acronyms = {"ios":"iOS", "ios_xe":"IOS XE", "fortios":"FortiOS", "linux_kernel":"Linux kernel"}
    if key in acronyms:
        return acronyms[key]
    return " ".join(word.upper() if (word in {"iis","vpn","ios","xe","sql","nt","ipc","macosx"} or
        (len(word)==4 and word[:2].isdigit() and word[2]=="h" and word[3].isdigit()))
        else word[:1].upper() + word[1:] for word in key.split("_"))

VENDOR_LABELS = {
    "checkpoint": "Check Point", "django_project": "Django Project", "djangoproject": "Django",
    "github": "GitHub", "gitlab": "GitLab", "hashicorp": "HashiCorp",
    "linuxfoundation": "Linux Foundation", "mongodb": "MongoDB", "mysql": "MySQL",
    "nginx": "NGINX", "nodejs": "Node.js", "openbsd": "OpenBSD", "openssh": "OpenSSH",
    "openssl": "OpenSSL", "php": "PHP", "php_group": "PHP Group", "postgresql": "PostgreSQL",
    "sonicwall": "SonicWall", "wordpress": "WordPress",
}
PRODUCT_LABELS = {
    ".net": ".NET", "asp.net_core": "ASP.NET Core", "big-ip": "BIG-IP", "esxi": "ESXi",
    "fortimanager": "FortiManager", "fortiproxy": "FortiProxy", "http_server": "HTTP Server",
    "internet_information_services": "Internet Information Services (IIS)",
    "java_se": "Java SE", "log4j": "Log4j", "netscaler_adc": "NetScaler ADC",
    "netscaler_gateway": "NetScaler Gateway", "next.js": "Next.js", "node.js": "Node.js",
    "openjdk": "OpenJDK", "pan-os": "PAN-OS", "sharepoint_server": "SharePoint Server",
    "vcenter_server": "vCenter Server",
}


@register.filter
def subscription_label(key):
    vendor, _, product = key.partition(PRODUCT_SEPARATOR)
    vendor_label = VENDOR_LABELS.get(vendor) or name_for(vendor)
    if not product or vendor == product:
        return vendor_label
    product_label = PRODUCT_LABELS.get(product) or VENDOR_LABELS.get(product) or product_text(product)
    return f"{product_label} ({vendor_label})"


@register.simple_tag
def nw_products(cve):
    products = defaultdict(set)
    for entry in cve.vendors or []:
        vendor, _, product = entry.partition(PRODUCT_SEPARATOR)
        if vendor:
            products[vendor].add(product)
    groups = []
    for vendor, items in sorted(products.items()):
        entries = [(p, product_text(p)) for p in sorted(items) if p]
        groups.append({"key": vendor, "name": name_for(vendor), "entries": entries,
                       "more": max(len(entries)-2, 0)})
    return groups
