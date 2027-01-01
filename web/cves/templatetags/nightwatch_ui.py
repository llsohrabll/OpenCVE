"""Presentation helpers. Use only database fields already fetched by OpenCVE."""
from collections import defaultdict
from django import template
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from cves.constants import PRODUCT_SEPARATOR
from dashboards.ai.stable_fa import CHANNELS as NAMES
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


# Neutral outlines drawn for Nightwatch on a 24-unit grid. No provider artwork or remote file is used.
# The full name always follows the symbol, so a missing or unknown symbol never hides a destination.
SYMBOLS = {
    "smtp": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3.5 7 8.5 6.5L20.5 7"/>',
    "telegram": '<path d="M21 3.5 2.8 10.6l6.4 2.5L21 3.5Z"/><path d="m21 3.5-4.2 16-7.6-6.4v6.4l3-3.9"/>',
    "bale": '<path d="M12 4c5 0 9 3.3 9 7.5S17 19 12 19c-1 0-2-.1-2.9-.4L4 21l1.3-4.2C3.9 15.4 3 13.6 3 11.5 3 7.3 7 4 12 4Z"/><path d="m8.5 11.5 2.5 2.5 4.5-4.5"/>',
    "element": '<path d="M8 3H4v18h4M16 3h4v18h-4"/><path d="M8.5 15v-4.5M12 15v-3.5a1.8 1.8 0 0 0-3.5 0M15.5 15v-3.5a1.8 1.8 0 0 0-3.5 0"/>',
}
FALLBACK = '<path d="M4 5h16v11H9l-5 4V5Z"/>'


@register.filter
def at(values, index):
    """The heading of a report column."""
    return values[index] if index < len(values) else ""


@register.simple_tag
def channel(provider, text=""):
    """A decorative symbol followed by the visible provider name."""
    name = NAMES.get(provider) or str(provider or "Message").capitalize()
    return format_html('<span data-channel="{}">'
                       '<svg aria-hidden="true" focusable="false" width="16" height="16" viewBox="0 0 24 24" fill="none" '
                       'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" '
                       'style="vertical-align:-.2em;margin-inline-end:.4em">{}</svg><span>{}</span></span>', provider, mark_safe(SYMBOLS.get(provider, FALLBACK)), text or name)
