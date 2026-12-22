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
