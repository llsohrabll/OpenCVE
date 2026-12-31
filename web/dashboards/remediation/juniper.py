"""Juniper CNA advisories. Do not rank Junos service releases as SemVer."""
import re

REFERENCE = re.compile(r"https://supportportal\.juniper\.net/(JSA[0-9]{4,10})")
RELEASE = re.compile(r"([0-9]{1,3}\.[0-9]{1,3})(?:R[0-9]+(?:-S[0-9]+)?(?:-EVO)?|\.[0-9]+(?:-[0-9]+)?)")
PRODUCTS = {"Junos OS", "Junos OS Evolved", "Junos Space", "Junos Space Security Director",
            "Juniper Security Director"}


def parse(doc):
    """Use explicit corrections corroborated by the affected version statement.

    An advisory covering multiple products needs a separate product-to-solution
    mapping. Do not attribute one product's fixed build to a different one.
    """
    cna = doc["containers"]["cna"]
    cve = doc["cveMetadata"]["cveId"]
    ids = {m[1] for ref in cna.get("references", [])
           if (m := REFERENCE.fullmatch(ref.get("url", "")))}
    if len(ids) != 1 or len(cna["affected"]) != 1:
        return
    advisory = ids.pop()
    entry = cna["affected"][0]
    product = entry.get("product")
    if product not in PRODUCTS or entry.get("vendor") != "Juniper Networks":
        return
    fixes = set()
    for solution in cna.get("solutions", []):
        if solution.get("lang") not in {"en", "eng"}:
            continue
        text = " ".join(solution["value"].split())
        statement = re.fullmatch(
            r"The following software releases have been updated to resolve this (?:specific )?issue: "
            + re.escape(product) + r"(?: Software Bundle Update)?[ :]+"
            r"([0-9A-Za-z., -]+?),? and all subsequent releases\.?", text)
        if statement:
            fixes.update(v.strip() for v in statement[1].rstrip(",").split(",")
                         if RELEASE.fullmatch(v.strip()))
    for version in entry["versions"]:
        if version.get("status") != "affected":
            continue
        lower = version["version"]
        target = version.get("lessThan", "")
        if not target and product == "Juniper Security Director" and RELEASE.fullmatch(lower):
            bundles = [v for v in fixes if v.startswith(lower + "-")]
            if len(bundles) == 1:
                target = bundles[0]
        release = RELEASE.fullmatch(target)
        if not release:
            continue
        branch = release[1]
        if lower not in ("0", branch) and not lower.startswith((branch + ".", branch + "R")):
            continue
        confirmed = (target in fixes and not version.get("changes")
                     and not version.get("lessThanOrEqual")
                     and target.endswith("-EVO") == (product == "Junos OS Evolved"))
        yield dict(cve=cve, vendor="Juniper Networks", product=product, identity=product,
                   advisory=advisory, url=f"https://supportportal.juniper.net/{advisory}",
                   branch=branch, action="update" if confirmed else "review",
                   fixed=target if confirmed else "", restart=None,
                   note="Check hardware and configuration prerequisites in the Juniper bulletin.",
                   extra={"scheme": "juniper", "lower": lower})
