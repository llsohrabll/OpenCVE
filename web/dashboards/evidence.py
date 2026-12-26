"""Conservative version comparisons for exact catalog products only."""
import re

from dashboards.inventory import normalize

RESULTS = {"confirmed":"Confirmed", "review":"Needs review", "unaffected":"Unaffected", "unknown":"Unknown"}


def numeric(version):
    if not isinstance(version,str) or not re.fullmatch(r"[0-9]{1,14}(?:\.[0-9]{1,14}){0,7}",version):
        return None
    parts = tuple(map(int,version.split(".")))
    return parts + (0,)*(8-len(parts))


def within(version, target, limits):
    if target not in ("*", "", "-") and version.casefold()!=target.casefold():
        if numeric(version) is None or numeric(target) is None:
            return None
        if numeric(version)!=numeric(target):
            return False
    if target=="-" or (not limits and target in ("","*")):
        return None
    result = True
    for op,bound in limits.items():
        a,b = numeric(version),numeric(bound)
        if a is None or b is None:
            return None
        result &= {">":a>b,">=":a>=b,"<":a<b,"<=":a<=b}[op]
    return result


def nvd_ranges(configs, data):
    for config in configs:
        for node in config.get("nodes",[]):
            for entry in node.get("cpeMatch",[]):
                if entry.get("vulnerable") is not True:
                    continue
                parts=entry["criteria"].split(":")
                if len(parts)!=13 or parts[3:5]!=[data["vendor"],data["product"]]:
                    continue
                bounds={op:entry[key] for op,key in ((">=","versionStartIncluding"),(">","versionStartExcluding"),
                        ("<","versionEndExcluding"),("<=","versionEndIncluding")) if key in entry}
                complex_rule = (config.get("operator")=="AND" or node.get("operator")=="AND"
                                or config.get("negate") or node.get("negate") or node.get("children")
                                or any(s!="*" for s in parts[6:]))
                hit = within(data["version"],parts[5],bounds)
                label = "NVD · "+entry["criteria"]+" "+" ".join(op+v for op,v in bounds.items())
                if complex_rule:
                    yield "review",label+" · additional configuration conditions"
                elif hit is None:
                    yield "review",label+" · version cannot be ordered"
                else:
                    yield "confirmed" if hit else "unaffected",label


def cna_ranges(cna,data):
    for item in cna.get("affected",[]):
        if normalize(item.get("vendor",""))!=data["vendor"] or normalize(item.get("product",""))!=data["product"]:
            continue
        for rule in item.get("versions",[]):
            version=rule.get("version","*")
            bounds={}
            for key,op in (("lessThan","<"),("lessThanOrEqual","<=")):
                if key in rule:
                    bounds[op]=rule[key]
            if bounds and version!="*":
                bounds[">="]=version
            hit=within(data["version"],"*" if bounds else version,bounds)
            text="CNA · "+rule.get("status","unknown")+" "+(" ".join(k+v for k,v in bounds.items()) or version)
            if (rule.get("changes") or item.get("platforms") or item.get("modules")
                    or item.get("programFiles") or item.get("programRoutines")
                    or rule.get("versionType") not in (None,"semver","custom") or hit is None):
                yield "review",text+" · verify advisory conditions"
            elif hit:
                yield {"affected":"confirmed","unaffected":"unaffected"}.get(rule.get("status"),"review"),text
            elif rule.get("status")=="affected" and item.get("defaultStatus")=="unaffected":
                yield "unaffected",text+" · outside range, default unaffected"


def evaluate(data,nvd,cna):
    facts=list(nvd_ranges(nvd,data))+list(cna_ranges(cna,data))
    states={status for status,_ in facts}
    reasons=[]
    if not facts:
        result="unknown"
        reasons.append("Exact catalog product only. No applicable version evidence.")
    elif "review" in states or ("confirmed" in states and any(
            s=="unaffected" and t.startswith("CNA · unaffected") for s,t in facts)):
        result="review"
    elif "confirmed" in states:
        result="confirmed"
    else:
        result="unaffected"
    packaged = (data.get("build") or data.get("advisory") or
                re.search(r"debian|ubuntu|red ?hat|rhel|suse|alpine|centos|rocky|fedora|amazon linux|pkg:(deb|rpm|apk)/",
                          data.get("platform","")+" "+data.get("package",""),re.I))
    if packaged:
        reasons.append("Check the distribution or vendor advisory for build-specific fixes and backports.")
        result="review" if facts or data.get("advisory") else "unknown"
    facts.sort(key=lambda f:(f[0]!=result, f[0]))
    reasons.extend(text[:450] for _,text in facts[:6])
    if len(facts)>6:
        reasons.append(f"{len(facts)-6} more ranges assessed. See the full source record.")
    return {"result":result,"lines":reasons,"version":data["version"]}
