"""Public catalog groups. Product matches always take precedence over mentions."""
import re
from typing import NamedTuple


class Ecosystem(NamedTuple):
    name: str
    examples: str
    product: str
    mention: str


ECOSYSTEMS = {
    "windows": Ecosystem("Windows", "Windows Server, desktops, IIS and Exchange", "winproduct", "wintext"),
    "linux": Ecosystem("Linux", "Kernel, Ubuntu, Debian, RHEL and other distributions", "linuxproduct", "linuxtext"),
    "web": Ecosystem("Web", "Web servers, frameworks, CMS and JavaScript packages", "webproduct", "webtext"),
    "services": Ecosystem("Services", "Databases, identity, email, DNS and remote access", "servicesproduct", "servicestext"),
    "network": Ecosystem("Network & VPN", "Firewalls, routers, gateways and VPN software", "networkproduct", "networktext"),
    "cloud": Ecosystem("Cloud & containers", "Cloud platforms, containers and orchestration", "cloudproduct", "cloudtext"),
}
EXTRA = {
    "identity": ("Identity", "Directory services, SSO and authentication", r"keycloak|active directory|entra id|okta|openldap|auth0|adfs|saml|oauth"),
    "databases": ("Databases", "SQL, document databases and caches", r"postgresql|mysql|redis|mariadb|mongodb|sql server|oracle database|sqlite|elasticsearch"),
    "virtualization": ("Virtualization", "Hypervisors and virtual machines", r"esxi|vsphere|vcenter|hyper v|virtualbox|qemu|kvm|proxmox|xen"),
    "appliances": ("Security appliances", "Gateways, firewalls and security consoles", r"fortigate|fortios|sonicwall|sonicos|pan ?os|globalprotect|netscaler|adaptive security appliance|big ip"),
    "devops": ("DevOps", "Repositories, automation and build pipelines", r"gitlab|github actions|jenkins|bitbucket|ansible|terraform|argo cd|azure devops"),
    "collaboration": ("Collaboration", "Messaging, meetings and shared content", r"teams|sharepoint|confluence|jira|zoom|slack|mattermost|nextcloud"),
    "backup": ("Backup", "Recovery software and backup agents", r"veeam|commvault|netbackup|backup exec|acronis|bacula|restic|borgbackup"),
    "mobile": ("Mobile", "Mobile operating systems and device management", r"android|ipados|iphone os|apple ios|mobileiron|intune|lineageos"),
    "ai": ("AI tooling", "Model servers, machine learning and orchestration", r"pytorch|tensorflow|langchain|ollama|vllm|hugging ?face|transformers|gradio|open webui|mlflow"),
}
for key, (name, examples, _) in EXTRA.items():
    ECOSYSTEMS[key] = Ecosystem(name, examples, key+"product", key+"text")
_EXTRA = re.compile(r"(?<![a-z0-9])(?:"+"|".join(f"(?P<{k}>{v[2]})" for k,v in EXTRA.items())+r")(?![a-z0-9])")
GROUPS = {key: f"{eco.name} ecosystem" for key, eco in ECOSYSTEMS.items()}
for key, eco in ECOSYSTEMS.items():
    GROUPS[eco.product] = f"{eco.name} products"
    GROUPS[eco.mention] = f"{eco.name} mentions only"
GROUPS.update(winserver="Windows Server", win11="Windows 11", win10="Windows 10",
              winother="Other Windows products")

# Fixed rules, never built from a search term. Match full words in titles and
# descriptions. Avoid generic terms such as "service", "server" and "network".
_TERMS = {
    "windows": (
        r"windows(?:[0-9]+|server)?|win(?:32|64|10|11|server|rt|logon|http|rm|sock|nt|load|pe)"
        r"|iis|internet information (?:services|server)|exchange server|active directory"
    ),
    "linux": (
        r"linux|ubuntu|debian|rhel|centos|fedora|opensuse|suse|rocky linux|almalinux"
        r"|alpine linux|arch linux|gentoo|kubuntu|linuxmint"
    ),
    "web": (
        r"nginx|apache http (?:server|daemon)|httpd|tomcat|iis|internet information (?:services|server)"
        r"|wordpress|drupal|joomla|magento|woocommerce|php|laravel|symfony|django|flask|fastapi"
        r"|node\.?js|react\.?js|react server dom|next\.?js|nuxt\.?js|vue\.?js|angular"
        r"|jquery|express\.?js|asp\.net|spring (?:boot|framework|mvc)|ruby on rails|struts"
        r"|web (?:application|server|browser|framework)|websocket|apache httpd|webpack|vite|rails"
    ),
    "services": (
        r"mysql|mariadb|postgresql|postgres|mongodb|redis|elasticsearch|sql server|oracle database"
        r"|memcached|cassandra|rabbitmq|kafka|openssh|ssh|remote desktop|rdp|samba|smb|ldap"
        r"|keycloak|active directory|exchange server|postfix|dovecot|sendmail|exim|dnsmasq"
        r"|bind 9|dns server|smtp|imap|pop3|openldap|kerberos|mail server"
    ),
    "network": (
        r"fortios|fortigate|fortiproxy|fortimanager|pan ?os|globalprotect|sonicwall|sonicos|big ip"
        r"|netscaler|junos|ios xe|ios xr|nx os|openwrt|pfsense|opnsense|openvpn|wireguard"
        r"|vpn|firewall|router|anyconnect|connect secure|adaptive security appliance"
    ),
    "cloud": (
        r"kubernetes|k8s|docker|containerd|runc|podman|openshift|helm chart|rancher"
        r"|openstack|terraform|aws|amazon web services|azure|google cloud|gcp|eks|aks|gke"
        r"|cloudformation|cloud run|cloud functions|kubelet|kube proxy|cri o"
    ),
}
_PATTERN = re.compile(
    r"(?<![a-z0-9])(?:" + "|".join(f"(?P<{k}>{v})" for k, v in _TERMS.items()) + r")(?![a-z0-9])"
)
_SEPARATORS = str.maketrans({"_": " ", "-": " "})
_FAMILIES = {
    "winserver": re.compile(r"(?:windows|win) *server"),
    "win10": re.compile(r"(?:windows|win) *10(?!\d)"),
    "win11": re.compile(r"(?:windows|win) *11(?!\d)"),
}
# Some terms apply to several technology groups.
_SHARED = {
    "iis": "web", "internet information services": "web", "internet information server": "web",
    "exchange server": "services", "active directory": "services",
}
_PRODUCT_NAMES = {
    "react": "web", "vue": "web", "next.js": "web", "http server": "web",
    "rails": "web", "express": "web", "bind": "services", "bind9": "services",
    "helm": "cloud", "istio": "cloud", "traefik": "web",
}
_WEB_VENDORS = frozenset(("wordpress", "wordpress-extensions", "drupal", "joomla"))
_REACT = re.compile(r"\bReact\b")


def _groups(text):
    groups = {match.lastgroup for match in _EXTRA.finditer(text)}
    for match in _PATTERN.finditer(text):
        groups.add(match.lastgroup)
        if extra := _SHARED.get(match[0]):
            groups.add(extra)
    return groups


def classify(pairs, title, description, rules=()):
    """Return unique group and evidence keys for one CVE, across all vendors."""
    products, families = set(), set()
    for vendor, product in pairs:
        name = product.casefold().translate(_SEPARATORS)
        hits = _groups(name)
        if vendor == "apple" and name == "ios":
            hits.add("mobile")
        hits.update(k for v,p,k in rules if v == vendor and p == product)
        if vendor in _WEB_VENDORS:
            hits.add("web")
        if vendor == "cisco" and name in ("ios", "asa", "nx os"):
            hits.add("network")
        if vendor == "microsoft" and name in ("sharepoint server", "remote desktop services"):
            hits.add("windows")
        if group := _PRODUCT_NAMES.get(name):
            hits.add(group)
        if "windows" in hits:
            families.update(key for key, pattern in _FAMILIES.items() if pattern.search(name))
        products.update(hits)

    text = (title or "") + "\n" + (description or "")
    mentioned = _groups(text.casefold().translate(_SEPARATORS))
    if "React" in text and _REACT.search(text):
        mentioned.add("web")
    result = products | mentioned
    result.update(ECOSYSTEMS[key].product for key in products)
    result.update(ECOSYSTEMS[key].mention for key in mentioned - products)
    if "windows" in products:
        result.update(families or {"winother"})
    return frozenset(result)
