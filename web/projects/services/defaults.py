"""Starter subscriptions use the exact catalog IDs stored in CVE vendor lists."""
from copy import deepcopy

from django.db import transaction

from cves.constants import PRODUCT_SEPARATOR
from organizations.models import Organization
from projects.models import Project


DEFAULT_VENDORS = (
    "adobe", "amazon", "apache", "apple", "atlassian", "broadcom", "canonical",
    "checkpoint", "cisco", "citrix", "debian", "dell", "f5", "fortinet", "github",
    "gitlab", "google", "hpe", "ibm", "ivanti", "juniper", "linux", "microsoft",
    "mozilla", "oracle", "paloaltonetworks", "redhat", "sap", "sonicwall",
    "sophos", "veeam", "vmware",
)

# A product subscription matches a vendor/product pair. Some feeds use different
# IDs for the same software, including React, PHP, IIS, and Node.js.
DEFAULT_PRODUCTS = {
    "apache": ("http_server", "log4j", "struts", "tomcat"),
    "atlassian": ("confluence_data_center", "confluence_server", "jira", "jira_data_center"),
    "canonical": ("ubuntu_linux",),
    "cisco": ("adaptive_security_appliance_software", "ios_xe", "secure_firewall_threat_defense"),
    "citrix": ("netscaler_adc", "netscaler_gateway"),
    "containerd": ("containerd",),
    "debian": ("debian_linux",),
    "django_project": ("django",),
    "djangoproject": ("django",),
    "docker": ("desktop", "docker", "docker_engine"),
    "elastic": ("elasticsearch",),
    "f5": ("big-ip", "nginx"),
    "facebook": (
        "react", "react-server-dom-parcel", "react-server-dom-turbopack",
        "react-server-dom-webpack",
    ),
    "fortinet": ("fortimanager", "fortios", "fortiproxy"),
    "github": ("enterprise_server",),
    "gitlab": ("gitlab",),
    "grafana": ("grafana",),
    "hashicorp": ("vault",),
    "ivanti": ("connect_secure",),
    "jenkins": ("jenkins",),
    "jenkins_project": ("jenkins",),
    "keycloak": ("keycloak",),
    "kubernetes": ("kubernetes",),
    "linux": ("linux_kernel",),
    "linuxfoundation": ("containerd",),
    "microsoft": (
        ".net", "asp.net_core", "exchange_server", "exchange_server_2019",
        "iis", "internet_information_server", "internet_information_services",
        "sharepoint_server", "sql_server", "windows", "windows_10", "windows_11",
        "windows_server_2016", "windows_server_2019", "windows_server_2022",
        "windows_server_2025",
    ),
    "mongodb": ("mongodb",),
    "mysql": ("mysql",),
    "nginx": ("nginx",),
    "nodejs": ("node.js", "nodejs"),
    "openbsd": ("openssh",),
    "openssh": ("openssh",),
    "openssl": ("openssl",),
    "oracle": ("java_se", "mysql", "openjdk"),
    "palo_alto_networks": ("pan-os",),
    "paloaltonetworks": ("pan-os",),
    "php": ("php",),
    "php_group": ("php",),
    "postgresql": ("postgresql",),
    "python": ("python",),
    "react": ("react",),
    "redhat": ("enterprise_linux", "keycloak"),
    "redis": ("redis",),
    "spring": ("spring_boot", "spring_framework"),
    "veeam": ("backup_and_replication",),
    "vercel": ("next.js",),
    "vmware": ("esxi", "spring_boot", "spring_framework", "vcenter_server"),
    "wordpress": ("wordpress",),
    "zabbix": ("zabbix",),
}

DEFAULT_PROJECTS = {
    "Vendors": {
        "description": "All products from major vendors including Microsoft, Linux, Cisco and Fortinet.",
        "subscriptions": {"vendors": list(DEFAULT_VENDORS), "products": []},
    },
    "Products": {
        "description": "Selected software including IIS, React, PHP, Linux kernel, OpenSSL and Kubernetes.",
        "subscriptions": {
            "vendors": [],
            "products": [
                f"{vendor}{PRODUCT_SEPARATOR}{product}"
                for vendor, products in DEFAULT_PRODUCTS.items()
                for product in products
            ],
        },
    },
}


def missing_default_projects(existing_names):
    taken = {name.casefold() for name in existing_names}
    return [name for name in DEFAULT_PROJECTS if name.casefold() not in taken]


@transaction.atomic
def create_default_projects(organization):
    """Add missing projects once. Existing subscriptions and alert rules belong to users."""
    Organization.objects.select_for_update().get(pk=organization.pk)
    names = organization.projects.values_list("name", flat=True)
    created = []
    for name in missing_default_projects(names):
        project, added = Project.objects.get_or_create(
            organization=organization, name=name, defaults=deepcopy(DEFAULT_PROJECTS[name])
        )
        if added:
            created.append(project)
    return created
