"""Refresh docs/routes.md with the application environment set up.

From web/, run python manage.py shell -c "exec(open('../tools/handbook_routes.py').read())".
"""
import re
from collections import defaultdict
from pathlib import Path

from django.urls import URLPattern, get_resolver


def walk(patterns, prefix="", namespace=""):
    for node in patterns:
        path = prefix + str(node.pattern)
        if isinstance(node, URLPattern):
            yield path, namespace + (node.name or ""), node.callback.__module__
        else:
            ns = namespace + (node.namespace + ":" if node.namespace else "")
            yield from walk(node.url_patterns, path, ns)


def readable(pattern):
    path = re.sub(r"\(\?P<(\w+)>[^)]*\)", r"{\1}", pattern)
    path = re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", path)
    return "/" + path.replace("^", "").removesuffix("$").replace("|", r"\|")


groups = {
    "Console": ("research", "Public pages, analytics, project selection and analyst tools"),
    "Workspace": ("workspace", "Accounts, organizations and project pages"),
    "Settings": ("workspace", "Profile, session, MFA, audit and recovery"),
    "Integrations": ("api", "Legacy and v2 API, schema and interactive reference"),
    "Administration": ("operations", "Operator pages and Django administration"),
    "Background requests": ("workspace", "Calls used by dashboard widgets"),
}
sections = defaultdict(list)
for pattern, name, module in walk(get_resolver().url_patterns):
    group = {
        "org": "Workspace", "onboarding": "Workspace", "login": "Workspace",
        "signup": "Workspace", "settings": "Settings", "api": "Integrations",
        "admin": "Administration", "ajax": "Background requests",
    }.get(pattern.split("/")[0], "Console")
    sections[group].append((readable(pattern), name, module))

total = sum(map(len, sections.values()))
lines = [
    "# Page and route directory", "", "[Handbook](README.md)", "",
    f"Search these {total} registered patterns by path, Django route name or source module. "
    "Braces mark a value supplied by the app. For example, open a real CVE from the catalog "
    "to replace `{cve_id}`. Preserve the trailing slash where shown. Query tabs share a path.", "",
    "Registration alone does not grant access or identify an allowed HTTP method. "
    "Some entries are internal form actions, framework fallbacks or redirects. "
    "Signup remains disabled. Use the interface for changes and the "
    "[API guide](api.md) for integrations. Keep one-time links private.", "",
    "| Section | Patterns | Guide |", "| --- | ---: | --- |",
]
for group, (page, label) in groups.items():
    anchor = group.lower().replace(" ", "-")
    lines.append(f"| [{group}](#{anchor}) | {len(sections[group])} | [{label}]({page}.md) |")
for group, rows in ((group, sections[group]) for group in groups):
    lines += ["", f"## {group}", "", "| Path | Route name | Handler module |", "| --- | --- | --- |"]
    for path, name, module in sorted(rows):
        label = f"`{name}`" if name else "Unnamed"
        lines.append(f"| `{path}` | {label} | `{module}` |")

Path("../docs/routes.md").write_bytes(("\n".join(lines) + "\n").encode())
