"""Distribution-specific official source packages, never upstream binary guesses.

Inventory contract: vendor=debian, product=openssh, package=debian:openssh,
platform=bookworm, version=1:9.2p1-2+deb12u3. For Red Hat use vendor=redhat,
package=redhat:openssh, platform=cpe:/o:redhat:enterprise_linux:9 and the
complete RPM epoch:version-release. The package prefix declares official
distribution provenance. It cannot establish an installation on its own.

References: manpages.debian.org/bookworm/dpkg-dev/deb-version.7.en.html and
rpm.org/docs/6.0.x/man/rpm-version.7. Unsupported version shapes, module
streams, derivatives and unqualified package names remain unresolved.
"""

import json
import re
from datetime import datetime

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_DEB_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{1,127}")
_CODENAME = re.compile(r"[a-z][a-z0-9-]{1,47}")
_RPM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
_RHEL = re.compile(r"cpe:/[ao]:redhat:(?:enterprise_linux|rhel_eus|rhel_e4s):[0-9]{1,2}(?:\.[0-9]{1,2})?")
_DAY = re.compile(r"20[0-9]{2}-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9](?:Z|[+-][0-2][0-9]:[0-5][0-9])")
_RHSA = re.compile(r"RHSA-[0-9]{4}:[0-9]{3,10}")
_VERSION_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_~^]*")
_RPM_RUNS = re.compile(r"[~^]|[0-9]+|[A-Za-z]+")


def _cmp(a, b):
    return (a > b) - (a < b)


def _parts(version, scheme):
    """Strict ingestion subset of epoch, upstream and package revision."""
    if not isinstance(version, str) or not 1 <= len(version) <= 240:
        return None
    epoch, colon, body = version.partition(":")
    if not colon:
        epoch, body = "0", epoch
    if not re.fullmatch(r"[0-9]{1,10}", epoch) or int(epoch) > 2147483647:
        return None
    upstream, dash, revision = body.rpartition("-")
    if scheme == "debian":
        if not dash:
            upstream, revision = revision, "0"
        if not re.fullmatch(r"[0-9][A-Za-z0-9.+:~-]*", upstream):
            return None
        if not re.fullmatch(r"[A-Za-z0-9+.~]+", revision):
            return None
    elif scheme == "redhat":
        if not dash or not _VERSION_PART.fullmatch(upstream) or not _VERSION_PART.fullmatch(revision):
            return None
        if ".module" in revision or "+module" in revision:
            return None
    else:
        return None
    return int(epoch), upstream, revision


def _deb_part(a, b):
    def order(ch):
        if ch == "~":
            return -1
        if not ch or ch.isdigit():
            return 0
        return ord(ch) if ch.isalpha() else 256 + ord(ch)

    while a or b:
        while (a and not a[0].isdigit()) or (b and not b[0].isdigit()):
            result = _cmp(order(a[:1]), order(b[:1]))
            if result:
                return result
            a, b = a[1:], b[1:]
        left = re.match(r"[0-9]*", a).group()
        right = re.match(r"[0-9]*", b).group()
        result = _cmp(int(left or "0"), int(right or "0"))
        if result:
            return result
        a, b = a[len(left):], b[len(right):]
    return 0


def _rpm_part(a, b):
    # Tilde precedes end of string. Caret sorts after end and before a segment.
    # Within a segment numbers outrank letters. Separators have no rank.
    def rank(segment):
        if segment == "~":
            return 0, ""
        if segment == "^":
            return 2, ""
        if segment.isdigit():
            return 4, int(segment)
        return 3, segment

    end = (1, "")
    left = [rank(s) for s in _RPM_RUNS.findall(a)] + [end]
    right = [rank(s) for s in _RPM_RUNS.findall(b)] + [end]
    return _cmp(left, right)


def compare(claim, version):
    """Compare like releases only. matches() must establish the stream first."""
    scheme = claim.get("source")
    fixed = claim.get("fixed")
    if fixed == "0" or not fixed:
        return None
    a, b = _parts(version, scheme), _parts(fixed, scheme)
    if a is None or b is None:
        return None
    if scheme == "redhat":
        # A package built for another RHEL major is not a newer backport.
        branch = claim.get("branch", "")
        major = branch.rpartition(":")[2].split(".")[0]
        for revision in (a[2], b[2]):
            tag = re.search(r"(?:^|[.+_])el([0-9]+)(?=[._+]|$)", revision)
            if tag and (not _RHEL.fullmatch(branch) or tag[1] != major):
                return None
    comparator = _deb_part if scheme == "debian" else _rpm_part
    return _cmp(a[0], b[0]) or comparator(a[1], b[1]) or comparator(a[2], b[2])


def matches(claim, data):
    """Require a distribution source identity and exact release or CPE."""
    source = claim.get("source")
    package = claim.get("identity")
    branch = claim.get("branch")
    if not isinstance(branch, str) or not isinstance(package, str):
        return False
    if source == "debian":
        if not _DEB_NAME.fullmatch(package) or not _CODENAME.fullmatch(branch):
            return False
        vendors = {"debian"}
    elif source == "redhat":
        if not _RPM_NAME.fullmatch(package) or not _RHEL.fullmatch(branch):
            return False
        vendors = {"redhat", "red_hat"}
    else:
        return False
    return (
        data.get("vendor") in vendors
        and data.get("product") == package.casefold()
        and data.get("package") == f"{source}:{package}"
        and data.get("platform") == branch
    )


def parse_debian(doc):
    """Parse an explicitly selected source-package subset of /tracker/data/json."""
    if not isinstance(doc, dict):
        raise ValueError("Expected a Debian source package index.")
    for package, issues in doc.items():
        if not isinstance(package, str) or not _DEB_NAME.fullmatch(package) or not isinstance(issues, dict):
            raise ValueError("Invalid Debian source package.")
        for cve, issue in issues.items():
            if not isinstance(cve, str) or not _CVE.fullmatch(cve):
                continue  # Tracker also contains TEMP identifiers.
            if not isinstance(issue, dict) or not isinstance(issue.get("releases"), dict):
                raise ValueError("Invalid Debian release index.")
            for release, info in issue["releases"].items():
                if (not isinstance(release, str) or not _CODENAME.fullmatch(release)
                        or not isinstance(info, dict) or not isinstance(info.get("status"), str)):
                    raise ValueError("Invalid Debian security statement.")
                state = info["status"]
                fixed = info.get("fixed_version", "")
                # "0" is a sentinel. No one should be told to install version 0.
                # Repository versions identify today's archive, not the fix boundary.
                if state == "resolved" and fixed == "0":
                    action, fixed, note = "review", "", "Resolved without a published fix version."
                elif state == "resolved" and _parts(fixed, "debian"):
                    action, note = "update", "Debian source package. Check service activation after upgrading."
                elif state == "open" and not fixed:
                    action, fixed, note = "no_fix", "", "Open in the Debian security tracker."
                else:
                    action, fixed, note = "review", "", "No usable fixed source version for this release."
                yield {
                    "cve": cve, "vendor": "Debian", "product": package, "identity": package,
                    "branch": release, "action": action, "advisory": cve, "fixed": fixed, "kb": "",
                    "url": f"https://security-tracker.debian.org/tracker/{cve}",
                    "restart": None, "note": note, "extra": {"scheme": "debian"},
                }


def _valid_time(value):
    """An unusable date is left out. It never blocks the release statement beside it."""
    try:
        return (isinstance(value, str) and bool(_DAY.fullmatch(value))
                and bool(datetime.fromisoformat(value.replace("Z", "+00:00"))))
    except ValueError:
        return False


def parse_redhat(doc):
    """Process the CVE endpoint's exact affected_release and package_state rows."""
    cve = doc.get("name") if isinstance(doc, dict) else None
    if not isinstance(cve, str) or not _CVE.fullmatch(cve):
        raise ValueError("Invalid Red Hat CVE identifier.")
    if not any(doc.get(key) for key in ("affected_release", "package_state")):
        raise ValueError("No Red Hat release or package statement.")
    for field in ("affected_release", "package_state"):
        records = doc.get(field, [])
        if not isinstance(records, list):
            raise ValueError("Invalid Red Hat package list.")
        for row in records:
            if not isinstance(row, dict) or not isinstance(row.get("cpe"), str):
                raise ValueError("Missing Red Hat release identity.")
            branch = row["cpe"]
            if not _RHEL.fullmatch(branch):
                continue  # No generic ordering for layered products, containers or modules.
            advisory, fixed, action, extra = cve, "", "review", {"scheme": "rpm"}
            url = f"https://access.redhat.com/security/cve/{cve}"
            note = "Review Red Hat release scope and package state."
            if field == "affected_release":
                value = row.get("package")
                if not isinstance(value, str) or len(value) > 400:
                    raise ValueError("Invalid Red Hat source package.")
                parsed = value.rsplit("-", 2)
                if len(parsed) != 3 or not _RPM_NAME.fullmatch(parsed[0]):
                    continue
                package, version, revision = parsed
                errata = row.get("advisory")
                evr = f"{version}-{revision}"
                if (isinstance(errata, str) and _RHSA.fullmatch(errata)
                        and _parts(evr, "redhat")):
                    advisory, fixed, action = errata, evr, "update"
                    url = f"https://access.redhat.com/errata/{advisory}"
                    released = row.get("release_date")
                    if _valid_time(released):
                        extra["released"] = released
                    note = "Use the specified Red Hat release and source RPM. Confirm activation after upgrading."
            else:
                package = row.get("package_name")
                if not isinstance(package, str) or not _RPM_NAME.fullmatch(package):
                    continue
                state = row.get("fix_state")
                if state == "Not affected":
                    action, note = "not_affected", "Red Hat excludes this exact package and release."
                elif state in ("Will not fix", "Fix deferred", "Affected"):
                    action, note = "no_fix", f"Red Hat package status: {state}."
            yield {
                "cve": cve, "vendor": "Red Hat", "product": package, "identity": package,
                "branch": branch, "action": action, "advisory": advisory, "fixed": fixed, "kb": "",
                "url": url, "restart": None, "note": note, "extra": extra,
            }


# Scan only structural braces outside JSON strings. Validate each entire
# statement, including unselected packages. A single package can exceed 32 MiB.
_DEB_KEY = re.compile(rb'"([a-z0-9][a-z0-9+.-]{1,127})"[ \t\r\n]*:[ \t\r\n]*\{')
_ISSUE_KEY = re.compile(rb'"([A-Za-z0-9:._+-]{1,128})"[ \t\r\n]*:[ \t\r\n]*(?=\{)')
_STRUCTURE = re.compile(rb'"(?:[^"\\]++|\\.)*+"|[{}]')
_WS = re.compile(rb"[ \t\r\n]*")


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key in Debian package.")
    return obj


def _invalid_number(_value):
    raise ValueError("Invalid Debian JSON number.")


def _entry(raw, start):
    depth = 0
    for token in _STRUCTURE.finditer(raw, start):
        if token.end() - start > 1024 * 1024:
            raise ValueError("Oversize Debian statement.")
        mark = raw[token.start()]
        if mark == 123:  # {
            depth += 1
        elif mark == 125:  # }
            depth -= 1
            if not depth:
                break
    else:
        raise ValueError("Truncated Debian source package.")
    try:
        issue = json.loads(
            raw[start:token.end()].decode("utf8"),
            object_pairs_hook=_unique, parse_constant=_invalid_number,
        )
    except (RecursionError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Malformed Debian source package.") from exc
    return issue, _WS.match(raw, token.end()).end()


def select_debian(raw, packages, cves=None):
    """Validate a complete tracker snapshot, retaining only requested packages."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > 150 * 1024 * 1024:
        raise ValueError("Invalid Debian snapshot size.")
    wanted = set(packages)
    if not wanted or not all(isinstance(p, str) and _DEB_NAME.fullmatch(p) for p in wanted):
        raise ValueError("Specify exact Debian source packages.")
    selected_cves = set(cves) if cves is not None else None
    seen, selected = set(), {}
    pos = _WS.match(raw).end()
    if raw[pos:pos + 1] != b"{":
        raise ValueError("Missing Debian tracker index.")
    while True:
        pos = _WS.match(raw, pos + 1).end()
        match = _DEB_KEY.match(raw, pos)
        if not match:
            raise ValueError("Malformed Debian source index.")
        package = match[1].decode("ascii")
        if package in seen:
            raise ValueError("Repeated Debian source package.")
        seen.add(package)
        scoped, issue_ids = {}, set()
        pos = _WS.match(raw, match.end()).end()
        if raw[pos:pos + 1] != b"}":
            while True:
                issue_key = _ISSUE_KEY.match(raw, pos)
                if not issue_key or issue_key[1] in issue_ids:
                    raise ValueError("Invalid or repeated Debian issue identifier.")
                issue_ids.add(issue_key[1])
                issue, pos = _entry(raw, issue_key.end())
                if package in wanted:
                    cve = issue_key[1].decode("ascii")
                    if _CVE.fullmatch(cve) and (selected_cves is None or cve in selected_cves):
                        if not issue.get("releases") or not isinstance(issue["releases"], dict):
                            raise ValueError("Incomplete Debian CVE record.")
                        scoped[cve] = issue
                if raw[pos:pos + 1] == b"}":
                    break
                if raw[pos:pos + 1] != b",":
                    raise ValueError("Incomplete Debian CVE list.")
                pos = _WS.match(raw, pos + 1).end()
        if package in wanted:
            if not scoped:
                raise ValueError("Empty Debian source scope.")
            selected[package] = scoped
        pos = _WS.match(raw, pos + 1).end()
        mark = raw[pos:pos + 1]
        if mark == b"}" and _WS.match(raw, pos + 1).end() == len(raw):
            break
        if mark != b",":
            raise ValueError("Incomplete Debian security snapshot.")
    if wanted != set(selected):
        raise ValueError("Requested source missing from Debian snapshot.")
    return selected
