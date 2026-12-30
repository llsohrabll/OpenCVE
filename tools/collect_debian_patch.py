#!/usr/bin/python3 -I
"""Collect one unsigned, local Debian process observation for offline review.

On Debian 12+ with python3-apt and current local package lists, run
/usr/bin/python3 -I tools/collect_debian_patch.py --template asset.json
    --package openssh-server --pid 1234
Verify the template belongs to this machine and choose the native service PID.
Review stdout before signing it separately. No network or package updates.

Trusts the local OS, dpkg database and APT trust configuration. A trusted
Debian index must list the installed version. This is not remote attestation
or proof of install history. A dpkg checksum is a local consistency check.
Activation covers just this executable, never libraries, scripts or other PIDs.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
from uuid import UUID

NAME = r"[a-z0-9][a-z0-9+.-]{1,127}"
FIELDS = {"schema", "organization", "project", "asset", "snapshot", "key_id",
          "sequence", "installed", "active", "collected", "kbs", "mapping"}


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate template field")
    return result


def read_template(path):
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Template exceeds 64 KiB")
    return json.loads(raw.decode("utf-16" if raw.startswith(b"\xff\xfe") else "utf-8-sig"),
                      object_pairs_hook=unique)


def scope(body):
    if (not isinstance(body, dict) or set(body) != FIELDS
            or type(body["schema"]) is not int or body["schema"] != 1
            or type(body["sequence"]) is not int or not 1 <= body["sequence"] < 2**63
            or any(body[k] != "" for k in ("installed", "active", "collected"))
            or body["kbs"] != []):
        raise ValueError("Expected an unfilled schema 1 template")
    for field in ("organization", "project", "asset"):
        if str(UUID(str(body[field]))) != body[field]:
            raise ValueError("Invalid asset scope")
    for field in ("key_id", "snapshot"):
        if not isinstance(body[field], str) or not re.fullmatch("[a-f0-9]{64}", body[field]):
            raise ValueError("Invalid key or inventory revision")
    release = platform.freedesktop_os_release()
    codename = release.get("VERSION_CODENAME", "")
    mapping = body["mapping"]
    source = mapping.get("product") if isinstance(mapping, dict) else None
    if (release.get("ID") != "debian" or not re.fullmatch("[a-z][a-z0-9-]{1,47}", codename)
            or not isinstance(source, str) or not re.fullmatch(NAME, source)
            or mapping != dict(vendor="debian", product=source, package="debian:" + source,
                               platform=codename)):
        raise ValueError("Expected the exact Debian source package and local release codename")
    return source, codename


def query(*args):
    return subprocess.run(
        ["/usr/bin/dpkg-query", *args], env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True, text=True,
    ).stdout.rstrip("\n")


def package_versions(package, source):
    fmt = (r"${Package}\t${db:Status-Status}\t${db:Status-Eflag}\t${source:Package}"
           r"\t${Version}\t${source:Version}\t${Architecture}")
    name, status, flag, src, binary, version, arch = query(
        "--show", "--showformat=" + fmt, "--", package
    ).split("\t")
    if (name != package or status != "installed" or flag != "ok" or src != source
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", arch)
            or any(not re.fullmatch(r"[0-9][A-Za-z0-9.+:~-]{0,239}", v)
                   for v in (binary, version))):
        raise ValueError("Installed binary and inventory source do not match")
    return binary, version, arch


def check_index(package, source, codename, versions):
    import apt  # Debian's system python3-apt, local cache only

    binary, version, arch = versions
    cache = apt.Cache(memonly=True)
    installed = cache[package].installed
    if (not installed or installed.version != binary or installed.architecture != arch
            or installed.source_name != source or installed.source_version != version
            or not any(origin.trusted and origin.origin == "Debian"
                       and getattr(origin, "codename", None) in
                       {codename, codename + "-security", codename + "-updates"}
                       for origin in installed.origins)):
        raise ValueError("Installed version missing from trusted local Debian release indexes")


def identity(info):
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size


def process(pid):
    proc = Path("/proc") / str(pid)
    if (not os.path.samefile(proc / "root", "/")
            or not os.path.samefile(proc / "ns/mnt", "/proc/self/ns/mnt")):
        raise ValueError("Process is outside this host filesystem")
    # Field 2 (comm) may contain whitespace and closing parentheses.
    fields = (proc / "stat").read_bytes().rpartition(b") ")[2].split()
    if len(fields) < 20 or not fields[19].isdigit():
        raise ValueError("Cannot establish process start time")
    target = os.readlink(proc / "exe")
    path = target.removesuffix(" (deleted)")
    if not re.fullmatch(r"/[A-Za-z0-9._+/-]+", path):
        raise ValueError("Unsupported executable path")
    return fields[19], path, target != path, identity((proc / "exe").stat())


def matches_file(package, arch, state):
    _, path, deleted, running = state
    owner = query("--search", "--", path)
    if owner not in {f"{package}: {path}", f"{package}:{arch}: {path}"}:
        raise ValueError("Executable is not uniquely owned by the requested binary package")
    if deleted:
        return False
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode) or identity(info) != running:
        return False
    try:
        sums = query("--control-show", package, "md5sums")
    except subprocess.CalledProcessError:
        return False
    checks = re.findall(r"^([0-9a-f]{32})  " + re.escape(path[1:]) + "$", sums, re.M)
    if len(checks) != 1:
        return False
    with open(path, "rb") as binary:
        if identity(os.fstat(binary.fileno())) != running:
            return False
        digest = hashlib.md5(usedforsecurity=False)
        for block in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(block)
        return digest.hexdigest() == checks[0] and identity(os.stat(path)) == running


def collect(template, package, pid):
    if not re.fullmatch(NAME, package) or type(pid) is not int or not 1 <= pid <= 2**31 - 1:
        raise ValueError("Expected an exact binary package name and positive PID")
    source, codename = scope(template)
    before = process(pid)
    versions = package_versions(package, source)
    check_index(package, source, codename, versions)
    _, installed, arch = versions
    active = installed if matches_file(package, arch, before) else ""
    if package_versions(package, source) != versions or process(pid) != before:
        raise ValueError("Package or process changed during collection. Retry with a fresh PID.")
    body = template.copy()
    del body["mapping"]
    body.update(installed=installed, active=active, collected=datetime.now(timezone.utc).isoformat())
    return body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", required=True, type=Path)
    parser.add_argument("--package", required=True, help="Binary package, e.g. openssh-server")
    parser.add_argument("--pid", required=True, type=int, help="One local native service PID")
    args = parser.parse_args()
    try:
        observation = collect(read_template(args.template), args.package, args.pid)
    except ImportError:
        parser.error("Use Debian system Python 3.11+ with python3-apt installed")
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError, RecursionError) as exc:
        parser.error(str(exc))
    print(json.dumps(observation, sort_keys=True))


if __name__ == "__main__":
    main()
