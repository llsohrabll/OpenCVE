"""Bounded read-only probes. All destinations come from this package or deployment."""
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from .store import check

SOURCES = {
    "kb": ("OpenCVE KB", "opencve/opencve-kb"),
    "mitre": ("CVE List", "CVEProject/cvelistV5"),
    "nvd": ("NVD mirror", "opencve/opencve-nvd"),
    "redhat": ("Red Hat mirror", "opencve/opencve-redhat"),
    "vulnrichment": ("CISA Vulnrichment", "cisagov/vulnrichment"),
    "cwe": ("MITRE CWE", None),
}
REPOS = Path("/app/repositories")
NAMES = {**{k: v[0] for k, v in SOURCES.items()}, "public": "Public HTTPS",
         "django": "Django", "nginx": "Nginx", "redis": "Redis", "airflow": "Airflow API"}


def local_head(slug):
    repo = REPOS/slug.split("/")[1]/".git"
    if not repo.is_dir():
        return ""
    # No shell, no network fetch and no checkout, even for packed providers.
    result = subprocess.run(["git", "--git-dir", str(repo), "rev-parse", "--verify", "HEAD"],
                            capture_output=True, timeout=2, env={"PATH": os.defpath, "GIT_NO_LAZY_FETCH": "1"})
    return result.stdout[:12].decode("ascii") if not result.returncode else ""


def remote_head(slug):
    url = f"https://github.com/{slug}.git"
    proc = subprocess.run(
        ["git", "-c", "http.followRedirects=false", "ls-remote", "--exit-code", url, "HEAD"],
        capture_output=True, timeout=8, cwd="/tmp",
        env={"PATH": os.defpath, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
             "HOME": "/nonexistent", "LC_ALL": "C", "GIT_ALLOW_PROTOCOL": "https"},
    )
    if not proc.returncode and re.match(rb"^[0-9a-f]{40,64}\s+HEAD", proc.stdout):
        return {"ok": True, "detail": "Git reachable", "remote": proc.stdout[:12].decode("ascii")}
    reason = proc.stderr.lower()
    for part, label in ((b"resolve host", "DNS failed"), (b"certificate", "TLS failed"),
                        (b"403", "Access denied"), (b"429", "Rate limited"),
                        (b"timed out", "Timeout"), (b"connect", "Connection failed")):
        if part in reason:
            return {"ok": False, "detail": label}
    return {"ok": False, "detail": "Git reference unavailable"}


def airflow_health(body):
    """Health returns 200 even when jobs are down. Discard all host and bundle details."""
    try:
        payload = json.loads(body)
        healthy = payload["metadatabase"]["status"] == "healthy"
        components = {}
        # There is no triggerer in this stack. Disabled optional components
        # must not raise incidents for the two required scheduling services.
        for key in ("scheduler", "dag_processor"):
            item = payload[key]
            if not isinstance(item, dict):
                raise ValueError
            status = item.get("detailed_status") or item.get("status")
            components[key] = status if status in ("healthy", "degraded") else "down"
    except (ValueError, KeyError, TypeError):
        return {"ok": False, "detail": "Invalid Airflow health response"}
    return {"ok": healthy, "detail": "Metadata reachable" if healthy else "Metadata unavailable",
            "components": components}


def http_probe(key):
    origin = urlsplit(os.environ["PUBLIC_URL"])
    headers = {"Host": origin.netloc}
    path, method, marker = "/login/", "GET", b"nw-login"
    if key == "cwe":
        conn = http.client.HTTPSConnection("cwe.mitre.org", timeout=5)
        path, method, headers = "/data/xml/cwec_latest.xml.zip", "HEAD", {}
    elif key == "public":
        if origin.scheme != "https" or not origin.hostname or origin.username:
            return {"ok": None, "detail": "Local HTTP deployment"}
        conn = http.client.HTTPSConnection(origin.hostname, origin.port or 443, timeout=5)
    elif key == "airflow":
        conn = http.client.HTTPConnection("airflow-webserver", 8080, timeout=4)
        path, headers = "/api/v2/monitor/health", {}
    else:
        conn = http.client.HTTPConnection("webserver" if key == "django" else "nginx",
                                          8000 if key == "django" else 80, timeout=4)
        headers["X-Forwarded-Proto"] = origin.scheme
    result = {}
    try:
        conn.connect()
        if key == "public":
            result["expires"] = int(ssl.cert_time_to_seconds(conn.sock.getpeercert()["notAfter"]))
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        if key == "airflow" and response.status == 200:
            return airflow_health(response.read(65536))
        valid = response.status == 200 and (method == "HEAD" or marker in response.read(65536))
        return dict(result, ok=valid, detail=f"HTTP {response.status}" +
                    (" · Unexpected response" if response.status == 200 and not valid else ""))
    finally:
        conn.close()


def redis_probe():
    with socket.create_connection(("redis", 6379), timeout=3) as sock:
        sock.sendall(b"PING\r\nSELECT 1\r\nLLEN default\r\nINFO memory\r\n")
        with sock.makefile("rb") as stream:
            if stream.readline(64) != b"+PONG\r\n" or stream.readline(64) != b"+OK\r\n":
                raise ValueError
            backlog = int(stream.readline(64)[1:])
            size = int(stream.readline(64)[1:])
            data = stream.read(min(max(size, 0), 32768))
            values = dict(line.split(b":", 1) for line in data.splitlines() if b":" in line)
            used, limit = int(values[b"used_memory"]), int(values[b"maxmemory"])
            cap = f"{limit/2**20:.0f} MiB" if limit else "unlimited"
            return {"ok": True, "detail": f"{used/2**20:.1f} MiB used · Limit {cap} · {backlog} queued",
                    "pressure": used/limit if limit else 0}


def run(key):
    if key == "redis":
        return redis_probe()
    if key in SOURCES and key != "cwe":
        return remote_head(SOURCES[key][1])
    return http_probe(key)


def probe(key):
    """Use a separate process to bound DNS resolution, TLS and reads together."""
    start = time.monotonic()
    try:
        process = subprocess.run([sys.executable, "-m", "monitoring.probes", key],
                                 capture_output=True, timeout=10,
                                 # OpenSSL and the Windows certificate store require system paths.
                                 env={k: os.environ[k] for k in (
                                     "PATH", "PUBLIC_URL", "PYTHONDONTWRITEBYTECODE",
                                     "SYSTEMROOT", "WINDIR", "USERPROFILE", "SSL_CERT_FILE", "SSL_CERT_DIR",
                                 ) if k in os.environ})
        result = json.loads(process.stdout)
    except subprocess.TimeoutExpired:
        result = {"ok": False, "detail": "Timeout"}
    except (OSError, ValueError):
        result = {"ok": False, "detail": "Probe unavailable"}
    result["ms"] = round(1000*(time.monotonic()-start))
    result["ts"] = int(time.time())
    return result


def evaluate(key, result, old):
    ok = result["ok"]
    failures = 0 if ok is not False else old.get("failures", 0)+1
    success = result["ts"] if ok else old.get("success")
    level = ("disabled" if ok is None else "healthy" if ok else "critical" if failures >= 5
             else "warning" if failures >= 2 else "unknown")
    if result.get("pressure", 0) >= .9:
        level = "warning"
    action = ("Check DNS, certificate validation and provider access from the Docker network."
              if key in SOURCES or key == "public" else "Check service status, connectivity and recent errors.")
    return check(NAMES[key], level, result["detail"], action, ts=result["ts"], success=success,
                 failures=failures, ms=result["ms"], remote=result.get("remote"), ok=ok)


if __name__ == "__main__":
    try:
        answer = run(sys.argv[1])
    except socket.gaierror:
        answer = {"ok": False, "detail": "DNS failed"}
    except ssl.SSLError:
        answer = {"ok": False, "detail": "TLS validation failed"}
    except (TimeoutError, subprocess.TimeoutExpired):
        answer = {"ok": False, "detail": "Timeout"}
    except (OSError, ValueError, KeyError, http.client.HTTPException):
        answer = {"ok": False, "detail": "Connection or protocol error"}
    print(json.dumps(answer))
