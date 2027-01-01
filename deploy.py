"""Portable lifecycle commands for the Nightwatch OpenCVE Compose stack."""
import argparse
import base64
from datetime import datetime, timezone
from http.client import HTTPConnection
from hashlib import sha256
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from contextlib import closing
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
ENV = ROOT / ".env"
DAGS = ("opencve", "sync_weaknesses", "clean_reports", "summarize_reports")


def origin(url):
    parsed = urlsplit(url)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*(?::[0-9]{1,5})?", parsed.netloc)
            or parsed.path or parsed.query or parsed.fragment or parsed.port == 0
            or url != parsed.scheme + "://" + parsed.netloc):
        raise ValueError("Provide a hostname with http:// or https:// and no path or trailing slash")
    if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1"):
        raise ValueError("Use HTTPS for a company domain. HTTP is for a localhost preview.")
    return parsed


def initialize(url, web_port, airflow_port, path=ENV, feed_storage="full"):
    if web_port == airflow_port or not all(1 <= n <= 65535 for n in (web_port, airflow_port)):
        raise ValueError("Choose different, valid TCP ports")
    parsed = origin(url)
    if parsed.scheme == "http" and (parsed.port or 80) != web_port:
        raise ValueError("Local HTTP URL and web port must agree")
    config = {
        "PUBLIC_URL": url, "PUBLIC_SCHEME": parsed.scheme,
        "WEB_PORT": str(web_port), "AIRFLOW_PORT": str(airflow_port),
        "FIRST_RUN_DATE": datetime.now(timezone.utc).date().isoformat(),
        "POSTGRES_PASSWORD": secrets.token_hex(32),
        "DJANGO_SECRET_KEY": secrets.token_hex(48),
        "LOGIN_PROTECTION_KEY": secrets.token_hex(32),
        "NOTIFY_SECRET_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        "AI_SECRET_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        "AI_DESTINATIONS": "",
        "MATRIX_SECRET_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        "MATRIX_DESTINATIONS": "",
        "AIRFLOW_ADMIN_PASSWORD": secrets.token_hex(24),
        "AIRFLOW_SECRET_KEY": secrets.token_hex(32),
        "AIRFLOW_JWT_SECRET": secrets.token_hex(32),
        "FERNET_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        "WORKER_CONCURRENCY": "4", "FEED_STORAGE": feed_storage,
        "SMTP_HOST": "", "SMTP_PORT": "587", "SMTP_FROM": "",
        "SMTP_USER": "", "SMTP_PASSWORD": "",
        "SMTP_STARTTLS": "true", "SMTP_IMPLICIT_TLS": "false",
    }
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        for key, value in config.items():
            f.write(f"{key}={value}\n")
    print("Created local .env. Keep a protected backup. Existing secrets are never overwritten.")


def compose(*args, capture=False):
    cli = [os.environ["COMPOSE_BIN"]] if os.getenv("COMPOSE_BIN") else ["docker", "compose"]
    process = subprocess.run(
        [*cli, "--env-file", str(ENV), "-f", str(ROOT / "compose.yaml"), *args],
        cwd=ROOT, check=True, text=True, encoding="utf-8",
        stdout=subprocess.PIPE if capture else None,
    )
    return process.stdout


def validate():
    if not ENV.is_file():
        raise ValueError("Run python3 deploy.py init first")
    services = json.loads(compose("config", "--format", "json", capture=True))["services"]
    web = services["webserver"]["environment"]
    public = origin(web["OPENCVE_WEB_BASE_URL"])
    if not re.fullmatch(r"[a-f0-9]{64}", web.get("OPENCVE_LOGIN_PROTECTION_KEY", "")):
        raise ValueError("Run python3 deploy.py login-key and keep the generated sign-in key")
    ip_address(services["nginx"]["environment"]["TRUSTED_PROXY_IP"])
    if public.scheme != services["nginx"]["environment"]["PUBLIC_SCHEME"]:
        raise ValueError("PUBLIC_SCHEME must match PUBLIC_URL")
    if not re.fullmatch(r"[a-f0-9]{64}", services["postgres"]["environment"]["POSTGRES_PASSWORD"]):
        raise ValueError("Keep the generated 64-character hexadecimal database password")
    if web["FEED_STORAGE"] not in ("packed", "full"):
        raise ValueError("FEED_STORAGE must be full or packed")
    flags = [web[name].lower() for name in ("SMTP_STARTTLS", "SMTP_IMPLICIT_TLS")]
    if any(v not in ("true", "false") for v in flags) or flags.count("true") > 1:
        raise ValueError("Choose a single SMTP encryption mode")
    if web["SMTP_HOST"] and (not web["SMTP_FROM"] or not 1 <= int(web["SMTP_PORT"]) <= 65535):
        raise ValueError("Configure SMTP_FROM and a valid SMTP_PORT")
    if web["SMTP_PASSWORD"] and ("true" not in flags or not web["SMTP_USER"] or not web["SMTP_HOST"]):
        raise ValueError("Authenticated SMTP requires TLS, a username and a server")
    for name, service in services.items():
        for port in service.get("ports", []):
            if port["host_ip"] != "127.0.0.1" or name not in ("nginx", "airflow-webserver"):
                raise ValueError("Unexpected network exposure in Compose")
    print("Validated URL, secrets configuration, service bindings and mail transport")
    return public, int(services["nginx"]["ports"][0]["published"])


def web(*args):
    compose("exec", "-T", "webserver", "python", "manage.py", *args)


def verify(public, port):
    web("check")
    web("verify_stack")
    web("verify_login_protection")
    compose("exec", "-T", "nginx", "nginx", "-t")
    for route, marker in (("/login/", b"nw-login"), ("/static/nightwatch/theme.js", b"dataset.theme")):
        with closing(HTTPConnection("127.0.0.1", port, timeout=15)) as conn:
            conn.request("GET", route, headers={"Host": public.netloc})
            result = conn.getresponse()
            if result.status != 200 or marker not in result.read():
                raise ValueError(f"Proxy check failed on {route} with HTTP {result.status}")
    with closing(HTTPConnection("127.0.0.1", port, timeout=15)) as conn:
        conn.request("GET", "/static/js/custom.js", headers={"Host": public.netloc})
        result = conn.getresponse()
        source = (ROOT / "web/static/js/custom.js").read_bytes()
        if result.status != 200 or sha256(result.read()).digest() != sha256(source).digest():
            raise ValueError("The proxy is serving a stale custom.js. Refresh collected static files.")
    compose("exec", "-T", "airflow-scheduler", "python", "/opt/airflow/verify_dags.py")
    print("Stack checks passed")


def sync():
    compose("exec", "-T", "airflow-scheduler", "python", "/opt/airflow/seed.py")
    web("seed_catalog")
    for dag in DAGS:
        compose("exec", "-T", "airflow-scheduler", "airflow", "dags", "unpause", dag)
    print("Initial catalog imported and update workflows enabled")


def initialize_airflow(path=ENV):
    """Add an independent execution API signing secret to a pre-1.1 deployment."""
    with path.open("r+", encoding="utf-8", newline="") as fh:
        data = fh.read()
        keys = re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?AIRFLOW_JWT_SECRET[ \t]*=([^\r\n]*)", data)
        if keys:
            if len(keys) != 1 or not re.fullmatch(r"[a-fA-F0-9]{64}", keys[0].strip()):
                raise ValueError("Keep exactly one generated 64-character hexadecimal AIRFLOW_JWT_SECRET")
            return
        fh.seek(0, os.SEEK_END)
        fh.write("\nAIRFLOW_JWT_SECRET=" + secrets.token_hex(32) + "\n")
    print("Added the Airflow execution API key. Back up the updated .env securely.")


def initialize_login(path=ENV):
    """Provision the login verifier independently from Django and worker secrets."""
    with path.open("r+", encoding="utf-8", newline="") as fh:
        data = fh.read()
        keys = re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?LOGIN_PROTECTION_KEY[ \t]*=([^\r\n]*)", data)
        if keys:
            if len(keys) != 1 or not re.fullmatch(r"[a-f0-9]{64}", keys[0].strip()):
                raise ValueError("Keep exactly one generated LOGIN_PROTECTION_KEY")
            return
        fh.seek(0, os.SEEK_END)
        fh.write("\nLOGIN_PROTECTION_KEY=" + secrets.token_hex(32) + "\n")
    print("Added an independent sign-in key. Securely back up your updated .env.")


def initialize_ai(path=ENV):
    """Add the dedicated database encryption key on an existing installation."""
    with path.open("r+", encoding="utf-8") as fh:
        data = fh.read()
        if re.search(r"(?m)^\s*(?:export\s+)?AI_SECRET_KEY\s*=", data):
            print("Existing AI key entry preserved.")
            return
        fh.seek(0, os.SEEK_END)
        fh.write("\nAI_SECRET_KEY=" + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode() + "\n")
        if not re.search(r"(?m)^\s*(?:export\s+)?AI_DESTINATIONS\s*=", data):
            fh.write("AI_DESTINATIONS=\n")
    print("AI key created. Back up .env before enrolling a credential.")


def initialize_matrix(path=ENV):
    """Add the separate key and the approved server list for the optional Matrix sender."""
    with path.open("r+", encoding="utf-8") as fh:
        data = fh.read()
        if re.search(r"(?m)^\s*(?:export\s+)?MATRIX_SECRET_KEY\s*=", data):
            print("Existing Matrix key entry preserved.")
            return
        fh.seek(0, os.SEEK_END)
        fh.write("\nMATRIX_SECRET_KEY=" + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode() + "\n")
        if not re.search(r"(?m)^\s*(?:export\s+)?MATRIX_DESTINATIONS\s*=", data):
            fh.write("MATRIX_DESTINATIONS=\n")
    print("Matrix key created. Back up .env, then set MATRIX_DESTINATIONS to the approved homeserver.")


def initialize_notifications(path=ENV):
    """Preserve the credential encryption key on upgrades."""
    with path.open("r+", encoding="utf-8") as fh:
        data = fh.read()
        if re.search(r"(?m)^\s*(?:export\s+)?NOTIFY_SECRET_KEY\s*=", data):
            print("Existing notification key entry preserved.")
            return
        fh.seek(0, os.SEEK_END)
        fh.write("\nNOTIFY_SECRET_KEY=" + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode() + "\n")
    print("Notification key created. Back up .env before enrolling a credential.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    init = sub.add_parser("init", help="Generate a fresh local .env")
    init.add_argument("--url", help="External origin, e.g. https://cve.example.org")
    init.add_argument("--web-port", type=int, default=8000)
    init.add_argument("--airflow-port", type=int, default=8080)
    init.add_argument("--feed-storage", choices=["full","packed"], default="full",
                      help="Full checkout or compressed provider snapshots with recent KB history")
    sub.add_parser("login-key", help="Add an offline sign-in key to an existing .env")
    sub.add_parser("airflow-key", help="Add an Airflow execution API signing key to an existing .env")
    sub.add_parser("notifications-key", help="Add a notification encryption key to an existing .env")
    sub.add_parser("ai-key", help="Add an AI encryption key to an existing .env")
    sub.add_parser("matrix-key", help="Add a Matrix sender key to an existing .env")
    for name in ("validate", "install", "build", "up", "sync", "admin", "check", "status", "stop"):
        sub.add_parser(name)
    args = parser.parse_args()
    action = args.action
    if action in ("login-key", "build", "up", "install"):
        if not ENV.is_file():
            raise ValueError("Run python3 deploy.py init first")
        initialize_login()
        if action == "login-key":
            return
    if action in ("airflow-key", "build", "up", "install"):
        if not ENV.is_file():
            raise ValueError("Run python3 deploy.py init first")
        initialize_airflow()
        if action == "airflow-key":
            return
    if action == "notifications-key":
        initialize_notifications()
        return
    if action == "ai-key":
        initialize_ai()
        return
    if action == "matrix-key":
        initialize_matrix()
        return
    if action == "init":
        initialize(args.url or f"http://localhost:{args.web_port}", args.web_port, args.airflow_port,
                   feed_storage=args.feed_storage)
        return
    if action in ("stop", "status"):
        compose("stop" if action == "stop" else "ps")
        return
    public, port = validate()
    if action in ("build", "install"):
        enabled = compose("config", "--services", capture=True).split()
        compose("build", "webserver", "airflow-scheduler", *(s for s in ("matrix-worker",) if s in enabled))
    if action in ("up", "install"):
        compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "600")
    if action in ("install", "check"):
        verify(public, port)
    if action in ("sync", "install"):
        sync()
    if action == "admin":
        compose("exec", "webserver", "python", "manage.py", "create_operator")
    if action in ("install", "up"):
        print("Open", public.geturl())
    if action == "install":
        print("Create the first administrator with python3 deploy.py admin")


if __name__ == "__main__":
    try:
        main()
    except FileExistsError:
        sys.exit("Existing .env preserved. Edit it in place or restore it from a protected backup.")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
