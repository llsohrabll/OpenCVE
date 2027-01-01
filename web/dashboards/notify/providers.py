"""Outbound adapters. No provider URLs, credentials or provider messages in exceptions."""
import http.client
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
from contextlib import closing

from cryptography.fernet import Fernet, InvalidToken

from dashboards.ai import transport
from dashboards.ai.contract import dump


HOSTS = {"telegram": "api.telegram.org", "bale": "tapi.bale.ai"}
PORTS = (25, 465, 587, 2525)
TOKEN = re.compile(r"[A-Za-z0-9_:-]{16,256}")
CHAT = re.compile(r"(?:-?[1-9][0-9]{0,20}|@[A-Za-z][A-Za-z0-9_]{2,63})")


class Problem(Exception):
    """room=True concerns one Matrix room. The connection and its other rooms keep working."""

    def __init__(self, detail, *, retry=0, uncertain=False, blocked=False, room=False):
        super().__init__(detail)
        self.retry, self.uncertain, self.blocked, self.room = retry, uncertain, blocked, room


def key(provider=""):
    # The Matrix sender has its own key. Its worker cannot read SMTP or bot credentials.
    name = "MATRIX_SECRET_KEY" if provider == "element" else "NOTIFY_SECRET_KEY"
    try:
        return Fernet(os.environ.get(name, "").encode())
    except (ValueError, TypeError):
        raise Problem("Set the notification key on this installation.") from None


def binding(c):
    return [str(c.organization_id), str(c.pk), c.provider, c.config]


def seal(c, secret):
    return key(c.provider).encrypt(dump([binding(c), secret]).encode()).decode()


def unseal(c):
    try:
        target, secret = json.loads(key(c.provider).decrypt(c.credential.encode()))
    except (ValueError, InvalidToken, TypeError):
        raise Problem("Credential unavailable. Re-enter it or restore the encryption key.") from None
    if target != binding(c):
        raise Problem("Connection changed. Replace its credential.")
    return secret


def tls_context(ca=""):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca:
        ctx.load_verify_locations(cadata=ca)
    return ctx


def resolve(host, port, pin=""):
    # Private SMTP is only possible with an explicit administrator-supplied address.
    try:
        if pin:
            return transport.safe_ip(pin)
        results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        ips = {transport.safe_ip(r[4][0]) for r in results}
        if not ips or not all(ipaddress.ip_address(i).is_global for i in ips):
            raise Problem("Enter the approved private SMTP IP alongside its certificate name.")
        return sorted(ips, key=lambda x: (":" in x, x))[0]
    except transport.Failure:
        raise Problem("Address outside the permitted network policy.") from None
    except socket.gaierror:
        raise Problem("DNS lookup failed.", retry=60) from None


class PinnedSMTP(smtplib.SMTP):
    def _get_socket(self, host, port, timeout):
        sock = socket.create_connection((self.ip, port), timeout)
        if self.implicit:
            return self.context_tls.wrap_socket(sock, server_hostname=host)
        return sock


def smtp(c, password, recipient, message, submitted):
    cfg = c.config
    host, port = cfg["host"], cfg["port"]
    if cfg.get("auth") not in ("relay","password") or (cfg["auth"]=="relay" and (password or cfg.get("username"))):
        raise Problem("Choose the SMTP authentication mode again.",blocked=True)
    if port not in PORTS or cfg["security"] not in ("starttls", "implicit"):
        raise Problem("Invalid SMTP port or encryption.")
    ip = resolve(host, port, cfg["ip"])
    ctx = tls_context(cfg.get("ca"))
    with closing(PinnedSMTP(timeout=10, local_hostname="[127.0.0.1]")) as server:
        server._host = host
        server.ip, server.context_tls = ip, ctx
        server.implicit = cfg["security"] == "implicit"
        code, reply = server.connect(host, port)
        if code != 220:
            raise smtplib.SMTPConnectError(code, reply)
        server.ehlo_or_helo_if_needed()
        if not server.implicit:
            server.starttls(context=ctx)
            server.ehlo()
        if cfg["auth"] == "password":
            server.login(cfg["username"], password)
        if message is None:
            code, reply = server.noop()
            if code != 250:
                raise smtplib.SMTPResponseException(code, reply)
        else:
            submitted()
            server.send_message(message, from_addr=cfg["sender"], to_addrs=[recipient])
        return cfg["sender"]


def bot(c, token, recipient, message, submitted):
    host = HOSTS[c.provider]
    if not TOKEN.fullmatch(token):
        raise Problem("Invalid bot credential.", blocked=True)
    sending = message is not None
    method = "sendMessage" if sending else "getMe"
    payload = {"chat_id": recipient, "text": message} if sending else {}
    ip = resolve(host, 443)
    ctx = tls_context()
    with closing(http.client.HTTPSConnection(host, 443, timeout=12, context=ctx)) as conn:
        with socket.create_connection((ip, 443), 8) as raw:
            conn.sock = ctx.wrap_socket(raw, server_hostname=host)
            conn.auto_open = False
            if sending:
                submitted()
            conn.request("POST", "/bot" + token + "/" + method, dump(payload).encode(),
                         {"Content-Type": "application/json", "Connection": "close"})
            with conn.getresponse() as res:
                code = res.status
                data = res.read(65537)
    if code in (401, 403, 404):
        raise Problem("Bot token rejected or posting permission denied.", blocked=True)
    if code >= 500:
        raise Problem("Provider unavailable.", uncertain=sending, retry=0 if sending else 60)
    if 300 <= code < 400:
        raise Problem("Unexpected redirect blocked.")
    if len(data) > 65536:
        raise Problem("Unexpected provider response.", uncertain=sending)
    doc = json.loads(data)
    if not isinstance(doc, dict):
        raise ValueError()
    error = doc.get("error_code", code)
    if code == 429 or error == 429:
        delay = (doc.get("parameters") or {}).get("retry_after", 60)
        raise Problem("Provider rate limit.", retry=max(60, min(int(delay), 86400)))
    if code != 200 or doc.get("ok") is not True:
        raise Problem("Provider rejected this request.", blocked=error in (401, 403, 404))
    result = doc.get("result")
    if not isinstance(result, dict):
        raise ValueError()
    if not sending:
        uid = str(result.get("id", ""))
        if not uid.isdecimal() or result.get("is_bot") is False:
            raise Problem("Invalid bot identity.")
        alias = result.get("username") or ""
        return "@" + alias + " · " + uid if re.fullmatch(r"[a-zA-Z0-9_]{1,64}", alias) else "Bot " + uid
    chat = result.get("chat") or {}
    actual = str(chat.get("id", ""))
    if (not re.fullmatch(r"-?[1-9][0-9]{0,20}", actual) or not result.get("message_id")
            or (recipient != actual and (not recipient.startswith("@")
                or recipient[1:].casefold() != str(chat.get("username", "")).casefold()))):
        raise Problem("Provider returned a different or incomplete receipt.", uncertain=True)
    return actual


def contact(channel, recipient=None, message=None):
    started = False

    def submitted():
        nonlocal started
        started = True

    try:
        secret = unseal(channel)
        with transport.deadline(35):
            adapter = {"smtp": smtp, "telegram": bot, "bale": bot}.get(channel.provider)
            if not adapter:
                raise Problem("This connection needs its own sender service.")
            return adapter(channel, secret, recipient, message, submitted)
    except Problem:
        raise
    except ssl.SSLCertVerificationError:
        raise Problem("Certificate verification failed. Check name, validity and CA.") from None
    except ssl.SSLError:
        raise Problem("TLS negotiation failed.", uncertain=started) from None
    except smtplib.SMTPAuthenticationError:
        raise Problem("SMTP authentication rejected. Check account and SMTP AUTH.", blocked=True) from None
    except smtplib.SMTPNotSupportedError:
        raise Problem("Required STARTTLS or SMTP authentication is unavailable.") from None
    except smtplib.SMTPRecipientsRefused as error:
        code = next(iter(error.recipients.values()))[0]
        raise Problem("SMTP recipient refused.", retry=60 if 400 <= code < 500 else 0) from None
    except smtplib.SMTPResponseException as error:
        raise Problem("SMTP relay rejected the operation.", retry=60 if 400 <= error.smtp_code < 500 else 0) from None
    except (TimeoutError, OSError, http.client.HTTPException):
        raise Problem("Connection interrupted or timed out.", uncertain=started, retry=0 if started else 60) from None
    except Exception:
        raise Problem("Unexpected response or configuration error.", uncertain=started) from None
