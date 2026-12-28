"""Only operator-provisioned destinations. Never use project contacts."""
import http.client
import json
import os
import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import urlsplit

from mail_styles import text_html


def email(message):
    mail = EmailMessage()
    mail["Subject"] = "OpenCVE system health"
    mail["To"] = os.environ["HEALTH_EMAIL"]
    mail["From"] = os.environ["SMTP_FROM"]
    mail.set_content(message)
    mail.add_alternative(text_html(message, os.environ["PUBLIC_URL"]), subtype="html", charset="utf-8")
    context = ssl.create_default_context()
    implicit = os.getenv("SMTP_IMPLICIT_TLS", "").lower() == "true"
    cls = smtplib.SMTP_SSL if implicit else smtplib.SMTP
    with cls(os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT", "587")), timeout=6,
             **({"context": context} if implicit else {})) as client:
        if not implicit:
            client.starttls(context=context)
        if os.getenv("SMTP_USER"):
            client.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        client.send_message(mail)


def post(url, message, slack):
    origin = urlsplit(url)
    if origin.scheme != "https" or not origin.hostname or origin.username or origin.password or origin.fragment:
        raise ValueError
    if slack and origin.hostname != "hooks.slack.com":
        raise ValueError
    path = (origin.path or "/") + (("?" + origin.query) if origin.query else "")
    conn = http.client.HTTPSConnection(origin.hostname, origin.port or 443, timeout=6)
    try:
        conn.request("POST", path, json.dumps({"text": message}), {"Content-Type": "application/json"})
        if conn.getresponse().status // 100 != 2:
            raise ValueError
    finally:
        conn.close()


def destinations():
    return [k for k in ("EMAIL", "SLACK", "WEBHOOK") if os.getenv("HEALTH_"+k)]


def notify(events):
    results = {}
    if not events:
        return results
    message = "OpenCVE system health\n" + "\n".join(events)[:2700]
    for name in destinations():
        try:
            if name == "EMAIL":
                email(message)
            else:
                post(os.environ["HEALTH_"+name], message, name == "SLACK")
            results[name] = True
        except Exception:
            # No credentials or raw relay exceptions in the operational history.
            results[name] = False
    return results
