"""Shared by Django and the standalone health collector, which runs without Django."""
import re
from html import escape
from pathlib import Path


FAMILY = "Vazir,Tahoma,Arial,sans-serif"
_FONTS = (Path(__file__).parent / "templates/operations/mail_fonts.html").read_text(encoding="utf-8")


def head(origin):
    # The sole template variable is the configured public site, never a request or recipient.
    fonts = _FONTS.replace("{{ web_url }}", escape(origin.rstrip("/"), quote=True))
    return '<head><meta charset="utf-8">' + fonts + '</head>'


def text_html(text, origin):
    """Keep account and invitation links usable, with no arbitrary HTML or off-site anchors."""
    links = re.compile(r"(?<!\S)(" + re.escape(origin.rstrip("/")) + r"""/[^\s<>"']*)""")
    parts = []
    for index, chunk in enumerate(links.split(text)):
        content = escape(chunk)
        if index % 2:
            content = f'<a dir="ltr" href="{content}">{content}</a>'
        parts.append(content)
    return (
        '<!doctype html><html>' + head(origin)
        + f'<body dir="auto" style="font-family:{FAMILY};font-size:15px;line-height:1.75">'
        + f'<div style="font-family:{FAMILY};max-width:660px;margin:auto;padding:20px;overflow-wrap:anywhere">'
        + '<br>\n'.join(''.join(parts).splitlines()) + '</div></body></html>'
    )


def add_html(message, origin):
    """Add a styled alternative to a plain Django message without overwriting existing HTML."""
    if message.content_subtype == "plain" and not message.alternatives:
        message.attach_alternative(text_html(message.body, origin), "text/html")
    return message
