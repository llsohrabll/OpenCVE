"""Assemble email and chat bodies from server-owned metadata and reviewed fields."""
import re
from email.message import EmailMessage
from email.utils import formataddr
from html import escape

from django.conf import settings
from django.core import signing
from django.urls import reverse

from dashboards.ai import analysis
from .models import Channel, Recipient


def unsubscribe_link(target):
    value = signing.dumps([str(target.pk), target.revision], salt="notification-stop")
    return settings.WEB_BASE_URL.rstrip("/") + reverse("notification_stop", args=[value])


def message(c, address, subject, plain, html):
    msg = EmailMessage()
    msg["From"] = formataddr((c.config.get("display", ""), c.config["sender"]))
    msg["To"] = address
    if c.config.get("reply_to"):
        msg["Reply-To"] = c.config["reply_to"]
    msg["Subject"] = subject
    msg.set_content(plain, charset="utf-8")
    msg.add_alternative('<html lang="fa" dir="rtl"><body dir="rtl" style="font:15px/2 Tahoma,Arial;'
                        'color:#173b40;background:#f0f5f4;padding:22px"><div style="max-width:660px;'
                        'margin:auto;background:white;border-top:4px solid #08795e;padding:22px">'
                        + html + '</div></body></html>', subtype="html", charset="utf-8")
    return msg


def challenge(c, target, code):
    text = "کد تأیید اعلان‌های امنیتی شما " + code + " است. این کد تا ده دقیقه اعتبار دارد."
    if c.provider == "smtp":
        return message(c, target.address, "تأیید دریافت اعلان‌های امنیتی", text,
                       "<h2>تأیید دریافت اعلان‌ها</h2><p>" + escape(text) + "</p>")
    return text


def isolate(text):
    return "".join('<bdi dir="ltr">' + escape(part) + '</bdi>' if i % 2 else escape(part)
                   for i, part in enumerate(re.split(r"([a-zA-Z0-9][a-zA-Z0-9_./:-]*)", text)))


def facts(data):
    score, epss = data.get("cvss") or {}, data.get("epss") or {}
    kev = (data.get("kev") or {}).get("dateAdded")
    return " · ".join([
        "CVSS " + (score["version"] + " / " + score["score"] if score else "نامشخص"),
        "EPSS " + (str(epss["percent"]) + "% " + (epss.get("date") or "") if epss.get("percent") is not None else "نامشخص"),
        "KEV " + (kev or "ثبت نشده در داده‌های فعلی"),
        "به‌روزرسانی " + data["updated_at"][:10],
    ])


def headline(data):
    if data["record_status"] == "withdrawn":
        return "اصلاحیه · رکورد پس گرفته شده است"
    if data["kev"]:
        return "اولویت فوری · CISA KEV"
    if float((data["cvss"] or {}).get("score", 0)) >= 9:
        return "آسیب‌پذیری بحرانی"
    return "هشدار امنیتی"


def previews(data, draft):
    # Render through the real adapters without any configured credentials or recipient.
    previews = []
    for provider in ("smtp", "telegram", "bale"):
        c = Channel(provider=provider, config={"sender": "preview@example.org"})
        target = Recipient(channel=c, canonical="preview@example.org")
        body = build(target, [(data, draft)], preview=True)
        if provider == "smtp":
            body = str(body["Subject"]) + "\n\n" + body.get_body(preferencelist=("plain",)).get_content()
        previews.append((c.get_provider_display(), body))
    return previews


def build(target, items, *, preview=False):
    """items are (public record, approved draft or None) pairs."""
    c = target.channel
    is_digest = len(items) > 1
    data, draft = items[0]
    subject = ("گزارش روزانهٔ آسیب‌پذیری‌ها" if is_digest else
               draft["subject_fa"] if draft else headline(data) + " · " + data["cve_id"])
    plain, rich, chat = [], [], []
    for data, draft in items:
        cid = data["cve_id"]
        link = "https://www.cve.org/CVERecord?id=" + cid
        title = headline(data) + " · " + cid
        if data.get("cvss"):
            title += " · CVSS " + data["cvss"]["score"]
        if draft:
            title += " · " + analysis.severity(data)
            sections = [(draft["subject_fa"], draft["summary_fa"]), ("شرایط اثرگذاری", draft["affected_fa"]),
                        ("پیامد احتمالی برای کسب‌وکار", draft["impact_fa"]), ("اقدام پیشنهادی", " ".join(draft["actions_fa"]))]
            if draft["uncertainties_fa"]:
                sections.append(("نیازمند بررسی", " ".join(draft["uncertainties_fa"])))
            if "analysis_fa" in draft and analysis.gaps(data):
                sections.append(("ملاحظات بررسی", " ".join(analysis.gaps(data))))
            summary = draft["chat_fa"]
        else:
            # Factual routes never forward unreviewed narrative or free-form source text.
            products = "، ".join((data.get("affected") or [])[:3])[:120]
            products = re.sub(r"[^\w .،/+-]", " ", products)
            summary = products or "جزئیات را در رکورد رسمی بررسی کنید."
            sections = [("محصول", summary)]
        if c.provider == "bale":
            summary = re.sub(r"[*_\x60~|\[\]()\\<>]", " ", summary)
        if c.provider != "smtp":
            chat.append(title + "\n" + summary[:(100 if is_digest else 450)] + "\n" + link)
            continue
        detail = settings.WEB_BASE_URL.rstrip("/") + "/cve/" + cid
        refs = analysis.references(data)
        plain.append("\n\n".join([title, facts(data), *(key+"\n"+value for key, value in sections),
                                        *(label + " · " + href for label, href in refs), detail]))
        rich.append('<h2 style="color:#006953">' + isolate(title) + '</h2><small>' + isolate(facts(data))
                    + '</small>' + "".join("<h3>" + isolate(k) + "</h3><p>" + isolate(v) + "</p>" for k, v in sections)
                    + " · ".join('<a href="' + escape(href) + '">' + escape(label) + '</a>' for label, href in refs)
                    + ' · <a href="' + escape(detail) + '">OpenCVE</a><hr>')
    if c.provider != "smtp":
        body = "\n\n".join(chat)
        if len(body) > 900:
            raise ValueError("Chat too large")
        return body
    optout = "" if preview else unsubscribe_link(target)
    return message(c, target.canonical, subject, "\n\n".join(plain) + "\n\nلغو اشتراک\n" + optout,
                   "".join(rich) + '<p>تیم پایش امنیت</p><a href="' + escape(optout) + '">لغو اشتراک</a>')
