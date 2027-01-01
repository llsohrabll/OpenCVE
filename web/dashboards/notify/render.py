"""Assemble email and chat bodies from server-owned metadata and validated fields."""
import re
from email.message import EmailMessage
from email.utils import formataddr
from html import escape

from django.conf import settings
from django.core import signing
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils.html import format_html, format_html_join

from dashboards.ai import analysis
from mail_styles import FAMILY, head
from .models import Channel, Recipient


def unsubscribe_link(target):
    value = signing.dumps([str(target.pk), target.revision], salt="notification-stop")
    return settings.WEB_BASE_URL.rstrip("/") + reverse("notification_stop", args=[value])


def message(c, address, subject, plain, html, *, alert=False):
    msg = EmailMessage()
    msg["From"] = formataddr((c.config.get("display", ""), c.config["sender"]))
    msg["To"] = address
    if c.config.get("reply_to"):
        msg["Reply-To"] = c.config["reply_to"]
    msg["Subject"] = subject
    msg.set_content(plain, charset="utf-8")
    frame = ("padding:0" if alert else "background:white;border-top:4px solid #08795e;padding:22px")
    msg.add_alternative('<!doctype html><html lang="fa" dir="rtl">' + head(settings.WEB_BASE_URL) +
                        f'<body dir="rtl" style="font-family:{FAMILY};font-size:15px;line-height:2;'
                        'color:#173b40;background:#f1f5f9;padding:12px">'
                        f'<div style="font-family:{FAMILY};max-width:660px;'
                        'margin:auto;' + frame + '">' + html + '</div></body></html>', subtype="html", charset="utf-8")
    return msg


def challenge(c, target, code):
    text = "کد تأیید اعلان‌های امنیتی شما " + code + " است. این کد تا ده دقیقه اعتبار دارد."
    if c.provider == "smtp":
        return message(c, target.address, "تأیید دریافت اعلان‌های امنیتی", text,
                       "<h2>تأیید دریافت اعلان‌ها</h2><p>" + escape(text) + "</p>")
    return text


def facts(data):
    score, epss = data.get("cvss") or {}, data.get("epss") or {}
    kev = (data.get("kev") or {}).get("dateAdded")
    return " · ".join([
        "CVSS " + (f"{score.get('version', '')} / {score['score']}" if score.get("score") is not None else "نامشخص"),
        "EPSS " + (str(epss["percent"]) + "% " + (epss.get("date") or "") if epss.get("percent") is not None else "نامشخص"),
        "KEV " + (kev or "ثبت نشده در داده‌های فعلی"),
        "به‌روزرسانی " + data["updated_at"][:10],
    ])


def headline(data):
    if data["record_status"] == "withdrawn":
        return "اصلاحیه · رکورد پس گرفته شده است"
    if data.get("notice") == "patch":
        return "مرجع جدید برای رفع آسیب‌پذیری"
    if data["kev"]:
        return "اولویت فوری · CISA KEV"
    if analysis.severity_theme(data) is analysis.CRITICAL:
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


def patch_lines(patches, detail):
    """The plain part repeats each link target that the HTML part puts behind a label."""
    yield "وصله‌ها و پیوندهای رسمی"
    if patches["unconfirmed"]:
        yield patches["unconfirmed"]
    if patches["outdated"]:
        yield "آخرین بررسی برخی منابع سازنده قدیمی است. پیش از اقدام، اطلاعیهٔ سازنده را دوباره بررسی کنید."
    for item in patches["entries"]:
        yield "\n".join([item["product"], "شاخه · " + item["branch"], item["status"],
            *(label + " · " + item[key] for label, key in (("نسخهٔ اصلاح‌شده", "fixed"), ("شناسهٔ وصله", "kb"))
              if item[key]),
            *filter(None, [item["restart"]]), *(label + " · " + href for label, href in item["links"])])
    more = str(patches["more"]) + " مورد دیگر در Nightwatch موجود است. " if patches["more"] else ""
    yield more + "انتشار وصله به معنی نصب آن روی سامانه‌های شما نیست."
    yield "مشاهده جزئیات در Nightwatch · " + detail


def isolate(text):
    """Keep Latin identifiers and version numbers readable inside Persian prose."""
    parts = re.split(r"([a-zA-Z0-9][a-zA-Z0-9_./:-]*)", text)
    return format_html_join("", "{}", (
        (format_html('<bdi dir="ltr">{}</bdi>', part) if i % 2 else part,)
        for i, part in enumerate(parts)
    ))


def mail_card(data, draft):
    """The same escaped, structured fields power the MIME part and the web preview."""
    theme = analysis.severity_theme(data)
    cid = data["cve_id"]
    score = (data.get("cvss") or {}).get("score")
    withdrawn = data["record_status"] == "withdrawn"
    label = theme.marker + " " + ("اصلاحیه · رکورد پس گرفته شده است" if withdrawn else
                               theme.label if theme.label == "بدون شدت" else "شدت " + theme.label)
    title = label + " · " + cid
    if score is not None:
        title += " · CVSS " + str(score)
    if data.get("kev") and not withdrawn:
        title += " · CISA KEV"
    if draft:
        heading, summary = draft["subject_fa"], draft["summary_fa"]
        sections = [("شرایط اثرگذاری", draft["affected_fa"]),
                    ("پیامد احتمالی برای کسب‌وکار", draft["impact_fa"]),
                    ("اقدام پیشنهادی", " ".join(draft["actions_fa"]))]
        if draft["uncertainties_fa"]:
            sections.append(("نیازمند بررسی", " ".join(draft["uncertainties_fa"])))
        if "analysis_fa" in draft and analysis.gaps(data):
            sections.append(("ملاحظات بررسی", " ".join(analysis.gaps(data))))
    else:
        products = "، ".join((data.get("affected") or [])[:3])[:120]
        summary = re.sub(r"[^\w .،/+-]", " ", products) or "جزئیات را در رکورد رسمی بررسی کنید."
        heading = headline(data)
        sections = []
    if data.get("notice") == "patch":
        summary = "مرجع جدیدی برای رفع این آسیب‌پذیری ثبت شده است. نسخهٔ اصلاحی را با اطلاعیهٔ سازنده تطبیق دهید. " + summary
    if data.get("notice") == "auto_email":
        sections.append(("نحوهٔ تهیه", "این خلاصه با هوش مصنوعی تهیه شده و بدون بازبینی انسانی ارسال شده است."))
    if data.get("notice") == "fallback":
        summary = "خلاصهٔ هوش مصنوعی در دسترس نیست. این پیام فقط حاوی اطلاعات ثبت‌شده است. " + summary
    subject = theme.marker + " " + theme.label + " | " + (heading if draft else cid)
    if data.get("kev") and not withdrawn:
        subject += " · CISA KEV"
    return dict(theme=theme, data=data, title=title, subject=subject, label=label,
                heading=heading, summary=summary, sections=sections,
                html_heading=isolate(heading), html_summary=isolate(summary),
                html_sections=[(key, isolate(text)) for key, text in sections],
                references=analysis.references(data), remedies=data.get("remedies") if draft else None,
                detail=settings.WEB_BASE_URL.rstrip("/") + "/cve/" + cid)


def build(target, items, *, preview=False, cadence=None):
    """Items are (public record, authorized draft or None) pairs."""
    c = target.channel
    is_digest = len(items) > 1
    plain, rich, chat = [], [], []
    for data, draft in items:
        card = mail_card(data, draft)
        if c.provider != "smtp":
            summary = draft["chat_fa"] if draft else card["summary"]
            if c.provider == "bale":
                summary = re.sub(r"[*_\x60~|\[\]()\\<>]", " ", summary)
            chat.append(card["title"] + "\n" + summary[:(100 if is_digest else 450)] + "\n" + card["references"][0][1])
            continue
        plain.append("\n\n".join([card["title"], facts(data), card["heading"], card["summary"],
                     *(patch_lines(card["remedies"], card["detail"]) if card["remedies"] else ()),
                     *(key + "\n" + value for key, value in card["sections"]),
                     *(label + " · " + href for label, href in card["references"]), card["detail"]]))
        rich.append(render_to_string("operations/notice_email.html", {"card": card}))
    if c.provider != "smtp":
        body = "\n\n".join(chat)
        if len(body) > 900:
            raise ValueError("Chat too large")
        return body
    digest_title = "گزارش هفتگی آسیب‌پذیری‌ها" if cadence == "weekly" else "گزارش روزانهٔ آسیب‌پذیری‌ها"
    subject = digest_title if is_digest else card["subject"]
    optout = "" if preview else unsubscribe_link(target)
    footer = '<p style="color:#475569">تیم پایش امنیت</p>'
    if optout:
        footer += '<a style="color:#334155" href="' + escape(optout) + '">لغو اشتراک</a>'
    return message(c, target.canonical, subject, "\n\n".join(plain) + ("\n\nلغو اشتراک\n" + optout if optout else ""),
                   "".join(rich) + footer, alert=True)
