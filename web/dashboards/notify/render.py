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
from dashboards.ai.stable_fa import latin
from dashboards.remediation import briefing
from mail_styles import FAMILY, head
from .models import Channel, Recipient


MARKUP = re.compile(r"[*_\x60~|\[\]()\\<>]")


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


# Server-written text. It never claims more than the publisher's current data shows.
FOLLOWUPS = {
    "first": ("اصلاحیهٔ رسمی تأیید شد",
              "پس از هشدار قبلی، اصلاحیهٔ رسمی این آسیب‌پذیری در دادهٔ سازنده تأیید شد. "
              "پیش از نصب، محصول و شاخه را با سامانهٔ خود تطبیق دهید."),
    "changed": ("اطلاعات اصلاحیهٔ رسمی تغییر کرد",
                "سازنده نسخه، شناسهٔ وصله یا شرط راه‌اندازی مجدد را تغییر داده است. مقادیر زیر جایگزین پیام قبلی است."),
    "retraction": ("اصلاح پیام قبلی دربارهٔ وصله",
                   "اصلاحیه‌ای که در پیام قبلی آمده بود، در دادهٔ فعلی سازنده برای شاخه‌های زیر دیگر تأیید نمی‌شود. "
                   "پیش از هر اقدام، اطلاعیهٔ سازنده را بررسی کنید."),
}


def followup(data):
    if data.get("notice") == "followup":
        return FOLLOWUPS["changed" if data.get("changed") else "first"]
    return FOLLOWUPS.get(data.get("notice"))


def headline(data):
    if data["record_status"] == "withdrawn":
        return "اصلاحیه · رکورد پس گرفته شده است"
    if followup(data):
        return followup(data)[0]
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
            *(label + " · " + item[key] for label, key in (("نسخهٔ اصلاح‌شده", "fixed"), ("شناسهٔ وصله", "kb"),
                                                           ("مقدار پیام قبلی", "previous")) if item.get(key)),
            *filter(None, [item["restart"]]), *(label + " · " + href for label, href in item["links"])])
    more = str(patches["more"]) + " مورد دیگر در Nightwatch موجود است. " if patches["more"] else ""
    yield more + ("" if patches.get("retracted") else "انتشار وصله به معنی نصب آن روی سامانه‌های شما نیست.")
    yield "مشاهده جزئیات در Nightwatch · " + detail


def chat_fixes(data, provider, room):
    """Name each fix in full or not at all. A shortened version number would be wrong advice."""
    found = data.get("remedies") or {}
    items = [i for i in found.get("entries", ()) if i["state"] in (briefing.FIX, "retracted")]
    if not items or not data.get("told"):
        return ""
    lines, total = [], len(items) + found["more"]
    for item in items[:3]:
        name = (item["product"][:70] + " · " + item["branch"][:50]).strip()
        value = " · ".join(filter(None, [item["fixed"], item["kb"]]))
        if provider == "bale":
            # Bale reads these characters as formatting and would drop them from a version.
            name = MARKUP.sub(" ", name)
            value = "" if MARKUP.search(value) else value
        value = ("پیش‌تر: " + item["previous"] if item.get("previous") and not (
            provider == "bale" and MARKUP.search(item["previous"])) else value or "نسخه را در صفحهٔ سازنده ببینید")
        lines.append("• " + name + " · " + value)
    short = "اصلاحیهٔ رسمی موجود است. نسخه‌ها را در Nightwatch ببینید."
    source = [href for _, href in items[0]["links"][:1]]
    while lines:
        rest = ["و " + str(total-len(lines)) + " مورد دیگر در Nightwatch"] if total > len(lines) else []
        text = "\n".join([*(() if followup(data) else ["اصلاحیهٔ رسمی"]), *lines, *rest, *source])
        if len(text) <= room:
            return text
        lines.pop()
    return short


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
    if followup(data):
        summary = followup(data)[1]
    if data.get("notice") == "patch":
        summary = "مرجع جدیدی برای رفع این آسیب‌پذیری ثبت شده است. نسخهٔ اصلاحی را با اطلاعیهٔ سازنده تطبیق دهید. " + summary
    if data.get("notice") == "auto_email":
        sections.append(("نحوهٔ تهیه", "این خلاصه با هوش مصنوعی تهیه شده و بدون بازبینی انسانی ارسال شده است."))
    if data.get("notice") == "fallback":
        summary = "خلاصهٔ هوش مصنوعی در دسترس نیست. این پیام فقط حاوی اطلاعات ثبت‌شده است. " + summary
    subject = theme.marker + " " + theme.label + " | " + (heading if draft else cid)
    if followup(data):
        subject += " · " + heading
    if data.get("kev") and not withdrawn:
        subject += " · CISA KEV"
    return dict(theme=theme, data=data, title=title, subject=subject, label=label,
                heading=heading, summary=summary, sections=sections,
                html_heading=isolate(heading), html_summary=isolate(summary),
                html_sections=[(key, isolate(text)) for key, text in sections],
                references=analysis.references(data), remedies=data.get("remedies") if draft or data.get("told") else None,
                detail=settings.WEB_BASE_URL.rstrip("/") + "/cve/" + cid)


def stable(target, content, *, preview=False):
    """Send the frozen text as it is. Only the recipient's own opt-out link is added to an email."""
    if target.channel.provider != "smtp":
        return content["text"]
    return mail(target, content["subject"], content["text"], content.get("html") or stable_html(content), preview)


def stable_html(content):
    lines = format_html_join("", '<p style="margin:0 0 12px">{}</p>', ((latin(p),) for p in content["text"].split("\n\n")))
    return format_html('<div lang="fa" dir="rtl" style="background:#ffffff;border:1px solid #dce3eb;border-radius:10px;'
                       'padding:16px 20px;text-align:right;overflow-wrap:anywhere">{}</div>', lines)


def mail(target, subject, plain, rich, preview):
    optout = "" if preview else unsubscribe_link(target)
    footer = '<p style="color:#475569">تیم پایش امنیت</p>'
    if optout:
        footer += '<a style="color:#334155" href="' + escape(optout) + '">لغو اشتراک</a>'
    return message(target.channel, target.canonical, subject, plain + ("\n\nلغو اشتراک\n" + optout if optout else ""),
                   rich + footer, alert=True)


def build(target, items, *, preview=False, cadence=None):
    """Items are (public record, authorized draft or None) pairs."""
    c = target.channel
    if items[0][0].get("payload"):
        return stable(target, items[0][0]["payload"], preview=preview)
    is_digest = len(items) > 1
    plain, rich, chat = [], [], []
    for data, draft in items:
        card = mail_card(data, draft)
        if c.provider != "smtp":
            summary = draft["chat_fa"] if draft else card["summary"]
            if c.provider == "bale":
                summary = MARKUP.sub(" ", summary)
            lines = [card["title"], summary[:(100 if is_digest else 450)], card["references"][0][1]]
            fixes = chat_fixes(data, c.provider, 0 if is_digest else 890-len("\n".join(lines)))
            if fixes:
                lines.insert(2, fixes)
            if followup(data):
                # One official link per message is enough. The CVE page lists every release.
                lines[1] = card["heading"] + "\n" + lines[1]
                lines[-1] = card["detail"]
            chat.append("\n".join(lines))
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
    digest_title = {"weekly": "گزارش هفتگی آسیب‌پذیری‌ها", "followup": "اصلاحیه‌های رسمی تأییدشده"}.get(
        cadence, "گزارش روزانهٔ آسیب‌پذیری‌ها")
    return mail(target, digest_title if is_digest else card["subject"], "\n\n".join(plain), "".join(rich), preview)
