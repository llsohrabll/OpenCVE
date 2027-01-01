"""Stable Persian v1 wording and layouts. Nothing here comes from a model.

Every line names the claims it states. A message is withheld when a claim has no line,
so an approved condition, caveat or status can never disappear from a shorter format.
"""
import re

from django.utils.html import format_html, format_html_join

from dashboards.insights import VERSIONS
from . import analysis, stable
from .stable import Hold

CHANNELS = {"smtp": "Email · SMTP", "telegram": "Telegram", "bale": "Bale · بله", "element": "Element · Matrix"}
NARRATIVE, CHAT = 450, 900
UNSAFE = set("*_`~[]")  # Bale can treat these as formatting and drop them from a name or version.

# label for titles, short label, noun for chat, verb for email
IMPACT = {
    "CONDITIONAL_REMOTE_CODE_EXECUTION": ("اجرای کد از راه دور", "RCE", "اجرای کد", "کد دلخواه را{run} اجرا کند"),
    "REMOTE_CODE_EXECUTION": ("اجرای کد از راه دور", "RCE", "اجرای کد", "کد دلخواه را{run} اجرا کند"),
    "CODE_EXECUTION": ("اجرای کد", "", "اجرای کد", "کد دلخواه را{run} اجرا کند"),
    "COMMAND_INJECTION": ("تزریق فرمان", "", "اجرای فرمان", "فرمان دلخواه را{run} اجرا کند"),
    "SQL_INJECTION": ("تزریق SQL", "SQLi", "تزریق SQL", "دستور SQL دلخواه را در پایگاه داده اجرا کند"),
    "AUTHENTICATION_BYPASS": ("دور زدن کنترل دسترسی", "", "دور زدن کنترل دسترسی", "سازوکار احراز هویت یا کنترل دسترسی را دور بزند"),
    "PRIVILEGE_ESCALATION": ("افزایش سطح دسترسی", "", "افزایش سطح دسترسی", "سطح دسترسی خود را{gain} افزایش دهد"),
    "PATH_TRAVERSAL": ("پیمایش مسیر", "", "دسترسی به مسیرهای غیرمجاز", "به مسیرهای خارج از پوشه مجاز دسترسی پیدا کند"),
    "SERVER_SIDE_REQUEST_FORGERY": ("جعل درخواست سمت سرور", "SSRF", "جعل درخواست سمت سرور", "سرور را به ارسال درخواست ناخواسته وادار کند"),
    "CROSS_SITE_SCRIPTING": ("اجرای اسکریپت بین‌سایتی", "XSS", "اجرای اسکریپت در مرورگر کاربر", "اسکریپت دلخواه را در مرورگر کاربر اجرا کند"),
    "INFORMATION_DISCLOSURE": ("افشای اطلاعات", "", "افشای اطلاعات", "به اطلاعات محافظت‌شده دسترسی پیدا کند"),
    "DENIAL_OF_SERVICE": ("اختلال در دسترس‌پذیری سرویس", "DoS", "اختلال در دسترس‌پذیری سرویس", "دسترس‌پذیری سرویس را مختل کند"),
}
RUNS = ("CONDITIONAL_REMOTE_CODE_EXECUTION", "REMOTE_CODE_EXECUTION", "CODE_EXECUTION", "COMMAND_INJECTION")
# email clause, chat clause, Bale clause, item to check
CONDITION = {
    "REMOTE_MANAGEMENT_ENABLED_AND_REACHABLE": ("فعال بودن قابلیت مدیریت از راه دور و دسترسی شبکه‌ای به آن",
        "مدیریت از راه دور فعال و از طریق شبکه در دسترس باشد", "مدیریت از راه دور فعال و در دسترس شبکه باشد",
        "وضعیت دسترسی به قابلیت مدیریت از راه دور"),
    "MANAGEMENT_INTERFACE_REACHABLE": ("دسترسی شبکه‌ای به رابط مدیریتی", "رابط مدیریتی از طریق شبکه در دسترس باشد",
        "رابط مدیریتی در دسترس شبکه باشد", "وضعیت دسترسی به رابط مدیریتی"),
    "NON_DEFAULT_CONFIGURATION": ("استفاده از پیکربندی غیرپیش‌فرض", "پیکربندی غیرپیش‌فرض استفاده شده باشد",
        "پیکربندی غیرپیش‌فرض استفاده شده باشد", "تنظیمات فعلی"),
}
ACCESS = {
    "NO_PRIOR_AUTHENTICATION": "بدون احراز هویت",
    "LOW_PRIVILEGES_REQUIRED": "پس از احراز هویت با دسترسی محدود",
    "HIGH_PRIVILEGES_REQUIRED": "پس از احراز هویت با دسترسی سطح بالا",
    "AUTHENTICATION_REQUIRED": "پس از احراز هویت",
}
NO_ACCESS = "نیاز به احراز هویت در منابع بررسی‌شده مشخص نشده است."
REQUIRES = {
    "USER_INTERACTION_REQUIRED": "اقدام کاربر", "ADJACENT_NETWORK_REQUIRED": "دسترسی به شبکه مجاور",
    "LOCAL_ACCESS_REQUIRED": "دسترسی محلی به سامانه", "PHYSICAL_ACCESS_REQUIRED": "دسترسی فیزیکی به دستگاه",
}
PRIVILEGE = {
    "SERVICE_PROCESS_PRIVILEGES": "با سطح دسترسی فرایند سرویس", "ROOT_PRIVILEGES": "با دسترسی root",
    "SYSTEM_PRIVILEGES": "با دسترسی SYSTEM", "CURRENT_USER_PRIVILEGES": "با سطح دسترسی کاربر فعلی",
}
GAIN = {"ROOT_PRIVILEGES": " تا root", "SYSTEM_PRIVILEGES": " تا SYSTEM"}
STATUS = {
    "WORKAROUND_ONLY": "سازنده فقط راهکار موقت اعلام کرده است. این راهکار جایگزین وصله نیست.",
    "VENDOR_NO_FIX": "سازنده برای این شاخه وصله‌ای منتشر نکرده است.",
    "FIX_UNCONFIRMED": "انتشار نسخه اصلاح‌شده برای این شاخه در منابع بررسی‌شده تأیید نشده است.",
}
STATE = {"workaround": "WORKAROUND_ONLY", "no_fix": "VENDOR_NO_FIX", "open": "FIX_UNCONFIRMED"}
OUTDATED = "آخرین بررسی برخی منابع سازنده قدیمی است. پیش از اقدام، اطلاعیه سازنده را دوباره بررسی کنید."
NO_RANGE = "محدوده نسخه‌های مشمول در منابع بررسی‌شده مشخص نشده است"
KEV = "این آسیب‌پذیری در فهرست آسیب‌پذیری‌های دارای سابقه بهره‌برداری CISA ثبت شده است."
NOT_EXPLOITED = "بهره‌برداری فعال {}در منابع بررسی‌شده تأیید نشده است."
DISCLOSURE = "تهیه‌شده با کمک هوش مصنوعی و ارسال خودکار بدون بازبینی انسانی"
ESCALATED = "تغییر شدت — این آسیب‌پذیری از شدت بالا به بحرانی تغییر کرده است."
RESTART = {
    "service": ("پس از به‌روزرسانی، سرویس را دوباره راه‌اندازی کنید.", "سرویس"),
    "system": ("پس از به‌روزرسانی، سامانه را دوباره راه‌اندازی کنید.", "سامانه"),
    "none": ("راه‌اندازی مجدد لازم نیست.", ""),
    "unspecified": ("نیاز به راه‌اندازی مجدد در منبع سازنده مشخص نشده است.", ""),
}
RESTARTS = {"service": "RESTART_AND_VERIFY_RUNNING_VERSION", "system": "RESTART_AND_VERIFY_RUNNING_VERSION",
            "none": "RESTART_NOT_REQUIRED", "unspecified": "RESTART_UNSPECIFIED"}
MIXED = "شرط راه‌اندازی مجدد برای هر شاخه متفاوت است."


def joined(items):
    return "، ".join(items[:-1]) + " و " + items[-1] if len(items) > 1 else "".join(items)


def extent(span, style="email"):
    """style: email repeats the word for version, chat shortens it and element leaves it out."""
    word = "" if style == "element" else "نسخه "
    if "only" in span:
        return word + span["only"]
    if "from" not in span:
        if "before" in span:
            return ("" if style == "element" else "نسخه‌های ") + "پیش از " + span["before"]
        if "through" in span:
            return word + span["through"] + " و نسخه‌های قدیمی‌تر"
        return "همه نسخه‌ها"
    start = "از " + word + span["from"]
    if "before" in span:
        return start + " تا پیش از " + ("نسخه " if style == "email" else "") + span["before"]
    if "through" in span:
        return start + " تا خود " + ("نسخه " if style == "email" else "") + span["through"]
    return start + " به بعد"


def extents(item, style, limit):
    shown = "؛ ".join(extent(r, style) for r in item["ranges"][:limit])
    more = len(item["ranges"]) - limit
    return shown + (f" و {more} محدوده دیگر" if more > 0 else "")


def place(item, style="email"):
    """Where the package runs. Empty when the publisher names no platform."""
    return item["platform"] + (" با معماری " + item["arch"] if item["arch"] else "") if item["platform"] else ""


class Message:
    """Facts and accepted claims, ready to be written in one channel's layout."""

    def __init__(self, f, assessment, base, escalated=False):
        if assessment != stable.canonical(f):
            raise stable.InvalidOutput("The assessment does not belong to this evidence.")
        self.f, self.cid, self.escalated = f, f["cve_id"], escalated
        self.codes = [c["code"] for c in assessment["claims"]]
        self.detail = base.rstrip("/") + "/cve/" + self.cid
        score = f["cvss"]["score"]
        theme = analysis.severity_theme(f | {"record_status": f["status"]})
        if theme not in (analysis.CRITICAL, analysis.HIGH):
            raise Hold("UNSCORED")
        self.critical, self.theme, self.score = theme is analysis.CRITICAL, theme, str(score)
        self.level = "بحرانی" if self.critical else "شدت بالا"
        self.kinds = [c for c in self.codes if c in IMPACT]
        self.limits = [c for c in self.codes if c in CONDITION]
        self.entry = next((c for c in self.codes if c in ACCESS or c == "AUTHENTICATION_UNSPECIFIED"))
        self.right = next((c for c in self.codes if c in PRIVILEGE), None)
        self.products = f["scope"]["products"]
        self.hidden = max(f["scope"]["total"] - len(self.products), 0)
        names = list(dict.fromkeys(p["name"] for p in self.products))
        self.name = " و ".join(names) if len(names) < 3 and not self.hidden else names[0] + " و محصولات دیگر"
        self.entries = f["remedy"]["entries"]
        self.fixes = [e for e in self.entries if e["state"] == "fix"]
        self.values = list(dict.fromkeys((e["fixed"], e["kb"]) for e in self.fixes))
        self.fix_total = f["remedy"]["counts"].get("fix", 0)
        self.single = self.fixes[0] if len(self.values) == 1 and self.fix_total == len(self.fixes) else None
        self.restarts = f["remedy"]["restarts"]
        self.states = [c for c in self.codes if c in STATUS]

    def label(self, short=True):
        parts = [IMPACT[c][0] + (f" ({IMPACT[c][1]})" if short and IMPACT[c][1] else "") for c in self.kinds]
        return joined(parts)

    def source(self):
        pages = [link for e in sorted(self.entries, key=lambda e: e["state"] != "fix") for link in e["links"]]
        return next((href for kind, _, href in pages if kind == "page"), next((href for *_, href in pages),
                    "https://www.cve.org/CVERecord?id=" + self.cid))

    def told(self):
        return [*self.kinds, *self.limits, self.entry, *([self.right] if self.right else [])]

    def scope_code(self):
        return [c for c in self.codes if c.startswith("AFFECTED_")]

    def restart_codes(self):
        return [c for c in self.codes if c.startswith("RESTART_")]

    def exploited(self, tail=""):
        if self.f["kev"]:
            return [(KEV + " تاریخ ثبت — " + self.f["kev"], ["KNOWN_EXPLOITED_CISA"])]
        return [(NOT_EXPLOITED.format(tail), ["EXPLOITATION_UNCONFIRMED"])]

    def needs(self):
        found = [c for c in self.codes if c in REQUIRES]
        return [("شرایط لازم", joined([REQUIRES[c] for c in found]), found)] if found else []

    # Chat layouts

    def sentence(self, style):
        """One fixed sentence pattern per channel, with conditions always in the same sentence."""
        access = " " + ACCESS[self.entry] if self.entry in ACCESS else ""
        alone = len(self.kinds) == 1
        names = [IMPACT[c][0 if style == "element" and c in RUNS[:2] else 2] for c in self.kinds]
        pause = " " if self.entry == "NO_PRIOR_AUTHENTICATION" or not access else "، "
        right = pause + PRIVILEGE[self.right] if self.right and self.kinds[0] in RUNS and alone else ""
        body = joined(names) + access + right
        when = joined([CONDITION[c][2 if style == "bale" else 1] for c in self.limits])
        text = (body + " در صورتی ممکن است که " + when + "." if when and style == "element" else
                ("اگر " + when + "، " if when else "") + body + " ممکن است.")
        if self.right and not right:
            text += (" این دسترسی" + GAIN[self.right] + " قابل افزایش است." if not set(self.kinds) & set(RUNS)
                     else " اجرای کد یا فرمان " + PRIVILEGE[self.right] + " انجام می‌شود.")
        return text + (" " + NO_ACCESS if self.entry not in ACCESS else "")

    def scope(self, style, limit):
        """Say how many products or ranges are left out, and where the full list is."""
        label = {"telegram": "دامنه اثر", "bale": "بسته مشمول", "element": "نسخه‌های مشمول"}[style]
        rows, count = [], self.f["scope"]["total"]
        for item in self.products[:limit]:
            where = place(item)
            if style == "element":
                rows.append(" / ".join(filter(None, [item["platform"], item["arch"], item["component"]])) or item["name"])
                rows.append(label + " — " + (extents(item, style, limit) or NO_RANGE))
                continue
            product = item["component"] + (" در " + where if where else "") if item["component"] else item["name"]
            if style == "telegram" and item["component"]:
                product = "بسته " + product
            shown = label if item["component"] or style != "bale" else "محصول مشمول"
            rows.append(shown + " — " + product + "، " + (extents(item, style, limit) or NO_RANGE))
        if count > limit:
            rows.append(f"فهرست کامل ({count} مورد) — " + self.detail)
        elif any(len(p["ranges"]) > limit for p in self.products):
            rows.append("فهرست کامل نسخه‌ها — " + self.detail)
        return [(row, self.scope_code()) for row in rows]

    def action(self, style, limit):
        label = "اقدام لازم" if style == "bale" else "اقدام"
        fixed, rows = ["EXPLICIT_PACKAGE_FIX"] if self.fixes else [], []
        restart = self.restarts[0] if len(self.restarts) == 1 else ""
        again = RESTART[restart][1] if restart else ""
        note = "" if again else " " + RESTART[restart][0] if restart else " " + MIXED
        if self.single:
            version, kb = self.single["fixed"], self.single["kb"]
            noun = "بسته" if self.single["component"] else "محصول"
            if style == "bale":
                head = "به‌روزرسانی به نسخه " + version + (" با وصله " + kb if kb else "") if version else "نصب وصله " + kb
                text = (f"{head}، راه‌اندازی مجدد {again} و بررسی نسخه در حال اجرا" if again else f"{head} و بررسی نسخه در حال اجرا." + note)
            else:
                goal = (f"{noun} را به نسخه {version}" + (f" با وصله {kb}" if kb else "") if version else f"وصله {kb} را")
                verb = " به‌روزرسانی کنید" if version else " نصب کنید"
                text = (goal + verb + (f"، {again} را دوباره راه‌اندازی و نسخه در حال اجرا را بررسی کنید." if again and style == "telegram" else
                        f". پس از راه‌اندازی مجدد {again}، نسخه در حال اجرا را بررسی کنید." if again else
                        " و نسخه در حال اجرا را بررسی کنید." + note))
            rows.append((label + " — " + text, fixed + self.restart_codes()))
        elif self.fixes:
            rows.append((label + " — نسخه اصلاح‌شده همان محصول و شاخه را نصب و نسخه در حال اجرا را بررسی کنید." + (
                " پس از به‌روزرسانی، " + again + " را دوباره راه‌اندازی کنید." if again else note), fixed + self.restart_codes()))
            for item in self.fixes[:limit]:
                name = " · ".join(filter(None, [item["component"] or item["name"], item["branch"]]))
                rows.append(("• " + name + " — " + " · ".join(filter(None, [item["fixed"], item["kb"]])), fixed))
            if self.fix_total > limit:
                rows.append((f"فهرست کامل ({self.fix_total} اصلاحیه) — " + self.detail, fixed))
        only = len(self.states) == 1 and not self.fixes
        for code in self.states:
            text = "وضعیت اصلاحیه — " + STATUS[code]
            rows.append((text if only else text.replace("این شاخه", "برخی شاخه‌ها"), [code]))
        if "PUBLISHER_DATA_OUTDATED" in self.codes:
            rows.append((OUTDATED, ["PUBLISHER_DATA_OUTDATED"]))
        return rows

    def head(self, style):
        short = next((IMPACT[c][1] for c in self.kinds if IMPACT[c][1]), "") if len(self.kinds) == 1 else ""
        number = "CVSS " + str(self.f["cvss"]["version"]) + " — " + self.score
        mark, alarm = self.theme.marker, "هشدار امنیتی بحرانی" if self.critical else "هشدار امنیتی با شدت بالا"
        if style == "telegram":
            return [f"{mark} {self.level} | {self.cid} | {number}", f"{self.name} | {self.label()}"]
        if style == "bale":
            return [f"{mark} {alarm}", f"{self.cid} | {number}", f"آسیب‌پذیری {self.label()} در {self.name}"]
        return [f"{mark} {self.level} | {self.name} | {short or self.label(False)}", f"{self.cid} | {number}"]

    def chat(self, style):
        """Try the full layout, then the approved short one. Never cut a line to fit."""
        for limit in (3, 1):
            scope, action = self.scope(style, limit), self.action(style, limit)
            story = [(self.sentence(style), self.told()), *((f"{a} — {b}", codes) for a, b, codes in self.needs()),
                     *scope, *action, *self.exploited()]
            # Product, version and link rows are data. They count towards the whole message only.
            prose = [line for line, _ in story if line not in [s for s, _ in scope] and not line.startswith(("• ", "فهرست کامل"))]
            lines = [*((line, self.kinds) for line in self.head(style)),
                     *([(ESCALATED, [])] if self.escalated else []),
                     *story, (self.source(), []), (DISCLOSURE, [])]
            text = "\n\n".join(line for line, _ in lines)
            if len("\n".join(prose)) <= NARRATIVE and len(text) <= CHAT:
                break
        else:
            raise Hold("TOO_LONG")
        if style == "bale" and UNSAFE & set(text):
            raise Hold("CHANNEL_UNSAFE")
        return {"text": ordered(text)}, lines

    # Email layout

    def email(self):
        alarm = "هشدار امنیتی بحرانی" if self.critical else "هشدار امنیتی با شدت بالا"
        many = len(self.kinds) > 1
        run = " " + PRIVILEGE[self.right] if self.right in PRIVILEGE else ""
        verbs = [IMPACT[c][3].format(run=run, gain=GAIN.get(self.right, "")) for c in self.kinds]
        intro = (f"در {self.name} یک آسیب‌پذیری با پیامدهای احتمالی {self.label()} شناسایی شده است. " if many else
                 f"در محصول {self.name} یک آسیب‌پذیری {self.label()} شناسایی شده است. ")
        if self.limits:
            intro += "در صورت " + joined([CONDITION[c][0] for c in self.limits]) + "، "
        intro += "مهاجم می‌تواند " + (ACCESS[self.entry] + "، " if self.entry in ACCESS else "") + " یا ".join(verbs) + "."
        if self.entry not in ACCESS:
            intro += " " + NO_ACCESS
        out = [("head", f"{self.theme.marker} {alarm}", "", []), ("p", "تیم محترم زیرساخت،", "", [])]
        if self.escalated:
            out.append(("row", *ESCALATED.split(" — "), []))
        out += [("p", intro, "", self.told()), *(("row", a, b, codes) for a, b, codes in self.needs()),
                ("title", "وصله‌ها و پیوندهای رسمی", "", []), *self.remedies(),
                ("link", "مشاهده جزئیات در Nightwatch", self.detail, []), ("title", "مشخصات آسیب‌پذیری", "", []),
                ("row", "شناسه", self.cid, []),
                ("row", "شدت", ("بحرانی" if self.critical else "بالا") + f"، امتیاز {self.score} بر اساس CVSS {self.f['cvss']['version']}", [])]
        places = list(dict.fromkeys(filter(None, map(place, self.products))))
        if places:
            out.append(("row", "محیط مشمول", joined(places), self.scope_code()))
        for item in self.products:
            name = item["component"] or item["name"]
            if item["component"] and len({p["name"] for p in self.products}) > 1:
                name += " از " + item["name"]
            out.append(("row", "بسته آسیب‌پذیر" if item["component"] else "محصول آسیب‌پذیر",
                        name + (" در شاخه " + item["branch"] if item["branch"] else "") + "، " + (extents(item, "email", 12) or NO_RANGE),
                        self.scope_code()))
        if self.hidden:
            out.append(("p", f"{self.hidden} محصول دیگر در Nightwatch فهرست شده است.", "", self.scope_code()))
        if self.fixes:
            out.append(("p", "انتشار اصلاحیه به‌تنهایی نشان نمی‌دهد که سامانه‌های سازمان به‌روزرسانی شده‌اند.", "", ["EXPLICIT_PACKAGE_FIX"]))
        out += [("title", "اقدامات پیشنهادی", "", []), *self.steps(), ("title", "وضعیت بهره‌برداری", "", []),
                *(("p", text, "", codes) for text, codes in self.exploited("از این آسیب‌پذیری ")),
                ("p", DISCLOSURE, "", []), ("p", "واحد پایش امنیت | Nightwatch", "", [])]
        subject = f"[Nightwatch] {self.level} | {self.cid} | {self.label(False)} در {self.name}"
        return subject, out

    def remedies(self):
        seen = set()
        for item in self.entries:
            name = ("بستهٔ " + item["component"] if item["component"] else "محصول " + item["name"])
            name += (" در شاخهٔ " + item["branch"] if item["branch"] else "") + (" برای " + place(item) if place(item) else "")
            fix = item["state"] == "fix"
            code = ["EXPLICIT_PACKAGE_FIX" if fix else STATE[item["state"]]]
            yield "item", name, "", code
            if item["fixed"]:
                yield "row", "نسخهٔ اصلاح‌شده", item["fixed"], code
            if item["kb"]:
                yield "row", "شناسهٔ وصله", item["kb"], code
            if fix:
                yield "p", RESTART[item["restart"]][0], "", [RESTARTS[item["restart"]]]
            else:
                yield "row", "وضعیت اصلاحیه", STATUS[code[0]], code
            for kind, label, href in item["links"]:
                if href not in seen:
                    seen.add(href)
                    yield "link", ("اطلاعیهٔ رسمی سازنده" if kind == "page" else "صفحهٔ رسمی وصله") + f" ({label})", href, []
        if not self.entries:
            yield "row", "وضعیت اصلاحیه", STATUS["FIX_UNCONFIRMED"], ["FIX_UNCONFIRMED"]
        more = self.f["remedy"]["total"] - len(self.entries)
        if more > 0:
            yield "p", f"{more} مورد دیگر در Nightwatch فهرست شده است. وضعیت اصلاحیه هر شاخه را جداگانه بررسی کنید.", "", [
                *self.states, *self.restart_codes(), *(["EXPLICIT_PACKAGE_FIX"] if self.fix_total else [])]
        if "PUBLISHER_DATA_OUTDATED" in self.codes:
            yield "p", OUTDATED, "", ["PUBLISHER_DATA_OUTDATED"]
        if not seen:
            yield "link", "رکورد رسمی CVE", self.source(), []

    def steps(self):
        package = any(p["component"] for p in self.products)
        checks = ["نسخه بسته" if package else "نسخه محصول", *(["معماری سامانه"] if any(p["arch"] for p in self.products) else []),
                  *(CONDITION[c][3] for c in self.limits)]
        items = [(joined(checks) + " را بررسی کنید.", self.limits)]
        before = "در سامانه‌های مشمول، پس از آزمون سازگاری و تأیید تغییر، "
        if self.single:
            version, kb = self.single["fixed"], self.single["kb"]
            what = ("بسته" if self.single["component"] else "محصول") + " را به نسخه " + version + " به‌روزرسانی کنید." if version else ""
            items.append((before + (what or "وصله " + kb + " را نصب کنید."), ["EXPLICIT_PACKAGE_FIX"]))
        elif self.fixes:
            items.append((before + "نسخه اصلاح‌شده مربوط به همان محصول و شاخه را نصب کنید.", ["EXPLICIT_PACKAGE_FIX"]))
        if self.fixes:
            verify = "نسخه در حال اجرا را برای تأیید رفع آسیب‌پذیری بررسی کنید."
            kind = self.restarts[0] if len(self.restarts) == 1 else ""
            again = RESTART[kind][1] if kind else ""
            items.append(((again + " را دوباره راه‌اندازی کنید و " if again else
                           "نیاز به راه‌اندازی مجدد را در اطلاعیه سازنده بررسی کنید. سپس " if kind == "unspecified" else
                           "شرط راه‌اندازی مجدد هر شاخه را رعایت کنید و " if not kind else "") + verify, self.restart_codes()))
        elif "WORKAROUND_ONLY" in self.states:
            items.append((before + "راهکار موقت سازنده را اعمال کنید.", ["WORKAROUND_ONLY"]))
        if self.states:
            items.append((("برای شاخه‌های بدون اصلاحیه، اطلاعیه سازنده را پیگیری کنید." if self.fixes else
                           "اطلاعیه سازنده را تا زمان تأیید اصلاحیه پیگیری کنید."), self.states))
        return [("step", text, str(i), codes) for i, (text, codes) in enumerate(items, 1)]


def plain(blocks):
    """Every link target is printed in full below its label."""
    text = ""
    for kind, a, b, _ in blocks:
        line = {"row": f"{a} — {b}", "link": f"{a}\n{b}", "step": f"{b}. {a}"}.get(kind, a)
        text += ("" if not text else "\n" if kind == "step" and b != "1" else "\n\n") + line
    return text


WORD = r"[A-Za-z0-9](?:[A-Za-z0-9._/:+~&@#'-]*[A-Za-z0-9+])?"
LATIN = re.compile(rf"({WORD}(?: {WORD}| \({WORD}(?: {WORD})*\))*)")


MARK = "\u200e"


def ordered(text):
    """After a Persian letter, 4.2.7-3 is displayed as 3-4.2.7. One invisible mark keeps its order in plain text.

    Links are copied unchanged, because a mark inside an address would break it.
    """
    def mark(m):
        return MARK + m[0] if m[0][0].isdigit() and re.search(r"[^0-9.,:/]", m[0]) else m[0]
    return "".join(part if i % 2 else LATIN.sub(mark, part) for i, part in enumerate(re.split(r"(https?://\S+)", text)))


def latin(text):
    """Keep a whole Latin name or version in reading order inside Persian prose."""
    return format_html_join("", "{}", ((format_html('<bdi dir="ltr">{}</bdi>', part) if i % 2 else part,)
                                       for i, part in enumerate(LATIN.split(text))))


def html(blocks, theme):
    from django.template.loader import render_to_string
    rows = [dict(kind=kind, a=latin(a), b=b if kind == "link" else latin(b)) for kind, a, b, _ in blocks]
    return render_to_string("operations/stable_email.html", {"blocks": rows, "t": theme})


def covered(codes, lines):
    """Map each line to its claims. Withhold the channel if a claim is not stated anywhere."""
    if set(codes) - {code for _, stated in lines for code in stated}:
        raise Hold("SCOPE_UNCLEAR")
    return [[ordered(text), list(stated)] for text, stated in lines if stated]


def render(f, assessment, provider, base, escalated=False):
    """Return one frozen payload and its claim map. Raise Hold when this channel cannot say it all."""
    if provider not in CHANNELS:
        raise ValueError("Unknown channel.")
    item = Message(f, assessment, base, escalated)
    if provider != "smtp":
        payload, lines = item.chat(provider)
        return payload, covered(item.codes, lines)
    subject, blocks = item.email()
    lines = [(subject, item.kinds), *((f"{a} — {b}" if kind == "row" else a, codes) for kind, a, b, codes in blocks)]
    return dict(subject=ordered(subject), text=ordered(plain(blocks)), html=html(blocks, item.theme)), covered(item.codes, lines)


# Corrections

COMPANY = {"debian": "پروژه Debian"}


def correction(cve_id, name, company, entries, link):
    """Withdraw a fix that an earlier message named. A replacement is never guessed."""
    lines = [f"⚠️ اصلاح اطلاعیه | {cve_id}"]
    for item in entries:
        target = ("بسته " + item["component"] if item["component"] else "محصول " + item["name"])
        branch = item["branch"] if not item["previous"].startswith(item["branch"]) else ""  # 4.2 is clear from 4.2.7-3.
        target += (" در شاخه " + branch if branch else "") + (" برای " + place(item) if place(item) else "")
        lines.append(f"{company} تأیید رفع آسیب‌پذیری در نسخه {item['previous']} از {target} را پس گرفته است.")
    lines += ["برای تأیید رفع این آسیب‌پذیری به نصب نسخه یادشده اتکا نکنید. وضعیت سامانه‌های مشمول را دوباره بررسی کنید. "
              "نسخه جایگزین در منابع بررسی‌شده تأیید نشده است.", link]
    return dict(subject=f"[Nightwatch] اصلاح اطلاعیه | {cve_id} | بازبینی اصلاحیه {name}", text=ordered("\n\n".join(lines)))


assert set(stable.CLAIMS) == {*IMPACT, *CONDITION, *ACCESS, *REQUIRES, *PRIVILEGE, *STATUS, *RESTARTS.values(), "AUTHENTICATION_UNSPECIFIED",
    "AFFECTED_PACKAGE_RANGE", "AFFECTED_PRODUCT_WITHOUT_RANGE", "EXPLICIT_PACKAGE_FIX", "PUBLISHER_DATA_OUTDATED",
    "KNOWN_EXPLOITED_CISA", "EXPLOITATION_UNCONFIRMED"}, "Every claim needs reviewed Persian wording."
