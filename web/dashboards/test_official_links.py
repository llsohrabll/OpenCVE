"""Official fixes in Persian AI emails. Synthetic publisher rows and a captured message only."""
import re
from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase
from django.urls import reverse
from django.utils.timezone import now

from dashboards import test_auto_smtp, test_intelligence
from dashboards.ai import contract
from dashboards.ai.models import AIRun
from dashboards.notify import jobs, providers, render
from dashboards.notify.models import Channel, Dispatch, NoticeReview, NoticeRoute, Recipient
from dashboards.remediation import briefing
from dashboards.remediation.vendor_models import OfficialPatch, VendorFeed, VendorRevision
from dashboards.remediation.vendors import normalized_row

CID = "CVE-2026-80001"
X64 = "Windows 11 Version 24H2 for x64-based Systems"
ARM = "Windows 11 Version 24H2 for ARM64-based Systems"
SUPPORT = "https://support.microsoft.com/help/7000001"
CATALOG = "https://www.catalog.update.microsoft.com/Search.aspx?q=KB7000001"
MSRC = "https://msrc.microsoft.com/update-guide/vulnerability/" + CID
DEBIAN = "https://security-tracker.debian.org/tracker/" + CID


def windows(**changes):
    return dict(dict(cve=CID, vendor="Microsoft", identity="90001", product=X64, branch="Windows build 10.0.26100",
                     fixed="10.0.26100.100", kb="KB7000001", advisory="2026-Jan", url=SUPPORT, action="update",
                     restart=True, extra={"catalog": CATALOG}), **changes)


def debian(**changes):
    return dict(dict(cve=CID, vendor="Debian", identity="openssh", product="openssh", branch="bookworm",
                     fixed="1:9.2p1-2+deb12u3", advisory=CID, url=DEBIAN, action="update"), **changes)


def publish(key, *rows):
    """Replace a feed's current revision using the same row checks as a real import."""
    source = key.split(":")[0]
    feed, _ = VendorFeed.objects.get_or_create(key=key, defaults={"source": source})
    revision = VendorRevision.objects.create(feed=feed, digest="0"*64, payload_sha256="0"*64, previous=feed.current,
                                             url="https://example.org/", total=len(rows))
    items = [normalized_row(source, row) for row in rows]
    for item in items:
        item.revision = revision
    OfficialPatch.objects.bulk_create(items)
    feed.current, feed.checked, feed.error = revision, now(), ""
    feed.save()
    return feed


def record():
    return dict(contract.SAMPLE, cve_id=CID, record_status="published")


def compose(data, provider="smtp"):
    channel = Channel(provider=provider, config={"sender": "preview@example.org"})
    target = Recipient(channel=channel, canonical="preview@example.org")
    return render.build(target, [(data, test_intelligence.detailed(CID))], preview=True)


def parts(msg):
    return msg.get_body().get_content(), msg.get_body(("plain",)).get_content()


class OfficialLinkTests(TestCase):
    def test_msg_04_each_release_keeps_its_own_links(self):
        publish("msrc:2026-Jan", windows(),
                windows(identity="90002", product=ARM, fixed="", kb="", url=MSRC, action="review", restart=None, extra={}))
        publish("debian:openssh", debian())
        html, plain = parts(compose(briefing.attach(record())))
        rows = {e["product"]: e for e in briefing.section(CID)["entries"]}
        self.assertEqual([href for _, href in rows["Microsoft · " + X64]["links"]], [SUPPORT, CATALOG, MSRC])
        self.assertEqual([href for _, href in rows["Microsoft · " + ARM]["links"]], [MSRC])
        self.assertEqual(rows["Microsoft · " + ARM]["status"], briefing.STATUS[briefing.OPEN])
        self.assertEqual(rows["Debian · openssh"]["links"], [["Debian · " + CID, DEBIAN]])
        # AI-11: every clickable patch target is printed beside its label in the plain part.
        block = html.split("وصله‌ها و پیوندهای رسمی")[1].split("مشاهده جزئیات در Nightwatch")[0]
        targets = re.findall(r'href="(https://[^"]+)"', block)
        self.assertEqual(set(targets), {SUPPORT, CATALOG, MSRC, DEBIAN})
        for href in targets:
            self.assertIn(" · " + href, plain)
        self.assertEqual((html.count("KB7000001</bdi></div>"), plain.count("شناسهٔ وصله · KB7000001")), (1, 1))
        self.assertIn('<bdi dir="ltr">' + X64.join(["Microsoft · ", "</bdi>"]), html)
        self.assertLess(plain.index("وصله‌ها و پیوندهای رسمی"), plain.index("شرایط اثرگذاری"))
        self.assertIn("راه‌اندازی مجدد سیستم لازم است.", plain)

    def test_ai_07_mitigation_and_open_branches_are_not_fixes(self):
        publish("debian:openssh", debian(action="no_fix", fixed=""),
                debian(action="workaround", branch="trixie", fixed="1:10.0"),
                debian(action="review", branch="sid", fixed="1:10.1"))
        found = briefing.section(CID)
        self.assertEqual([e["state"] for e in found["entries"]], ["workaround", "no_fix", "open"])
        for item in found["entries"]:
            self.assertEqual((item["fixed"], item["kb"], item["restart"]), ("", "", ""))
        html, plain = parts(compose(briefing.attach(record())))
        for body in (html, plain):
            self.assertNotIn("نسخهٔ اصلاح‌شده", body)
            self.assertNotIn("1:10", body)
            self.assertIn(briefing.STATUS["workaround"], body)

    def test_ai_04_unexpected_targets_are_text_only(self):
        publish("msrc:2026-Jan", windows(url="https://support.microsoft.com/help/7999999",
                                         extra={"catalog": "https://example.org/?q=KB7000001"}))
        publish("debian:openssh", debian(url="https://security-tracker.debian.org/tracker/CVE-2026-1"),
                debian(branch="trixie", url=DEBIAN + "?next=https://example.org"))
        html, plain = parts(compose(briefing.attach(record())))
        for bad in ("7999999", "example.org/?q", "CVE-2026-1<", "tracker/CVE-2026-1\n", "next="):
            self.assertNotIn(bad, html + plain)
        self.assertIn("شناسهٔ وصله · KB7000001", plain)

    def test_every_publisher_page_matches_its_adapter(self):
        broadcom = ("https://support.broadcom.com/web/ecx/support-content-notification/-/external/"
                    "content/SecurityAdvisories/0/25390")
        for source, advisory, url in [
            ("redhat", "RHSA-2026:4312", "https://access.redhat.com/errata/RHSA-2026:4312"),
            ("redhat", CID, "https://access.redhat.com/security/cve/" + CID),
            ("cisco", "cisco-sa-sdwan-webauth-xr8beuuU", "https://sec.cloudapps.cisco.com/security/center/content/"
             "CiscoSecurityAdvisory/cisco-sa-sdwan-webauth-xr8beuuU"),
            ("fortinet", "FG-IR-24-015", "https://fortiguard.fortinet.com/psirt/FG-IR-24-015"),
            ("paloalto", CID, "https://security.paloaltonetworks.com/" + CID),
            ("vmware", "VMSA-2025-0004", broadcom), ("juniper", "JSA103163", "https://supportportal.juniper.net/JSA103163"),
        ]:
            with self.subTest(source=source, advisory=advisory):
                row = OfficialPatch(cve=CID, advisory=advisory, url=url)
                self.assertEqual([href for _, href in briefing.links(source, row, "fix")], [url])
                row.url = url + "/other"
                self.assertEqual(briefing.links(source, row, "fix"), [])

    def test_disabled_sources_leave_the_email_unchanged(self):
        before = parts(compose(record()))
        self.assertIsNone(briefing.section(CID))
        self.assertEqual(parts(compose(briefing.attach(record()))), before)
        publish("debian:openssh", debian())
        VendorFeed.objects.update(enabled=False)
        self.assertEqual(parts(compose(briefing.attach(record()))), before)
        VendorFeed.objects.update(enabled=True)
        withdrawn = dict(record(), record_status="withdrawn")
        self.assertIs(briefing.attach(withdrawn), withdrawn)
        # Chat messages and the evidence digest keep their current meaning.
        for provider in ("telegram", "bale"):
            self.assertEqual(compose(briefing.attach(record()), provider), compose(record(), provider))
        source = record()
        digest = contract.digest(source)
        briefing.attach(source)
        self.assertEqual(contract.digest(source), digest)

    def test_stale_missing_and_long_results(self):
        feed = publish("debian:openssh", debian(product="<b>openssh</b>"),
                       *(debian(branch=f"release-{i}") for i in range(10)))
        found = briefing.section(CID)
        self.assertEqual((len(found["entries"]), found["more"]), (8, 3))
        html, _ = parts(compose(briefing.attach(record())))
        self.assertIn("&lt;b&gt;openssh", html)
        VendorFeed.objects.filter(pk=feed.pk).update(checked=now()-timedelta(hours=37))
        found = briefing.section(CID)
        self.assertEqual((found["entries"], found["outdated"]), ([], True))
        self.assertEqual(found["unconfirmed"], briefing.STATUS[briefing.OPEN])
        _, plain = parts(compose(briefing.attach(record())))
        self.assertNotIn("deb12u3", plain)
        self.assertEqual(briefing.section("CVE-2026-99999")["unconfirmed"], briefing.STATUS[briefing.OPEN])


class AutomaticDelivery(TestCase):
    base = test_auto_smtp.AutomaticEmailTests
    for name in ("prepare", "consent", "post", "save", "match", "setUp", "preview", "authorize", "generate"):
        locals()[name] = getattr(base, name)
    del base, name

    def deliver(self):
        Channel.objects.update(available_at=now())
        with patch.object(providers, "contact", return_value="soc@example.org") as contact:
            self.assertTrue(jobs.process())
        return contact

    def test_msg_14_withdrawn_fix_is_absent_at_delivery(self):
        publish("msrc:2026-Jan", windows())
        self.generate()
        publish("msrc:2026-Jan", windows(fixed="", kb="", url=MSRC, action="review", restart=None, extra={}))
        msg = self.deliver().call_args.args[2]
        for body in parts(msg):
            self.assertNotIn("KB7000001", body)
            self.assertIn(briefing.STATUS[briefing.OPEN], body)
        self.assertEqual(Dispatch.objects.get().state, "accepted")

    def test_confirmed_fix_reaches_the_automatic_email_and_rule_preview(self):
        publish("msrc:2026-Jan", windows())
        self.generate()
        page = self.preview()
        self.assertContains(page, "Official fixes shown in the email · " + CID)
        self.assertContains(page, SUPPORT)
        html, plain = parts(self.deliver().call_args.args[2])
        self.assertIn(f'href="{SUPPORT}"', html)
        self.assertIn("KB7000001 · " + SUPPORT, plain)
        self.assertNotIn(self.org.name, html.split("وصله‌ها و پیوندهای رسمی")[1])


class ReviewedDelivery(TestCase):
    base = test_intelligence.IntelligenceTests
    for name in ("setUp", "save", "post", "prepare", "consent", "enroll", "match"):
        locals()[name] = getattr(base, name)
    del base, name

    def test_approval_covers_the_fixes_that_were_shown(self):
        from django.core.management import call_command
        from dashboards.ai import transport
        publish("msrc:2026-Jan", windows())
        self.prepare()
        self.enroll(self.project)
        self.match()
        with patch.object(transport, "request", return_value=test_intelligence.reply(CID)):
            call_command("ai_worker", once=True)
        run = AIRun.objects.get(kind="preview")
        channel = Channel.objects.create(organization=self.org, name="Lab", provider="smtp", operator=self.user,
                                         config={"sender": "test@example.org"}, health="healthy")
        target = Recipient.objects.create(channel=channel, address="soc@example.org", canonical="soc@example.org",
                                          alias="SOC", verified=now(), enabled=True)
        target.projects.add(self.project)
        rule = NoticeRoute.objects.create(project=self.project, mode="review", recipient=target, active=True,
            policy_revision=self.policy.revision, owner=self.user, reviewer=self.user)
        url = reverse("organization_notifications", args=[self.org.name])
        fields = {"tab": "review", "run": run.pk, "route": rule.pk}

        def approve(page, version):
            return self.client.post(url, dict(fields, action="approve", org=self.org.pk,
                                              proof=page.context["proof"], version=version))

        page = self.client.get(url, fields)
        self.assertContains(page, SUPPORT)
        # The fix changes while the reviewer is still reading. Nothing is queued.
        publish("msrc:2026-Jan", windows(fixed="10.0.26100.200"))
        approve(page, "0")
        self.assertFalse(Dispatch.objects.exists())
        approve(self.client.get(url, fields), "0")
        self.assertEqual(Dispatch.objects.get().state, "queued")
        # The fix is withdrawn after approval. The stale draft is held back, then reviewed again.
        publish("msrc:2026-Jan", windows(fixed="", kb="", url=MSRC, action="review", restart=None, extra={}))
        with patch.object(providers, "contact", return_value=target.address) as contact:
            jobs.process()
            contact.assert_not_called()
            stale = Dispatch.objects.get()
            self.assertEqual((stale.state, stale.unique_key), ("canceled", None))
            self.assertIn("Official patch information changed", stale.note)
            approve(self.client.get(url, fields), str(NoticeReview.objects.latest("version").version))
            Channel.objects.update(available_at=now())
            jobs.process()
            contact.assert_called_once()
        self.assertNotIn("KB7000001", "".join(parts(contact.call_args.args[2])))
        self.assertEqual(Dispatch.objects.filter(state="accepted").count(), 1)
