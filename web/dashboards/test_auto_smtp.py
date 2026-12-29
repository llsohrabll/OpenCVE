"""Exercise the real AI-to-notification handoff with synthetic data and fake transports."""
import os
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse
from django.utils.timezone import now

from dashboards import test_intelligence as fixtures
from dashboards.ai import contract, transport
from dashboards.ai.models import AIDraftRule
from dashboards.notify import auto_email, jobs, providers, smart
from dashboards.notify.models import Channel, Dispatch, NoticeReview, NoticeRoute, Recipient


class AutomaticEmailTests(TestCase):
    prepare = fixtures.IntelligenceTests.prepare
    consent = fixtures.IntelligenceTests.consent
    post = fixtures.IntelligenceTests.post
    save = fixtures.IntelligenceTests.save
    match = fixtures.IntelligenceTests.match

    def setUp(self):
        fixtures.IntelligenceTests.setUp(self)
        self.settings_data["daily_limit"] = 10
        self.ep = self.prepare()
        self.assertEqual(self.post("start_drafts", "projects", project=self.project.pk, consent="yes",
            automation_only="yes", consent_token=self.consent(self.project)).status_code, 302)
        env = patch.dict(os.environ, NOTIFY_SECRET_KEY=Fernet.generate_key().decode())
        env.start()
        self.addCleanup(env.stop)
        self.channel = Channel.objects.create(organization=self.org, name="Lab", operator=self.user, provider="smtp",
            health="healthy", checked=now(), config=dict(auth="relay", host="relay.example.org", port=25,
                ip="10.1.1.4", security="starttls", sender="alerts@example.org"))
        self.channel.credential = providers.seal(self.channel, "")
        self.channel.save()
        self.recipient = Recipient.objects.create(channel=self.channel, alias="SOC", address="soc@example.org",
            canonical="soc@example.org", enabled=True, verified=now())
        self.recipient.projects.add(self.project)
        self.notice_url = reverse("organization_notifications", args=[self.org.name]) + "?tab=automation"
        self.params = dict(org=self.org.pk, project=self.project.pk, recipient=self.recipient.pk,
            timezone="UTC", daily_at="08:30", weekday=0, kev="off", critical=auto_email.ACTION,
            high=auto_email.ACTION, medium="off", low="off", unknown="off")

    def preview(self):
        return self.client.post(self.notice_url, dict(self.params, action="preview_auto"))

    def authorize(self):
        page = self.preview()
        self.assertContains(page, "without individual approval")
        response = self.client.post(self.notice_url, dict(self.params, action="save_auto",
            preview_token=page.context["token"], authorize="yes", authorize_email="yes"))
        self.assertEqual(response.status_code, 302)
        return NoticeRoute.objects.get()

    def generate(self, reply=None):
        route = self.authorize()
        cve = self.match()
        jobs.scan(route)
        with patch.object(transport, "request", return_value=reply or fixtures.reply(cve.cve_id)):
            call_command("ai_worker", once=True)
        jobs.scan(route)
        return route

    def test_confirmed_automation_processes_both_bands_with_anonymous_relay(self):
        preset = self.client.get(self.notice_url + "&preset=high-email")
        form = preset.context["auto_form"]
        self.assertEqual(form["critical"].value(), auto_email.ACTION)
        self.assertEqual(form["high"].value(), auto_email.ACTION)
        self.assertFalse(form["updates"].value())
        route = self.authorize()
        self.assertIsNone(route.reviewer_id)
        critical = self.match(score="9.0")
        high = self.match("CVE-2026-80002", score="7.0")
        self.match("CVE-2026-80003", score="6.9")
        with patch.object(providers, "PinnedSMTP") as smtp:
            server = smtp.return_value
            server.connect.return_value = (220, b"ready")
            jobs.maintain()
            self.assertFalse(Dispatch.objects.exists())
            # The two CVEs can share a timestamp. Reply to the actual request.
            def respond(*args, **kwargs):
                prompt = args[1]["messages"][1]["content"]
                return fixtures.reply(critical.cve_id if critical.cve_id in prompt else high.cve_id)

            with patch.object(transport, "request", side_effect=respond) as model:
                call_command("ai_worker", once=True)
                call_command("ai_worker", once=True)
                self.assertEqual(model.call_count, 2)
            self.assertFalse(Dispatch.objects.exists())
            with patch.dict(os.environ, AI_SECRET_KEY="", AI_DESTINATIONS=""):
                NoticeRoute.objects.update(scanned=now()-timedelta(minutes=4))
                jobs.maintain()
                jobs.scan(NoticeRoute.objects.get())
                self.assertEqual(Dispatch.objects.count(), 2)
                for _ in range(2):
                    Channel.objects.update(available_at=now())
                    self.assertTrue(jobs.process())
            server.login.assert_not_called()
            self.assertEqual(server.starttls.call_count, 2)
            self.assertEqual(server.send_message.call_count, 2)
            self.assertFalse(NoticeReview.objects.exists())
            self.assertSetEqual(set(Dispatch.objects.filter(state="accepted").values_list("cve_id", flat=True)),
                                {critical.cve_id, high.cve_id})
            for call in server.send_message.call_args_list:
                self.assertEqual(call.kwargs["to_addrs"], [self.recipient.address])
                msg = call.args[0]
                self.assertIn("بدون بازبینی انسانی", msg.get_body().get_content())
                self.assertIn("نسخه را بررسی کنید", msg.get_body(preferencelist=("plain",)).get_content())

    def test_kev_and_update_events_respect_the_authorized_severity_bands(self):
        route = self.authorize()
        when = now()
        row = SimpleNamespace(latest=when, matches=[{"event_times": {"kev": when, "score": when}}])
        for score in [10, 9.0, 8.9, 7.0, 6.9, 3.9, 0, None]:
            with self.subTest(score=score):
                record = {"record_status": "published", "kev": {"dateAdded": when.date().isoformat()},
                          "cvss": {"score": score}}
                expected = auto_email.ACTION if score and score >= 7 else "off"
                self.assertEqual(smart.decide(route, row, record, set())[0], expected)
        record["cvss"]["score"] = 10
        record["record_status"] = "withdrawn"
        self.assertEqual(smart.decide(route, row, record, set())[0], "off")

    def test_changed_summary_is_not_delivered(self):
        self.generate()
        run = self.ep.runs.get(kind="preview")
        run.draft["summary_fa"] = "این خلاصه تغییر کرده است."
        run.save(update_fields=["draft"])
        with patch.object(providers, "contact") as contact:
            self.assertTrue(jobs.process())
            contact.assert_not_called()
        self.assertEqual(Dispatch.objects.get().state, "canceled")

    def test_signed_consent_and_destination_are_mandatory(self):
        token = self.preview().context["token"]
        fields = dict(self.params, action="save_auto", preview_token=token, authorize="yes")
        self.client.post(self.notice_url, fields)
        self.client.post(self.notice_url, dict(fields, authorize_email="yes", critical="off"))
        self.assertFalse(NoticeRoute.objects.exists())
        self.params["low"] = auto_email.ACTION
        self.assertIn("low", self.preview().context["auto_form"].errors)
        self.params["low"] = "off"
        self.channel.provider = "telegram"
        self.channel.save()
        self.assertIsNone(self.preview().context["token"])
        self.channel.provider = "smtp"
        self.channel.save()
        AIDraftRule.objects.update(enabled=False)
        self.assertIsNone(self.preview().context["token"])

    def test_revoked_ai_consent_blocks_already_queued_mail(self):
        self.generate()
        AIDraftRule.objects.update(enabled=False)
        with patch.object(providers, "contact") as contact:
            self.assertTrue(jobs.process())
            contact.assert_not_called()
        self.assertEqual(Dispatch.objects.get().state, "canceled")

    def test_paused_route_blocks_queued_mail(self):
        self.generate()
        NoticeRoute.objects.update(active=False)
        with patch.object(providers, "contact") as contact:
            self.assertTrue(jobs.process())
            contact.assert_not_called()
        self.assertEqual(Dispatch.objects.get().state, "held")

    def test_edited_prompt_invalidates_pending_delivery(self):
        self.generate()
        self.ep.prompt_version += 1
        self.ep.save(update_fields=["prompt_version"])
        with patch.object(providers, "contact") as contact:
            self.assertTrue(jobs.process())
            contact.assert_not_called()
        self.assertEqual(Dispatch.objects.get().state, "canceled")

    def test_summary_flagged_for_review_is_withheld(self):
        cid = "CVE-2026-80001"
        reply = fixtures.reply(cid)
        reply["choices"][0]["message"]["content"] = contract.dump(
            dict(fixtures.detailed(cid), review_required=True))
        route = self.generate(reply)
        self.assertEqual(route.decisions.get().state, "withheld")
        self.assertFalse(Dispatch.objects.exists())

    def test_failed_ai_never_substitutes_facts_even_if_fallback_selected(self):
        self.params["fallback"] = "on"
        route = self.authorize()
        self.match()
        jobs.scan(route)
        with patch.object(transport, "request", side_effect=transport.Failure("Unavailable")):
            call_command("ai_worker", once=True)
        self.assertEqual(self.ep.runs.get(kind="preview").state, "failed")
        route.decisions.update(created_at=now()-timedelta(hours=1))
        NoticeRoute.objects.update(scanned=now()-timedelta(minutes=4))
        jobs.maintain()
        self.assertFalse(Dispatch.objects.exists())
