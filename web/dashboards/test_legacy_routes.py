"""Rules saved before official-fix follow-ups existed must keep their exact behavior.

Each scenario runs twice, without and with publisher fixes arriving after the alert.
Only stored rule shapes from version 1.1.0 are used here.
"""
from datetime import time, timedelta
from unittest.mock import patch

from django.db import transaction
from django.test import TestCase
from django.utils.timezone import now

from dashboards import test_automation, test_official_links as lab
from dashboards.notify import jobs, providers
from dashboards.notify.models import Channel, Dispatch, NoticeRoute


class LegacyRoutes(TestCase):
    base = test_automation.AutomationTests
    for name in ("setUp", "target", "post", "create", "route", "score"):
        locals()[name] = getattr(base, name)
    del base, name

    def deliver(self, target):
        """Run the worker until it is idle. Keep only what a recipient or History can see."""
        seen = []

        def contact(channel, address="", body=None):
            if channel.provider == "smtp":
                body = str(body["Subject"]) + body.get_body(("plain",)).get_content().split("لغو اشتراک")[0]
            seen.append((address, body))
            return address

        with patch.object(providers, "contact", side_effect=contact):
            for _ in range(6):
                Channel.objects.update(available_at=now())
                Dispatch.objects.filter(state="queued").update(due=now())
                if not jobs.process():
                    break
        return seen

    def outcome(self, target, route, feed):
        with transaction.atomic():
            if feed:
                lab.publish("debian:openssh", self.claim(action="no_fix", fixed=""))
            jobs.scan(route)
            messages = self.deliver(target)
            if feed:
                lab.publish("debian:openssh", self.claim())
            jobs.scan(route)
            messages += self.deliver(target)
            rows = sorted(Dispatch.objects.filter(route=route).values_list(
                "kind", "state", "note", "unique_key", "evidence_hash", "approved_hash", "attempts"))
            decisions = sorted(route.decisions.values_list("action", "reason", "state", "evidence"))
            transaction.set_rollback(True)
        return messages, rows, decisions

    def claim(self, **kw):
        cid = self.cve.cve_id
        return lab.debian(**dict(dict(cve=cid, advisory=cid,
                                      url="https://security-tracker.debian.org/tracker/" + cid), **kw))

    def check(self, target, route, kinds):
        before, after = (self.outcome(target, route, feed) for feed in (False, True))
        self.assertEqual(before, after)
        self.assertEqual([row[0] for row in before[1]], kinds)
        self.assertEqual(len(before[0]), len(kinds))

    def test_stored_rules_ignore_publisher_fixes(self):
        relay = {k: v for k, v in self.smtp.items() if k != "reply_to"}
        for data in (relay, self.bot, dict(self.bot, name="Second", provider="bale")):
            _, target = self.target(data)
            for score, kinds in (("9.8", ["instant"]), ("5.0", ["weekly"]), ("2.0", [])):
                self.score(score)
                route = self.route(target)
                with self.subTest(data["provider"], score=score):
                    self.assertNotIn("followup", route.automation)
                    self.check(target, route, kinds)
                route.delete()
            self.score("9.8")
            for mode in ("instant", "daily"):
                route = NoticeRoute.objects.create(project=self.project, recipient=target, mode=mode, active=True,
                    policy_revision=self.policy.revision, owner=self.user, timezone="UTC", daily_at=time(8, 30),
                    starts=now()-timedelta(days=1))
                with self.subTest(data["provider"], mode=mode):
                    self.check(target, route, [mode])
                route.delete()

    def test_waiting_item_expires_after_29_days(self):
        """MSG-10. A queued legacy alert stays eligible at 29 days, then expires for good."""
        self.score("9.8")
        _, target = self.target()
        route = self.route(target)
        jobs.scan(route)
        job = Dispatch.objects.get()
        event = job.decision.event
        route.starts = event-timedelta(days=5)
        route.save()
        self.policy.enabled_since = event-timedelta(days=5)
        self.policy.save()
        moment = event+timedelta(days=29)
        for delta, sent in ((timedelta(0), True), (timedelta(seconds=1), False)):
            with patch("dashboards.notify.smart.now", return_value=moment+delta):
                job.refresh_from_db()
                if sent:
                    self.assertEqual(jobs.inspect(job)[0]["cve_id"], self.cve.cve_id)
                else:
                    with self.assertRaises(jobs.Canceled):
                        jobs.inspect(job)
