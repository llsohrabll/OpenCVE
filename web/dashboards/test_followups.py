"""Follow-ups about official fixes. Synthetic publisher rows, captured messages and no network."""
from datetime import datetime, time, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

from django.db import transaction
from django.test import TestCase
from django.utils.timezone import now

from cves.models import Cve
from dashboards import test_automation, test_official_links as lab
from dashboards.ai import contract, transport
from dashboards.notify import followups, jobs, providers, render
from dashboards.notify.models import (AutomationMatch, Channel, Dispatch, FollowUp, NoticeAttempt, NoticeReview,
                                      NoticeRoute, Suppression)
from dashboards.remediation.distro import parse_redhat
from dashboards.remediation.vendor_models import VendorFeed, VendorRevision
from dashboards.reporting.tracking import archive
from projects.models import Project

DEBIAN = "debian:openssh"
FIXED = "1:9.2p1-2+deb12u3"
DAY = timedelta(days=1)


class FollowUpCase(TestCase):
    base = test_automation.AutomationTests
    for name in ("setUp", "post", "create", "target", "score", "params"):
        locals()["base_setup" if name == "setUp" else name] = getattr(base, name)
    del base, name

    def setUp(self):
        self.base_setup()
        self.score("9.8")
        self.cid = self.cve.cve_id
        # Old enough that ordinary scans have nothing new to say about it.
        self.past = now()-58*DAY
        Cve.objects.update(created_at=self.past)
        self.policy.enabled_since = now()-60*DAY
        self.policy.save()

    def route(self, target, **options):
        options = dict(dict(followup="first", followup_severity="high", followup_releases="", followup_cap=10), **options)
        return NoticeRoute.objects.create(project=options.pop("project", self.project), recipient=target, mode="smart",
            active=True, policy_revision=self.policy.revision, owner=self.user, reviewer=self.user, timezone="UTC",
            daily_at=time(8, 30), starts=now()-60*DAY, scanned=now(), automation=test_automation.policy(**options))

    def alert(self, route, ago=DAY, state="accepted", cid=None, **fields):
        """An alert that left this long ago, as the worker would have stored it."""
        when = now()-ago
        t = route.recipient
        job = Dispatch.objects.create(**dict(dict(channel=t.channel, recipient=t, route=route, actor=self.user,
            kind="instant", state=state, cve_id=cid or self.cid, unique_key=uuid4().hex, attempts=1, submitted=when,
            finished=when, versions=jobs.versions(t.channel, t, route), message_id=uuid4(),
            matched_keys=sorted(contract.digest(k) for k in jobs.subscription_keys(route))), **fields))
        NoticeAttempt.objects.create(dispatch=job, state=state, detail="Synthetic", created_at=when)
        return job

    def row(self, cid=None, **fields):
        cid = cid or self.cid
        return lab.debian(**dict(dict(cve=cid, advisory=cid, fixed=FIXED,
                                      url="https://security-tracker.debian.org/tracker/" + cid), **fields))

    def publish(self, *rows, key=DEBIAN, ago=timedelta(0)):
        feed = lab.publish(key, *rows)
        VendorRevision.objects.filter(pk=feed.current_id).update(retrieved=now()-ago)
        return feed

    def silent(self, *rows, ago=50*DAY, key=DEBIAN):
        """The publisher was already followed and had confirmed nothing."""
        return self.publish(*(rows or [self.row(action="no_fix", fixed="")]), ago=ago, key=key)

    def work(self, error=None):
        """Scan and deliver until idle. Return what left the system."""
        seen = []

        def contact(channel, address="", body=None):
            seen.append((address, body))
            if error:
                raise error
            return address

        with patch.object(providers, "contact", side_effect=contact), patch.object(transport, "request") as model:
            for route in NoticeRoute.objects.filter(active=True):
                jobs.scan(route)
            for _ in range(12):
                Channel.objects.update(available_at=now())
                if not jobs.process():
                    break
            model.assert_not_called()
        return seen

    def text(self, sent):
        body = sent[1]
        return body if isinstance(body, str) else str(body["Subject"]) + "\n" + "\n".join(lab.parts(body))

    def reasons(self):
        return sorted(FollowUp.objects.values_list("state", "reason"))


class Decisions(FollowUpCase):
    def test_vendor_only_fix_is_sent_once(self):
        """MSG-06 and MSG-08. The CVE record never changes."""
        relay = {k: v for k, v in self.smtp.items() if k != "reply_to"}
        for data in (relay, self.bot, dict(self.bot, name="Second", provider="bale")):
            with self.subTest(data["provider"]), transaction.atomic():
                _, t = self.target(data)
                self.silent()
                route = self.route(t)
                self.alert(route, 5*DAY)
                stamp = Cve.objects.get(pk=self.cve.pk).updated_at
                self.assertEqual(self.work(), [])
                self.publish(self.row())
                sent = self.work()
                self.assertEqual([a for a, _ in sent], [t.canonical])
                body = self.text(sent[0])
                for part in (self.cid, FIXED, "bookworm", "اصلاحیهٔ رسمی تأیید شد", "https://security-tracker.debian.org/"):
                    self.assertIn(part, body)
                self.assertEqual(Cve.objects.get(pk=self.cve.pk).updated_at, stamp)
                # Polling, an identical new revision and wording changes stay quiet.
                self.assertEqual(self.work(), [])
                self.publish(self.row(note="Reworded.", product="OpenSSH"))
                self.assertEqual(self.work(), [])
                self.assertEqual(Dispatch.objects.filter(kind="followup").count(), 1)
                self.assertEqual(self.reasons(), [("queued", "First confirmed fix · prior recipient")])
                transaction.set_rollback(True)

    def test_window_is_exact(self):
        """MSG-09. 29 days and exactly 30 days qualify. One second later does not."""
        _, t = self.target()
        self.silent()
        route = self.route(t)
        job = self.alert(route, 20*DAY)
        self.publish(self.row())
        for age, action in ((29*DAY, "queued"), (30*DAY, "queued"), (30*DAY+timedelta(seconds=1), "dashboard"),
                            (31*DAY, "dashboard")):
            with self.subTest(age=age):
                found, = followups.decisions(route, job.finished+age)
                self.assertEqual(found.action, action)
        self.assertEqual(found.reason, "More than 30 days since the previous alert")

    def test_day_31_is_visible_and_never_sent(self):
        _, t = self.target()
        self.silent()
        self.alert(self.route(t), 31*DAY)
        self.publish(self.row())
        self.assertEqual(self.work(), [])
        self.assertFalse(Dispatch.objects.filter(kind="followup").exists())
        self.assertEqual(self.reasons(), [("dashboard", "More than 30 days since the previous alert")])
        self.assertContains(self.client.get(self.url, {"tab": "automation"}), "More than 30 days since the previous alert")

    def test_window_is_checked_again_before_sending(self):
        _, t = self.target()
        self.silent()
        route = self.route(t)
        job = self.alert(route, 29*DAY)
        self.publish(self.row())
        jobs.scan(route)
        self.assertEqual(Dispatch.objects.get(kind="followup").state, "queued")
        Dispatch.objects.filter(pk=job.pk).update(finished=now()-31*DAY)
        self.assertEqual(self.work(), [])
        late = Dispatch.objects.get(kind="followup")
        self.assertEqual((late.state, late.unique_key), ("canceled", None))
        self.assertIn("More than 30 days", late.note)
        self.assertEqual(self.reasons(), [("dashboard", "More than 30 days since the previous alert")])

    def test_follow_ups_do_not_extend_the_window(self):
        _, t = self.target()
        self.silent()
        route = self.route(t, followup="changes")
        self.alert(route, 20*DAY)
        self.publish(self.row(), ago=15*DAY)
        self.assertEqual(len(self.work()), 1)
        Dispatch.objects.filter(kind="instant").update(finished=now()-31*DAY)
        self.publish(self.row(fixed="1:9.2p1-2+deb12u9"))
        self.assertEqual(self.work(), [])
        self.assertIn(("dashboard", "More than 30 days since the previous alert"), self.reasons())

    def test_publication_and_fix_together(self):
        """MSG-04. The first alert names the fix, so no second message follows."""
        Cve.objects.update(created_at=now()-timedelta(hours=1))
        for data in (self.smtp, self.bot):
            with self.subTest(data["provider"]), transaction.atomic():
                _, t = self.target(data)
                self.publish(self.row())
                route = self.route(t)
                route.scanned = None
                route.starts = now()-DAY
                route.save()
                sent = self.work()
                self.assertEqual(len(sent), 1)
                self.assertIn(FIXED, self.text(sent[0]))
                self.assertEqual(self.work(), [])
                self.publish(self.row())
                self.assertEqual(self.work(), [])
                self.assertEqual(Dispatch.objects.get().fixes[0]["entry"]["fixed"], FIXED)
                self.assertFalse(FollowUp.objects.exists())
                transaction.set_rollback(True)

    def test_branches_published_together(self):
        """MSG-05. Both releases stay in their own scope."""
        _, t = self.target(self.smtp)
        rows = [self.row(branch=b, action="no_fix", fixed="") for b in ("bookworm", "trixie", "bullseye")]
        self.silent(*rows)
        route = self.route(t)
        self.alert(route, 3*DAY)
        self.publish(self.row(), self.row(branch="trixie", fixed="1:10.0p1-7+deb13u1"), rows[2])
        sent = self.work()
        self.assertEqual(len(sent), 1)
        plain = lab.parts(sent[0][1])[1]
        self.assertLess(plain.index("bookworm"), plain.index(FIXED))
        self.assertLess(plain.index(FIXED), plain.index("trixie"))
        self.assertLess(plain.index("trixie"), plain.index("1:10.0p1-7+deb13u1"))
        self.assertNotIn("bullseye", plain)
        # A third branch later is a new fix for that branch, not a repeat.
        self.publish(self.row(), self.row(branch="trixie", fixed="1:10.0p1-7+deb13u1"),
                     self.row(branch="bullseye", fixed="1:8.4p1-5+deb11u9"))
        later = self.work()
        self.assertEqual(len(later), 1)
        self.assertIn("deb11u9", self.text(later[0]))
        self.assertNotIn(FIXED, self.text(later[0]))

    def test_release_severity_and_selection_filters(self):
        _, t = self.target()
        rows = [self.row(branch=b, action="no_fix", fixed="") for b in ("bookworm", "trixie")]
        self.silent(*rows)
        route = self.route(t, followup_releases="trixie, windows")
        self.alert(route, 3*DAY)
        self.publish(self.row(), rows[1])

        def only():
            found, = followups.decisions(route, now())
            return found.action, found.reason

        self.assertEqual(only(), ("dashboard", "Outside the chosen products or releases"))
        route.automation["followup_releases"] = "Bookworm"
        self.assertEqual(only()[0], "queued")
        self.score("5.0")
        self.assertEqual(only(), ("dashboard", "Below the follow-up severity"))
        route.automation["followup_severity"] = "any"
        self.assertEqual(only()[0], "queued")
        self.policy.mode, self.policy.rules = "selected", {"events": ["published"]}
        self.policy.save()
        route.project.refresh_from_db()
        self.assertEqual(only(), ("dashboard", "Smart CVE selection · Remediation events are off"))

    def test_stale_or_failed_source_confirms_nothing(self):
        _, t = self.target()
        self.silent()
        route = self.route(t)
        self.alert(route, 3*DAY)
        self.publish(self.row())
        jobs.scan(route)
        VendorFeed.objects.update(error="Timeout")
        self.assertEqual(self.work(), [])
        self.assertEqual(Dispatch.objects.get(kind="followup").state, "canceled")
        VendorFeed.objects.update(error="")
        self.assertEqual(len(self.work()), 1)

    def test_later_changes_need_their_own_choice(self):
        changed = "1:9.2p1-2+deb12u9"
        for mode, count in (("first", 1), ("changes", 2)):
            with self.subTest(mode), transaction.atomic():
                _, t = self.target(dict(self.bot, name=mode))
                self.silent()
                route = self.route(t, followup=mode)
                self.alert(route, 3*DAY)
                self.publish(self.row(), ago=DAY)
                sent = self.work()
                self.publish(self.row(fixed=changed))
                sent += self.work()
                self.assertEqual(len(sent), count)
                if mode == "first":
                    self.assertIn(("dashboard", "Later change · this rule sends the first fix only"), self.reasons())
                else:
                    self.assertIn("اطلاعات اصلاحیهٔ رسمی تغییر کرد", self.text(sent[1]))
                    self.assertIn(changed, self.text(sent[1]))
                transaction.set_rollback(True)


class Imports(FollowUpCase):
    """MSG-07. History never becomes a message, and a new publisher document still does."""

    def decide(self, route):
        return sorted((d.action, d.reason) for d in followups.decisions(route, now()))

    def setUp(self):
        super().setUp()
        _, self.t = self.target()

    def month(self, offset=0):
        stamp = now()
        index = stamp.year*12 + stamp.month - 1 - offset
        return f"msrc:{index//12}-{'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()[index%12]}"

    def windows(self, **fields):
        return lab.windows(**dict(dict(cve=self.cid), **fields))

    def test_first_import_is_history(self):
        route = self.route(self.t)
        self.alert(route, 3*DAY)
        self.publish(self.row())
        self.assertEqual(self.work(), [])
        self.assertEqual(self.reasons(), [("dashboard", "First import of this publisher document · never sent")])
        # Importing the same document again changes nothing.
        self.publish(self.row())
        self.assertEqual(self.work(), [])
        # A real change after that import is a later change, not a first fix.
        self.publish(self.row(fixed="1:9.2p1-2+deb12u9"))
        self.assertEqual(self.work(), [])

    def test_activation_starts_after_existing_fixes(self):
        self.silent()
        route = self.route(self.t)
        self.alert(route, 10*DAY)
        self.publish(self.row(), ago=5*DAY)
        route.starts = now()-DAY
        route.save()
        self.assertEqual(self.work(), [])
        self.assertFalse(FollowUp.objects.exists())

    def test_new_month_from_a_followed_publisher(self):
        route = self.route(self.t)
        self.alert(route, timedelta(minutes=5))
        self.publish(self.windows(), key=self.month())
        self.assertEqual(self.decide(route)[0][0], "dashboard")
        self.publish(self.windows(cve="CVE-2020-0001"), key=self.month(2), ago=40*DAY)
        self.assertEqual(self.decide(route)[0][0], "queued")
        self.assertIn("KB7000001", self.text(self.work()[0]))

    def test_old_month_imported_late_is_history(self):
        route = self.route(self.t)
        self.alert(route, 3*DAY)
        self.publish(self.windows(cve="CVE-2020-0001"), key=self.month(1), ago=40*DAY)
        self.publish(self.windows(), key=self.month(9))
        self.assertEqual(self.decide(route), [("dashboard", "First import of this publisher document · never sent")])

    def test_red_hat_release_date_decides(self):
        route = self.route(self.t)
        self.alert(route, 3*DAY)
        doc = dict(name=self.cid, affected_release=[dict(cpe="cpe:/o:redhat:enterprise_linux:9",
            package="openssh-0:8.7p1-38.el9_4.1", advisory="RHSA-2026:4312")])
        self.publish(dict(list(parse_redhat(dict(doc, name="CVE-2020-0001")))[0]), key="redhat:CVE-2020-0001", ago=40*DAY)
        for released, action in ((None, "dashboard"), (now()-60*DAY, "dashboard"), ("bad", "dashboard"),
                                 ("2027-19-39T00:00:00Z", "dashboard"), (now(), "queued")):
            with self.subTest(released=released):
                value = released.strftime("%Y-%m-%dT00:00:00Z") if isinstance(released, datetime) else released
                row = dict(doc["affected_release"][0], release_date=value)
                with transaction.atomic():
                    self.publish(*parse_redhat(dict(doc, affected_release=[row])), key="redhat:" + self.cid)
                    self.assertEqual([a for a, _ in self.decide(route)], [action])
                    transaction.set_rollback(True)


class Receipts(FollowUpCase):
    """MSG-15. An unknown receipt is neither a delivery nor permission to repeat."""

    def setUp(self):
        super().setUp()
        _, self.t = self.target()
        self.silent()
        self.rule = self.route(self.t)

    def resolve(self, job, outcome):
        self.assertEqual(self.post("resolve", job=job.pk, outcome=outcome).status_code, 302)

    def test_unknown_alert_waits_for_an_administrator(self):
        alert = self.alert(self.rule, 5*DAY, state="uncertain")
        self.publish(self.row())
        for _ in range(2):
            self.assertEqual(self.work(), [])
            self.assertEqual(self.reasons(), [("waiting", followups.UNKNOWN)])
        self.assertFalse(Dispatch.objects.filter(kind="followup").exists())
        self.assertContains(self.client.get(self.url, {"tab": "automation"}), "Receipt of the earlier alert is unknown")
        self.resolve(alert, "received")
        self.assertEqual(len(self.work()), 1)
        self.assertEqual(self.reasons(), [("queued", "First confirmed fix · prior recipient")])

    def test_late_confirmation_does_not_extend_the_window(self):
        alert = self.alert(self.rule, 35*DAY, state="uncertain")
        self.publish(self.row(), ago=20*DAY)
        self.resolve(alert, "received")
        self.assertEqual(self.work(), [])
        self.assertEqual(self.reasons(), [("dashboard", "More than 30 days since the previous alert")])

    def test_missing_alert_has_no_follow_up(self):
        alert = self.alert(self.rule, 5*DAY, state="uncertain")
        self.publish(self.row())
        self.work()
        self.resolve(alert, "not_received")
        self.assertEqual(self.work(), [])
        self.assertEqual(self.reasons(), [followups.REPLACED])

    def test_unknown_follow_up_is_never_repeated(self):
        self.alert(self.rule, 5*DAY)
        self.publish(self.row())
        sent = self.work(providers.Problem("Timeout after submission.", uncertain=True))
        self.assertEqual(len(sent), 1)
        job = Dispatch.objects.get(kind="followup")
        self.assertEqual(job.state, "uncertain")
        self.publish(self.row())
        self.assertEqual(self.work(), [])
        self.resolve(job, "not_received")
        self.assertEqual(self.work(), [])
        # Only an explicit retry sends it again, with the same identity.
        self.assertEqual(self.post("retry", job=job.pk).status_code, 302)
        self.assertEqual(len(self.work()), 1)
        self.assertEqual(Dispatch.objects.filter(kind="followup").count(), 1)

    def test_unknown_follow_up_still_counts_as_told(self):
        self.alert(self.rule, 5*DAY)
        self.publish(self.row())
        self.work(providers.Problem("Timeout after submission.", uncertain=True))
        self.publish(self.row(), self.row(branch="trixie", fixed="1:10.0p1-7+deb13u1"))
        sent = self.work()
        self.assertEqual(len(sent), 1)
        self.assertIn("deb13u1", self.text(sent[0]))
        self.assertNotIn(FIXED, self.text(sent[0]))

    def test_interrupted_worker_keeps_the_attempt_time(self):
        alert = self.alert(self.rule, timedelta(0), state="working", finished=None)
        alert.history.all().delete()
        when = now()-29*DAY
        Dispatch.objects.filter(pk=alert.pk).update(updated_at=when, finished=None, submitted=when)
        self.publish(self.row())
        self.assertEqual(self.work(), [])
        alert.refresh_from_db()
        self.assertEqual(alert.state, "uncertain")
        attempt = alert.history.get()
        self.assertEqual((attempt.state, attempt.created_at), ("uncertain", when))
        self.resolve(alert, "received")
        alert.refresh_from_db()
        self.assertEqual(followups.sent(alert), when)
        self.assertEqual(len(self.work()), 1)


class Audience(FollowUpCase):
    def setUp(self):
        super().setUp()
        _, self.t = self.target()
        self.silent()
        self.rule = self.route(self.t)

    def test_revoked_access_stops_a_queued_follow_up(self):
        """MSG-11."""
        self.alert(self.rule, 3*DAY)
        self.publish(self.row())
        jobs.scan(self.rule)

        def subscription():
            Project.objects.filter(pk=self.project.pk).update(subscriptions={"vendors": ["other"], "products": []})

        changes = dict(subscription=subscription, project=lambda: self.t.projects.clear(),
            disabled=lambda: type(self.t).objects.filter(pk=self.t.pk).update(enabled=False),
            replaced=lambda: type(self.t).objects.filter(pk=self.t.pk).update(revision=self.t.revision+1),
            channel=lambda: Channel.objects.update(revision=9), owner=lambda: self.member.delete(),
            policy=lambda: type(self.policy).objects.update(mode="off"),
            unsubscribed=lambda: Suppression.objects.create(organization=self.org, fingerprint=jobs.fingerprint(self.t)))
        for name, change in changes.items():
            with self.subTest(name), transaction.atomic():
                change()
                with patch.object(providers, "contact") as contact:
                    for _ in range(3):
                        Channel.objects.update(available_at=now())
                        jobs.process()
                    contact.assert_not_called()
                self.assertIn(Dispatch.objects.get(kind="followup").state, ("canceled", "held"))
                transaction.set_rollback(True)
        self.assertEqual(len(self.work()), 1)

    def test_an_alert_to_an_earlier_audience_does_not_count(self):
        """The mailbox was replaced, or the alert matched a subscription that has since ended."""
        other = [contract.digest("demo$PRODUCT$retired")]
        for fields in (dict(versions=[1, 99, 1]), dict(matched_keys=other)):
            with self.subTest(fields=list(fields)), transaction.atomic():
                self.alert(self.rule, 3*DAY, **fields)
                self.publish(self.row())
                self.assertEqual(self.work(), [])
                self.assertFalse(FollowUp.objects.exists())
                transaction.set_rollback(True)

    def other(self, address=None):
        project = Project.objects.create(organization=self.org, name="Other", subscriptions=self.project.subscriptions)
        type(self.policy).objects.create(project=project, mode="all", enabled_since=now()-60*DAY,
                                         revision=self.policy.revision)
        target = self.t
        if address:
            target = type(self.t).objects.create(channel=self.t.channel, address=address, canonical=address,
                                                 alias="Other", enabled=True, verified=now())
        target.projects.add(project)
        return self.route(target, project=project)

    def test_projects_and_recipients_stay_separate(self):
        """MSG-12. An alert in one project is not an audience for another one."""
        other = self.other("-100999")
        self.alert(self.rule, 3*DAY)
        self.publish(self.row())
        self.assertEqual([a for a, _ in self.work()], [self.t.canonical])
        self.assertFalse(other.followups.exists())

    def test_one_address_in_two_projects(self):
        other = self.other()
        self.alert(self.rule, 3*DAY)
        self.alert(other, 3*DAY)
        self.publish(self.row())
        for route in (self.rule, other):
            jobs.scan(route)
        self.assertEqual(Dispatch.objects.filter(kind="followup").count(), 1)
        self.assertEqual(other.followups.get().reason, followups.CLAIMED)
        # The first rule loses access before sending. The second one is still entitled.
        NoticeRoute.objects.filter(pk=self.rule.pk).update(active=False)
        jobs.control(Dispatch.objects.filter(route=self.rule), "cancel")
        self.assertEqual(len(self.work()), 1)
        self.assertEqual(Dispatch.objects.get(kind="followup", state="accepted").route, other)

    def test_correction_reaches_only_prior_recipients(self):
        """MSG-13."""
        other = self.other("-100999")
        self.alert(self.rule, 3*DAY)
        self.publish(self.row(), ago=2*DAY)
        self.assertEqual(len(self.work()), 1)
        self.publish(self.row(action="review", fixed=""), ago=DAY)
        sent = self.work()
        self.assertEqual([a for a, _ in sent], [self.t.canonical])
        body = self.text(sent[0])
        for part in ("اصلاح پیام قبلی", "دیگر تأیید نمی‌شود", FIXED, "bookworm"):
            self.assertIn(part, body)
        self.assertEqual(self.work(), [])
        self.assertFalse(other.followups.exists())
        # If the publisher confirms it again, that is news for the same audience.
        self.publish(self.row())
        again = self.work()
        self.assertEqual(len(again), 1)
        self.assertIn("تأیید شد", self.text(again[0]))
        self.assertEqual(self.work(), [])

    def test_correction_does_not_delay_another_release(self):
        self.rule.automation["followup"] = "changes"
        self.rule.save()
        self.alert(self.rule, 3*DAY)
        self.publish(self.row(), self.row(branch="trixie"), ago=2*DAY)
        self.assertEqual(len(self.work()), 1)
        self.publish(self.row(action="review", fixed=""), self.row(branch="trixie", fixed="1:10.0p1-7+deb13u1"))
        sent = self.work()
        self.assertEqual(len(sent), 2)
        self.assertEqual(sum("deb13u1" in self.text(m) for m in sent), 1)
        self.assertEqual(sum("اصلاح پیام قبلی" in self.text(m) for m in sent), 1)
        self.assertEqual(self.work(), [])

    def test_missing_row_is_not_a_withdrawal(self):
        self.alert(self.rule, 3*DAY)
        self.publish(self.row())
        self.work()
        self.publish(self.row(cid="CVE-2020-0001"))
        self.assertEqual(self.work(), [])

    def test_deleted_by_a_person_stays_deleted(self):
        self.alert(self.rule, 3*DAY)
        self.publish(self.row())
        jobs.scan(self.rule)
        job = Dispatch.objects.get(kind="followup")
        self.assertEqual(self.post("cancel", job=job.pk).status_code, 302)
        self.assertEqual(self.work(), [])
        self.publish(self.row(), self.row(branch="trixie", fixed="1:10.0p1-7+deb13u1"))
        sent = self.work()
        self.assertEqual(len(sent), 1)
        self.assertNotIn(FIXED, self.text(sent[0]))


class Delivery(FollowUpCase):
    def extra(self, count):
        for i in range(count):
            Cve.objects.create(cve_id=f"CVE-2025-8100{i}", vendors=["demo"], description="Example service",
                               created_at=self.past,
                               metrics={"cvssV3_1": {"data": {"score": "9.1"}}})
        return [self.cid, *(f"CVE-2025-8100{i}" for i in range(count))]

    def ready(self, data, cids, **options):
        _, t = self.target(data)
        self.silent(*(self.row(c, action="no_fix", fixed="") for c in cids))
        route = self.route(t, **options)
        for c in cids:
            self.alert(route, 3*DAY, cid=c)
        self.publish(*(self.row(c) for c in cids))
        return route

    def test_emails_are_grouped(self):
        cids = self.extra(3)
        self.ready(self.smtp, cids)
        sent = self.work()
        self.assertEqual(len(sent), 1)
        self.assertIn("اصلاحیه‌های رسمی تأییدشده", str(sent[0][1]["Subject"]))
        for c in cids:
            self.assertIn(c, self.text(sent[0]))
        self.assertEqual(Dispatch.objects.filter(kind="followup").values("message_id").distinct().count(), 1)

    def test_daily_cap_has_a_visible_reason(self):
        """MSG-16."""
        route = self.ready(self.bot, self.extra(2), followup_cap=2)
        self.assertEqual(len(self.work()), 2)
        waiting = Dispatch.objects.get(kind="followup", state="queued")
        self.assertEqual(waiting.note, "Daily follow-up limit reached. Due the next day.")
        midnight = datetime.combine(now().date()+DAY, time.min, timezone.utc)
        self.assertEqual(waiting.due, midnight)
        self.assertContains(self.client.get(self.url, {"tab": "history"}), "Daily follow-up limit reached")
        Dispatch.objects.filter(kind="followup", state="accepted").update(submitted=now()-DAY)
        Dispatch.objects.filter(pk=waiting.pk).update(due=now())
        self.assertEqual(len(self.work()), 1)
        self.assertEqual(route.followups.filter(state="queued").count(), 3)

    def test_quiet_hours_across_midnight(self):
        route = self.ready(self.bot, [self.cid])
        route.quiet_start, route.quiet_end = time(22), time(6)
        route.automation["bypass"] = True
        route.save()
        late = now().replace(hour=23, minute=30, second=0, microsecond=0)
        with patch.object(jobs, "now", return_value=late), patch.object(followups, "now", return_value=late):
            followups.scan(route, now())
        job = Dispatch.objects.get(kind="followup")
        self.assertEqual(job.due, late.replace(hour=6, minute=0)+DAY)
        self.assertEqual(job.quiet_until, job.due)

    def test_pausing_stops_queued_items(self):
        """MSG-17."""
        route = self.ready(self.bot, [self.cid])
        jobs.scan(route)
        fields = dict(route=route.pk, revision=route.revision)
        self.assertEqual(self.post("pause_rule", **fields).status_code, 302)
        self.assertEqual(Dispatch.objects.get(kind="followup").state, "held")
        self.assertEqual(self.work(), [])

    def test_newer_data_replaces_an_unsent_item(self):
        route = self.ready(self.bot, [self.cid])
        jobs.scan(route)
        self.publish(self.row(fixed="1:9.2p1-2+deb12u9"))
        sent = self.work()
        self.assertEqual(len(sent), 1)
        self.assertIn("deb12u9", self.text(sent[0]))
        self.assertEqual(sorted(Dispatch.objects.filter(kind="followup").values_list("state", flat=True)),
                         ["accepted", "canceled"])

    def test_reference_hint_is_replaced_by_the_confirmed_fix(self):
        route = self.ready(self.bot, [self.cid])
        ticket = route.decisions.create(revision=route.revision, cve_id=self.cid, event=now(), evidence="0"*64,
                                        action="patch", reason="New remediation reference · prior recipient", state="queued")
        t = route.recipient
        hint = Dispatch.objects.create(channel=t.channel, recipient=t, route=route, kind="patch", cve_id=self.cid,
            unique_key=uuid4().hex, decision=ticket, due=now()+DAY, versions=jobs.versions(t.channel, t, route))
        self.assertEqual(len(self.work()), 1)
        hint.refresh_from_db()
        self.assertEqual((hint.state, hint.note), ("canceled", "Replaced by a confirmed official fix."))
        self.assertEqual(AutomationMatch.objects.get().state, "superseded")
        self.assertTrue(followups.covers(route, self.cid))

    def test_chat_never_shortens_a_version(self):
        entry = dict(state="fix", status="", product="P"*200, branch="B"*160, fixed="1.2.3-4~deb12u1", kb="", restart="",
                     links=[["Publisher", "https://security-tracker.debian.org/tracker/" + self.cid]])
        data = dict(lab.record(), notice="followup", told=True)
        for provider in ("telegram", "bale"):
            for size in (1, 3, 8):
                found = dict(entries=[dict(entry, fixed=("9"*110 + "8") if size == 8 else entry["fixed"])
                                      for i in range(size)], more=4, outdated=False, unconfirmed="")
                target = lab.Recipient(channel=Channel(provider=provider), canonical="x")
                body = render.build(target, [(dict(data, remedies=found), None)])
                self.assertLessEqual(len(body), 900)
                if size != 8:
                    self.assertEqual("1.2.3-4~deb12u1" in body, provider == "telegram")
                self.assertEqual(body.count("9"*110), body.count("9"*110 + "8"))
                digest = render.build(target, [(dict(data, notice="daily", remedies=found), None)]*3)
                self.assertLessEqual(len(digest), 900)
                self.assertNotIn("999", digest)

    def test_approved_chat_covers_the_fix_it_names(self):
        """A rule with follow-ups names known fixes in chat, so approval binds them as email does."""
        _, t = self.target()
        Cve.objects.update(created_at=now()-timedelta(hours=1))
        self.score("8.5")
        route = self.route(t)
        route.scanned = None
        route.starts = now()-DAY
        route.save()
        self.publish(self.row())
        jobs.scan(route)
        run = test_automation.AutomationTests.run_for(self)
        fields = dict(route=route.pk, run=run.pk)

        def approve(version):
            page = self.client.get(self.url, dict(tab="review", **fields))
            self.assertContains(page, FIXED)
            return self.post("approve", proof=page.context["proof"], version=version, **fields)

        self.assertEqual(approve("0").status_code, 302)
        Dispatch.objects.update(due=now())
        changed = "1:9.2p1-2+deb12u9"
        self.publish(self.row(fixed=changed))
        self.assertEqual(self.work(), [])
        self.assertIn("Official patch information changed", Dispatch.objects.get().note)
        page = self.client.get(self.url, dict(tab="review", **fields))
        self.assertEqual(self.post("approve", proof=page.context["proof"],
                                   version=NoticeReview.objects.latest("version").version, **fields).status_code, 302)
        Dispatch.objects.filter(state="queued").update(due=now())
        sent = self.work()
        self.assertEqual(len(sent), 1)
        self.assertIn(changed, self.text(sent[0]))
        self.assertEqual(self.work(), [])

    def test_old_alerts_are_kept_only_for_follow_up_rules(self):
        _, t = self.target()
        route = self.route(t)
        kept = self.alert(route, 45*DAY)
        self.alert(route, 95*DAY)
        self.alert(route, 45*DAY, state="failed")
        _, second = self.target(dict(self.bot, name="Plain"))
        plain = self.route(second)
        plain.automation = test_automation.policy()
        plain.save()
        self.alert(plain, 45*DAY)
        archive()
        self.assertEqual(list(Dispatch.objects.values_list("pk", flat=True)), [kept.pk])
        # The longer record must not widen who receives a CVE withdrawal notice.
        self.assertFalse(jobs.eligible_correction(route, self.cid))


class RuleBuilder(FollowUpCase):
    def values(self, target, **fields):
        return dict(self.params(target), followup="first", followup_severity="high", followup_releases=" Bookworm , ",
                    followup_cap="5", **fields)

    def test_preview_shows_sent_and_withheld_without_side_effects(self):
        """MSG-02 and MSG-03."""
        _, t = self.target()
        second = Cve.objects.create(cve_id="CVE-2025-81001", vendors=["demo"], description="Example service",
                                    metrics={"cvssV3_1": {"data": {"score": "5.0"}}})
        cids = (self.cid, second.cve_id)
        self.silent(*(self.row(c, action="no_fix", fixed="") for c in cids))
        past = self.route(t)
        for c in cids:
            self.alert(past, 20*DAY, cid=c)
        self.publish(*(self.row(c) for c in cids), ago=10*DAY)
        before = Dispatch.objects.count()
        with patch.object(providers, "contact") as contact, patch.object(transport, "request") as model:
            week = self.post("preview_auto", **self.values(t))
            month = self.post("preview_month", **self.values(t))
            contact.assert_not_called()
            model.assert_not_called()
        self.assertEqual(week.context["auto_follow"]["total"], 0)
        found = month.context["auto_follow"]
        self.assertEqual([i["cid"] for i in found["sent"]], [self.cid])
        self.assertEqual([(i["cid"], i["reason"]) for i in found["withheld"]],
                         [(second.cve_id, "Below the follow-up severity")])
        for text in ("Would send", "Withheld", FIXED, "Products · 30 days", "authorize_followup"):
            self.assertContains(month, text)
        self.assertEqual(Dispatch.objects.count(), before)
        self.assertFalse(FollowUp.objects.exists())

    def test_separate_consent_and_binding(self):
        _, t = self.target()
        values = self.values(t)
        page = self.post("preview_auto", **values)
        values.update(preview_token=page.context["token"], authorize="yes")
        self.assertContains(self.post("save_auto", **values), "Confirm follow-up messages about official fixes.")
        values["authorize_followup"] = "yes"
        self.post("save_auto", **dict(values, followup="changes"))
        self.assertFalse(NoticeRoute.objects.exists())
        self.assertEqual(self.post("save_auto", **values).status_code, 302)
        rule = NoticeRoute.objects.get()
        self.assertEqual({k: rule.automation[k] for k in followups.OPTIONS}, dict(followup="first",
            followup_severity="high", followup_releases="Bookworm", followup_cap=5))
        page = self.client.get(self.url, {"tab": "automation", "edit": rule.pk})
        self.assertContains(page, 'value="Bookworm"')
        self.assertContains(page, "Official fix follow-ups")

    def test_off_keeps_the_previous_rule_shape(self):
        """MSG-01."""
        _, t = self.target()
        values = self.params(t)
        for extra in ({}, {"followup": "off", "followup_cap": "7"}):
            page = self.post("preview_auto", **values, **extra)
            self.assertNotContains(page, "authorize_followup")
            self.post("save_auto", **values, **extra, preview_token=page.context["token"], authorize="yes")
            self.assertFalse(set(followups.OPTIONS) & set(NoticeRoute.objects.get().automation))

    def test_selection_without_remediation_events_blocks_activation(self):
        _, t = self.target()
        self.policy.mode, self.policy.rules = "selected", {"events": ["published"]}
        self.policy.save()
        page = self.post("preview_auto", **self.values(t))
        self.assertContains(page, "Include new patch or remediation references")
        self.assertIsNone(page.context["token"])
        bad = self.post("preview_auto", **dict(self.values(t), followup_cap="0"))
        self.assertTrue(bad.context["auto_form"].errors)

    def test_history_lists_the_fixes_in_a_message(self):
        _, t = self.target()
        self.silent()
        self.alert(self.route(t), 3*DAY)
        self.publish(self.row())
        self.work()
        page = self.client.get(self.url, {"tab": "history"})
        for text in ("Official fix follow-up", "Official fixes in this message", FIXED, "First confirmed fix"):
            self.assertContains(page, text)
