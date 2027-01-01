"""Element connections, rooms and permissions without the encryption library.

These also run in the ordinary web image, which must work with no Matrix package installed.
"""
import json
import os
from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

from cryptography.fernet import Fernet
from django.core.management import CommandError, call_command
from django.test import SimpleTestCase, TestCase
from django.urls import reverse
from django.utils.timezone import now

from dashboards import test_notify
from dashboards.ai import contract
from dashboards.notify import jobs, matrix, providers, render, views
from dashboards.notify.models import Channel, Dispatch, MatrixRoom, MatrixSender, NoticePulse, NoticeRoute, Recipient
from organizations.models import Membership, Organization
from projects.models import Project
from users.models import User

SERVER, SENDER = "matrix.example.org:443/base", "@nightwatch:example.org"
ROOM, V12 = "!Soc-Room:example.org", "!" + "Ab3_-" * 8 + "xyZ"
FACTS = dict(name="SOC", version="10", encryption=matrix.ALGORITHM, history="shared", join="invite", guests=False, federated=True,
             joined=2, invited=0, bridges=0, need=0, have=0, sessions=3, unverified=1)


class Addresses(SimpleTestCase):
    def test_room_ids(self):
        """ELM-08, ELM-09"""
        for value in (ROOM, ROOM.lower(), V12, "!a:10.1.2.3:8448", "!a:[fd00::1]:8448", "!opaque+/=~id:sub.example.org"):
            self.assertTrue(matrix.whole(matrix.ROOM, value), value)
        for value in ("#soc:example.org", "SOC", "!", "!soc", "!soc:", "!a b:example.org", "!" + "x"*300 + ":example.org", ROOM+"\n",
                      "https://app.element.io/#/room/"+ROOM, "!é:example.org", "@ann:example.org", V12+":", ""):
            self.assertFalse(matrix.whole(matrix.ROOM, value), value)
        self.assertEqual(len(V12), 44)
        self.assertFalse(matrix.whole(matrix.USER, "nightwatch") or matrix.whole(matrix.USER, "@a:b c"))

    def test_only_listed_servers(self):
        """ELM-02"""
        for entry, allowed in (("matrix.example.org:443=10.1.1.5", True), ("matrix.example.org:8448/a/b=fd00::5", True),
                               ("matrix.example.org:443=127.0.0.1", False), ("matrix.example.org:443=169.254.169.254", False),
                               ("http://matrix.example.org:443=10.1.1.5", False), ("matrix.example.org=10.1.1.5", False),
                               ("matrix.example.org:443/?x=10.1.1.5", False), ("matrix.example.org:99999=10.1.1.5", False),
                               ("matrix.example.org:443/_matrix/../x=10.1.1.5", True)):
            with self.subTest(entry), patch.dict(os.environ, MATRIX_DESTINATIONS=entry):
                self.assertEqual(bool(matrix.destinations()), allowed)
        with patch.dict(os.environ, MATRIX_DESTINATIONS="a.example.org:443=10.1.1.5 a.example.org:443=10.1.1.6 junk"):
            self.assertEqual(matrix.destinations(), {"a.example.org:443": ["10.1.1.5", "10.1.1.6"]})

    def test_waiting_time(self):
        """MXD-06"""
        from email.utils import format_datetime
        from datetime import datetime, timezone
        later = format_datetime(datetime.now(timezone.utc)+timedelta(seconds=600))
        for headers, reply, low, high in (({"Retry-After": "90"}, {"retry_after_ms": 1}, 90, 92), ({"Retry-After": later}, {}, 590, 602),
                                          ({}, {"retry_after_ms": 240000}, 240, 242), ({}, {}, 60, 62), ({"Retry-After": "-5"}, {}, 60, 60),
                                          ({"Retry-After": "9"*30}, {}, 86400, 86400), ({}, {"retry_after_ms": True}, 60, 62)):
            self.assertTrue(low <= matrix.wait(headers, reply) <= high, (headers, reply))

    def test_malformed_room_state(self):
        """ENC-02"""
        good = [{"type": "m.room.create", "state_key": "", "sender": SENDER, "content": {"room_version": "10"}}]
        for rows in (None, {}, [1], [dict(good[0], content=[])], [dict(good[0], state_key=None)], [{"type": "x"}]):
            with self.subTest(rows=rows), self.assertRaises(providers.Problem) as caught:
                matrix.describe(rows, SENDER)
            self.assertTrue(caught.exception.room)
        _, people, issues = matrix.describe(good, SENDER)
        self.assertEqual(people, {})
        self.assertIn("This room is not encrypted.", issues)

    def test_audience_covers_people_and_rules(self):
        """ELM-15"""
        people = [["@a:x.org", "join", "key-a", 1, 1], ["@b:x.org", "invite", "key-b", 1, 1]]
        base = matrix.audience(ROOM, FACTS, people, "sender")
        same = [people[1][:1]+["join", "key-b", 4, 9], people[0]]
        self.assertEqual(matrix.audience(ROOM, dict(FACTS, name="Renamed", joined=3, sessions=9), same, "sender"), base)
        for changed in (matrix.audience(ROOM.lower(), FACTS, people, "sender"), matrix.audience(ROOM, FACTS, people, "other"),
                        matrix.audience(ROOM, FACTS, people[:1], "sender"), matrix.audience(ROOM, dict(FACTS, history="joined"), people, "sender"),
                        matrix.audience(ROOM, FACTS, [people[0], ["@b:x.org", "invite", "key-c", 1, 1]], "sender"),
                        matrix.audience(ROOM, dict(FACTS, federated=False), people, "sender")):
            self.assertNotEqual(changed, base)


class RoomCase(TestCase):
    post = test_notify.Notifications.post

    def setUp(self):
        test_notify.Notifications.setUp(self)
        env = patch.dict(os.environ, MATRIX_SECRET_KEY=Fernet.generate_key().decode(), MATRIX_DESTINATIONS=SERVER+"=10.1.1.5")
        env.start()
        self.addCleanup(env.stop)
        self.form = dict(provider="element", name="Company Matrix", server=SERVER, user=SENDER, access="secret-access-token")

    def connect(self):
        self.assertEqual(self.post("save_channel", **self.form).status_code, 302)
        Channel.objects.update(health="healthy", checked=now())
        return Channel.objects.get()

    def room(self, c, address=ROOM, alias="SOC", people=("@ann:example.org", "@bob:example.org")):
        fields = dict(channel=c.pk, revision=c.revision)
        self.assertEqual(self.post("save_recipient", **fields, alias=alias, address=address, projects=[self.project.pk]).status_code, 302)
        t = Recipient.objects.get(channel=c, alias=alias)
        roster = [[p, "join", "identity-"+p, 1, 1] for p in people]
        MatrixRoom.objects.filter(recipient=t).update(facts=FACTS, checked=now(), roster=matrix.lock(t.pk, roster),
                                                      audience=matrix.audience(address, FACTS, roster, ""))
        return t

    def act(self, action, t, **data):
        t.refresh_from_db()
        t.channel.refresh_from_db()
        return self.post(action, channel=t.channel_id, revision=t.channel.revision, target=t.pk, target_revision=t.revision, **data)

    def approve(self, t, **data):
        t.refresh_from_db()
        return self.act("approve_room", t, **dict(dict(audience=t.room.audience, confirm_audience="yes"), **data))

    def page(self, c):
        return self.client.get(self.url, {"channel": c.pk})


class Setup(RoomCase):
    def test_off_by_default(self):
        """ELM-01"""
        with patch.dict(os.environ, MATRIX_SECRET_KEY="", MATRIX_DESTINATIONS=""):
            self.assertContains(self.client.get(self.url), "Element · Matrix")
            self.assertContains(self.client.get(self.url, {"add": "element"}), "deploy.py matrix-key")
            self.assertContains(self.post("save_channel", **self.form), "deploy.py matrix-key")
            with self.assertRaisesMessage(CommandError, "deploy.py matrix-key"):
                call_command("matrix_worker", once=True)
            for provider in ("telegram", "bale", "smtp"):
                self.assertContains(self.client.get(self.url, {"add": provider}), "Save connection")
        with patch.dict(os.environ, MATRIX_DESTINATIONS=""):
            self.assertContains(self.client.get(self.url, {"add": "element"}), "MATRIX_DESTINATIONS")
        self.assertFalse(Channel.objects.exists())
        health = self.client.get(reverse("system_health"))
        self.assertNotContains(health, "Matrix sender")

    def test_connection_form(self):
        """ELM-02, ELM-04, ELM-05"""
        page = self.client.get(self.url, {"add": "element"})
        self.assertContains(page, "Encryption is required.")
        self.assertNotContains(page, "Bot Token")
        self.assertContains(page, SERVER)
        for change in (dict(server="app.element.io:443"), dict(user="nightwatch"), dict(user="@a:b\nc"), dict(access="two words here"),
                       dict(access=""), dict(access="", refresh="secret-refresh-token"), dict(access="x"*5000)):
            with self.subTest(change):
                response = self.post("save_channel", **dict(self.form, **change))
                self.assertEqual(response.status_code, 200)
                self.assertNotContains(response, "secret-access-token")
        self.assertFalse(Channel.objects.exists())
        c = self.connect()
        self.assertEqual(c.config, {"server": SERVER, "user": SENDER})
        self.assertEqual(json.loads(providers.unseal(c)), {"access": "secret-access-token"})
        edit = self.client.get(self.url, {"channel": c.pk, "edit": "1"})
        self.assertContains(edit, SENDER)
        self.assertNotContains(edit, "secret-access-token")
        # The notification worker's key cannot open it, and the sender key cannot open other credentials.
        with patch.dict(os.environ, MATRIX_SECRET_KEY=os.environ["NOTIFY_SECRET_KEY"]), self.assertRaises(providers.Problem):
            providers.unseal(c)

    def test_replacing_the_session_starts_over(self):
        """ENC-10, ENC-12"""
        c = self.connect()
        t = self.room(c)
        self.approve(t)
        sender = MatrixSender.objects.get()
        MatrixSender.objects.update(uses=7, device="OLD", trusted=now(), fingerprint="x")
        fields = dict(channel=c.pk, revision=c.revision)
        # Only the name changes. The same session continues, but every room is reviewed again.
        self.assertEqual(self.post("save_channel", **fields, **dict(self.form, name="Renamed", access="")).status_code, 302)
        same = MatrixSender.objects.get()
        self.assertEqual((same.store, same.uses, same.device), (sender.store, 7, "OLD"))
        self.assertEqual(MatrixRoom.objects.get().approved, "")
        self.assertEqual(self.post("save_channel", channel=c.pk, revision=2, **self.form).status_code, 302)
        fresh = MatrixSender.objects.get()
        self.assertNotEqual(fresh.store, sender.store)
        self.assertEqual((fresh.uses, fresh.device, fresh.trusted), (0, "", None))
        self.assertEqual(self.post("revoke", channel=c.pk, revision=3).status_code, 302)
        c.refresh_from_db()
        self.assertEqual(c.credential, "")
        self.assertNotEqual(MatrixSender.objects.get().store, fresh.store)

    def test_confirmation_command(self):
        """ENC-04"""
        c = self.connect()
        self.assertContains(self.page(c), "The Matrix sender service is not running")
        NoticePulse.objects.create(pk=2)
        page = self.page(c)
        self.assertNotContains(page, "service is not running")
        self.assertContains(page, "Check the connection to see this sender’s session")
        MatrixSender.objects.update(device="ABCDEFG", fingerprint="abcd"*10+"xyz")
        self.assertContains(self.page(c), "/verify ABCDEFG "+"abcd"*10+"xyz")
        MatrixSender.objects.update(trusted=now())
        page = self.page(c)
        self.assertNotContains(page, "/verify")
        self.assertContains(page, "Confirmed in Element")


class Approval(RoomCase):
    def test_room_ids_are_exact(self):
        """ELM-08, ELM-09"""
        c = self.connect()
        for address in ("#soc:example.org", "SOC", "@soc", "-100123", "!soc"):
            response = self.post("save_recipient", channel=c.pk, revision=1, alias="Bad", address=address, projects=[self.project.pk])
            self.assertContains(response, "internal room ID from Element")
        rooms = [self.room(c, address, f"Room {i}") for i, address in enumerate((ROOM, ROOM.lower(), V12))]
        self.assertEqual([t.address for t in rooms], [ROOM, ROOM.lower(), V12])
        self.assertEqual(len({jobs.fingerprint(t) for t in rooms}), 3)
        mail = Recipient(channel=Channel(organization=self.org, provider="smtp"), address="SOC@Example.org")
        self.assertEqual(jobs.fingerprint(mail), jobs.fingerprint(Recipient(channel=mail.channel, address="soc@example.org")))
        self.assertEqual(rooms[0].masked, "!Soc-•••")

    def test_approval_steps(self):
        """ELM-13, ELM-14"""
        c = self.connect()
        t = self.room(c)
        page = self.page(c)
        for text in ("People who can read alerts (2)", "@ann:example.org", "Approve this audience", "Invited people only"):
            self.assertContains(page, text)
        self.assertNotContains(page, "Send verification code")
        for action, data in (("verify", {"confirm_target": "yes"}), ("enable", {}), ("client_test", {})):
            self.assertEqual(self.act(action, t, **data).status_code, 200)
        self.assertContains(self.approve(t, confirm_audience=""), "Confirm that every person listed")
        self.assertContains(self.approve(t, audience="0"*64), "The room changed while this page was open")
        MatrixRoom.objects.update(checked=now()-timedelta(hours=1))
        self.assertContains(self.approve(t), "Check this room again")
        MatrixRoom.objects.update(checked=now(), issues=["This room is not encrypted."])
        self.assertContains(self.approve(t), "This room is not encrypted.")
        MatrixRoom.objects.update(issues=[])
        self.assertFalse(Dispatch.objects.exists())
        self.assertEqual(self.approve(t).status_code, 302)
        room = MatrixRoom.objects.get()
        self.assertEqual((room.approver, room.approved, room.review_by), (self.user, room.audience, now().date()+matrix.REVIEW))
        self.assertEqual(self.act("verify", t, confirm_target="yes").status_code, 302)
        self.assertEqual(Dispatch.objects.get().kind, "verify")
        self.assertEqual(self.act("enable", t).status_code, 200)
        t.refresh_from_db()
        t.challenge, t.expires = jobs.challenge_hash(t, "123456"), now()+timedelta(minutes=10)
        t.save()
        Dispatch.objects.update(state="accepted")
        self.assertContains(self.page(c), "Six-digit code from the room")
        for _ in range(4):
            self.act("confirm", t, code="000000")
        t.refresh_from_db()
        self.assertEqual((t.failures, t.verified), (4, None))
        self.assertEqual(self.act("confirm", t, code="123456").status_code, 302)
        t.refresh_from_db()
        self.assertTrue(t.verified and not t.enabled)
        self.assertEqual(MatrixRoom.objects.get().verified_for, room.audience)
        self.assertEqual(self.act("enable", t).status_code, 302)
        page = self.page(c)
        self.assertContains(page, "Pause room")
        self.assertContains(page, "Review due")
        # Enabling creates no message by itself.
        self.assertEqual(Dispatch.objects.exclude(kind="verify").count(), 0)

    def test_code_expires_and_locks(self):
        """ELM-13"""
        c = self.connect()
        t = self.room(c)
        self.approve(t)
        t.refresh_from_db()
        t.challenge, t.expires = jobs.challenge_hash(t, "123456"), now()-timedelta(seconds=1)
        t.save()
        with self.assertRaises(jobs.Canceled):
            jobs.confirm(t, "123456")
        t.expires = now()+timedelta(minutes=10)
        for _ in range(5):
            self.assertFalse(jobs.confirm(t, "999999"))
        with self.assertRaises(jobs.Canceled):
            jobs.confirm(t, "123456")
        # A room that stopped being approved meanwhile cannot be confirmed with a correct code.
        t.challenge, t.failures = jobs.challenge_hash(t, "123456"), 0
        t.save()
        matrix.pause(t, "Changed.")
        with self.assertRaises(providers.Problem):
            jobs.confirm(t, "123456")

    def test_permissions(self):
        """ELM-11"""
        c = self.connect()
        t = self.room(c)
        other = Organization.objects.create(name="Other")
        stranger = User.objects.create(username="stranger")
        Membership.objects.create(user=stranger, organization=other, role="owner", date_joined=now())
        self.client.force_login(stranger)
        theirs = reverse("organization_notifications", args=["Other"])
        fields = dict(org=other.pk, channel=c.pk, revision=1, target=t.pk, target_revision=1)
        for action in ("check_room", "join_room", "approve_room", "client_test", "verify", "enable"):
            self.assertEqual(self.client.post(theirs, dict(fields, action=action)).status_code, 404, action)
        self.assertEqual(self.client.get(theirs, {"channel": c.pk}).status_code, 404)
        self.client.force_login(self.user)
        self.member.role = "member"
        self.member.save()
        self.assertEqual(self.act("approve_room", t).status_code, 404)
        self.assertFalse(Dispatch.objects.exists())
        foreign = Project.objects.create(organization=other, name="Foreign")
        self.member.role = "owner"
        self.member.save()
        response = self.post("save_recipient", channel=c.pk, revision=1, alias="X", address="!x:example.org", projects=[foreign.pk])
        self.assertEqual(response.status_code, 200)
        # Room actions do nothing on other channels.
        bot = Channel(organization=self.org, name="Bot", provider="telegram", operator=self.user, health="healthy", checked=now())
        bot.credential = providers.seal(bot, "123456:token-for-tests")
        bot.save()
        chat = Recipient.objects.create(channel=bot, alias="Chat", address="-100")
        for action in ("check_room", "join_room", "approve_room", "client_test"):
            self.assertEqual(self.act(action, chat).status_code, 404, action)

    def test_checks_are_queued_for_the_sender_only(self):
        """ELM-06, ELM-07, ENC-12"""
        c = self.connect()
        t = self.room(c)
        self.assertEqual(self.act("check_room", t).status_code, 302)
        self.assertContains(self.act("check_room", t), "Wait one minute")
        self.assertContains(self.act("join_room", t), "Confirm that the sender may join")
        self.assertEqual(self.act("join_room", t, confirm_join="yes").status_code, 302)
        self.assertEqual(sorted(Dispatch.objects.values_list("kind", flat=True)), ["join", "room"])
        with patch.object(providers, "contact") as contact:
            self.assertFalse(jobs.process())
            contact.assert_not_called()
        self.assertEqual(set(Dispatch.objects.values_list("state", flat=True)), {"queued"})
        Channel.objects.update(checked=now()-timedelta(hours=1))
        self.assertContains(self.act("check_room", self.room(c, V12, "Other")), "Check the connection first")

    def test_other_transports_refuse_element(self):
        """ENC-02. The credential can never reach a bot or mail transport."""
        c = self.connect()
        c.config = dict(c.config)
        with patch.dict(os.environ, NOTIFY_SECRET_KEY=os.environ["MATRIX_SECRET_KEY"]), \
                patch.object(providers, "bot") as bot, patch.object(providers, "smtp") as smtp:
            with self.assertRaisesMessage(providers.Problem, "own sender service"):
                providers.contact(c, ROOM, "text")
            bot.assert_not_called()
            smtp.assert_not_called()

    def test_editing_a_room_forgets_it(self):
        """ELM-12, ELM-15"""
        c = self.connect()
        t = self.room(c)
        self.approve(t)
        Recipient.objects.update(verified=now(), enabled=True, canonical=ROOM)
        self.assertEqual(self.act("save_recipient", t, alias="SOC", address=V12, quiet="on", projects=[self.project.pk]).status_code, 302)
        t = Recipient.objects.get()
        room = MatrixRoom.objects.get()
        self.assertEqual((t.address, t.canonical, t.verified, t.enabled), (V12, "", None, False))
        self.assertEqual((room.approved, room.facts, room.quiet), ("", {}, True))

    def test_client_results_stay_separate(self):
        """MXD-11, MXD-12, MXD-13, MXD-14, MXD-16"""
        c = self.connect()
        t = self.room(c)
        self.approve(t)
        Recipient.objects.update(verified=now(), canonical=ROOM, enabled=True)
        MatrixRoom.objects.update(verified_for=MatrixRoom.objects.get().approved)
        self.assertContains(self.page(c), "No client has been tested.")
        for data in (dict(client="Other app", readable="yes", alert="yes"), dict(client="Element Web", readable="maybe", alert="yes"),
                     dict(client="Element Web", readable="yes", alert="?"), dict(client="Element Web", client_version="x"*41, readable="yes", alert="no")):
            self.assertContains(self.act("client_test", t, **data), "Choose the client")
        self.assertEqual(self.act("client_test", t, client="Element X iOS", client_version="26.12", readable="yes", alert="no").status_code, 302)
        self.assertEqual(self.act("client_test", t, client="Element Web", readable="no", alert="untested").status_code, 302)
        page = self.page(c)
        for text in ("Element X iOS 26.12 · Readable · No alert", "Element Web · Not readable · Alert not tested"):
            self.assertContains(page, text)
        health = self.client.get(reverse("system_health"))
        self.assertContains(health, "SOC · Enabled · Nothing accepted yet · Element Web not readable on")
        self.assertContains(health, "Matrix sender heartbeat missing")
        for private in (ROOM, "@ann:example.org", "!Soc"):
            self.assertNotContains(health, private)
        self.act("client_test", t, client="Element X iOS", readable="yes", alert="no")
        self.assertContains(self.client.get(reverse("system_health")), "Element X iOS readable, no alert appeared on")


class Messages(RoomCase):
    def target(self):
        c = self.connect()
        t = self.room(c)
        self.approve(t)
        t.refresh_from_db()
        t.verified, t.enabled, t.canonical = now(), True, t.address
        t.save()
        return t

    def test_no_permission_carries_over(self):
        """MXD-01"""
        from dashboards.notify import auto_email, stable_alerts
        t = self.target()
        route = NoticeRoute(project=self.project, recipient=t, owner=self.user, mode="smart", policy_revision=1,
                            automation={"critical": auto_email.ACTION})
        with self.assertRaises(jobs.Canceled):
            auto_email.grant(route)
        route.automation = {"critical": stable_alerts.ACTION}
        with self.assertRaises(jobs.Canceled):
            stable_alerts.check_grant(route)
        self.assertContains(self.client.get(self.url, {"tab": "automation", "preset": "stable"}), "Element · Matrix")
        self.assertContains(self.client.get(self.url, {"tab": "routing"}), "SOC · Company Matrix")

    def test_plain_text_only(self):
        """MXD-08, MXD-09"""
        t = self.target()
        data = dict(contract.SAMPLE, record_status="published", affected=["@room <b>Gateway</b> 4.2.7-3", "B"]*9,
                    cvss={"version": "3.1", "score": "9.8"})
        body = render.build(t, [(data, None)])
        self.assertTrue(body.startswith("🔴"))
        self.assertIn(data["cve_id"], body)
        self.assertNotRegex(body, "[<>@]")
        self.assertLessEqual(len(body), 900)
        names = [name for name, _ in render.previews(data, None)]
        self.assertEqual(names, ["Email · SMTP", "Telegram", "Bale · بله", "Element · Matrix"])

    def test_case_distinct_rooms_keep_separate_histories(self):
        """ELM-08, MXD-02"""
        from dashboards.notify.models import same_destination
        t = self.target()
        for address in (ROOM, ROOM.lower()):
            other = Recipient.objects.create(channel=t.channel, alias=address[:9]+"2", address=address, canonical=address)
            Dispatch.objects.create(channel=t.channel, recipient=other, kind="stable", state="accepted", cve_id="CVE-2026-1", unique_key=uuid4().hex)
        self.assertEqual(Dispatch.objects.filter(**same_destination(t)).count(), 1)

    def test_history_and_audit(self):
        """ELM-12, ENC-11, MXD-07"""
        from dashboards.governance.audit import journal
        t = self.target()
        route = NoticeRoute.objects.create(project=self.project, recipient=t, owner=self.user, mode="instant", policy_revision=1)
        job = Dispatch.objects.create(channel=t.channel, recipient=t, route=route, kind="instant", state="accepted", cve_id="CVE-2026-1",
            note="Accepted by homeserver.", receipt={"event": "$abcdefghijklmnop", "sessions": 2, "known": 3})
        page = self.client.get(self.url, {"tab": "history"})
        for text in ("Accepted by homeserver.", "Encrypted for 2 of 3 verified sessions", "$abcdefgh…"):
            self.assertContains(page, text)
        for private in ("$abcdefghijklmnop", ROOM, "@ann:example.org"):
            self.assertNotContains(page, private)
        job.attempts = 1
        jobs.record_failure(job, providers.Problem("The members changed.", room=True))
        self.assertEqual(job.state, "held")
        entry = journal(self.org).first()
        self.assertEqual((entry.additional_data["code"], entry.additional_data["provider"]), ("held", "element"))
        self.assertIn("Room audience approved", str([e.changes for e in journal(self.org)]))
        self.assertNotIn("example.org", str([(e.changes, e.additional_data) for e in journal(self.org)]))

    def test_recovery_check(self):
        """ENC-14, MXD-15"""
        from dashboards.governance import recovery
        self.assertNotIn("Matrix sender", [row[0] for row in recovery.checks(self.org)])
        self.target()
        self.assertIn(("Matrix sender", "Review"), [row[:2] for row in recovery.checks(self.org)])
        NoticePulse.objects.create(pk=2)
        MatrixSender.objects.update(trusted=now())
        self.assertIn(("Matrix sender", "Pass"), [row[:2] for row in recovery.checks(self.org)])
        NoticePulse.objects.create(pk=1, seen=now()-timedelta(days=1))
        self.assertFalse(views.health_rows(self.org)["notification_worker"])
