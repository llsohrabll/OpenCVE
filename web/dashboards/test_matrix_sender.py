"""Encrypted delivery against a local homeserver, read back by independent clients.

Needs the encryption library, so these run in the Matrix sender image. Each docstring names the plan cases it covers.
"""
import json
import logging
import os
import re
import shutil
import tempfile
from contextlib import ExitStack
from datetime import time, timedelta
from importlib.util import find_spec
from pathlib import Path
from unittest import skipUnless
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.test import TestCase
from django.utils.timezone import now

from cves.models import Cve
from dashboards import matrix_lab as lab
from dashboards.ai import contract
from dashboards.models import SelectionPolicy
from dashboards.notify import jobs, matrix, providers
from dashboards.notify.models import (Channel, Dispatch, MatrixRoom, MatrixSender, NoticeAttempt, NoticePulse, NoticeRoute,
                                      Recipient)
from organizations.models import Membership, Organization
from projects.models import Project
from users.models import User

ROOM, OTHER = "!Soc-Room:example.org", "!soc-room:example.org"
ANN, BOB = "@ann:example.org", "@bob:example.org"
TOKEN, RENEW = "first-access-token", "first-refresh-token"


@skipUnless(find_spec("nio"), "Runs in the Matrix sender image")
class SenderCase(TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, MATRIX_SECRET_KEY=Fernet.generate_key().decode(),
                                       NOTIFY_SECRET_KEY=Fernet.generate_key().decode()))
        self.hs = stack.enter_context(lab.homeserver())
        self.user = User.objects.create(username="manager", is_superuser=True, is_staff=True)
        self.org = Organization.objects.create(name="Organization")
        Membership.objects.create(user=self.user, organization=self.org, role="owner", date_joined=now())
        self.project = Project.objects.create(organization=self.org, name="Products",
                                              subscriptions={"vendors": ["demo"], "products": []})
        self.policy = SelectionPolicy.objects.create(project=self.project, mode="all", enabled_since=now()-timedelta(days=2))
        self.hs.login(lab.SENDER, "NIGHTWATCH", TOKEN)
        self.bot = lab.Account(self.hs, lab.SENDER)
        self.ann = lab.Account(self.hs, ANN)
        self.phone = self.client_for(self.ann, "PHONE")
        self.hs.room(ROOM, {lab.SENDER: "join", ANN: "join"})
        self.c = self.channel()

    def channel(self, **secret):
        c = Channel(organization=self.org, name="Element", provider="element", operator=self.user,
                    config={"server": self.hs.name, "user": lab.SENDER})
        c.credential = providers.seal(c, contract.dump(dict({"access": TOKEN}, **secret)))
        c.save()
        return c

    def client_for(self, account, device, trusted=True):
        client = lab.Element(self.hs, account, device, self.hs.folder, trusted)
        self.addCleanup(client.close)
        return client

    def run_worker(self, times=1):
        for _ in range(times):
            Channel.objects.update(available_at=now())
            Dispatch.objects.filter(state="queued").update(due=now())
            if not jobs.process(element=True):
                break
        self.c.refresh_from_db()

    def go(self, kind, t=None):
        job = Dispatch.objects.create(channel=self.c, actor=self.user, recipient=t, kind=kind, versions=jobs.versions(self.c, t))
        self.run_worker()
        job.refresh_from_db()
        return job

    def connect(self):
        """Check, confirm the session in Element and check again."""
        self.go("check")
        self.bot.trust("NIGHTWATCH")
        self.assertEqual(self.go("check").state, "ok")
        return MatrixSender.objects.get(channel=self.c)

    def add(self, address=ROOM, alias="SOC"):
        t = Recipient.objects.create(channel=self.c, alias=alias, address=address)
        t.projects.add(self.project)
        return t

    def approve(self, t):
        self.assertEqual(self.go("room", t).state, "ok")
        room = MatrixRoom.objects.get(recipient=t)
        t.refresh_from_db()
        matrix.approve(t, self.user, {"audience": room.audience, "confirm_audience": "yes"})
        t.refresh_from_db()
        return room

    def verify(self, t, client=None):
        job = self.go("verify", t)
        self.assertEqual((job.state, job.note), ("accepted", "Accepted by homeserver."))
        code = re.search(r"\d{6}", (client or self.phone).read(t.address)[-1]["body"])[0]
        t.refresh_from_db()
        self.assertTrue(jobs.confirm(t, code))
        matrix.ready(t)
        t.enabled = True
        t.save()
        return job

    def ready(self, address=ROOM, alias="SOC"):
        if not MatrixSender.objects.filter(trusted__isnull=False).exists():
            self.connect()
        t = self.add(address, alias)
        self.approve(t)
        self.verify(t)
        route = NoticeRoute.objects.create(project=self.project, recipient=t, owner=self.user, mode="instant", active=True,
            policy_revision=self.policy.revision, timezone="UTC", starts=now()-timedelta(days=1))
        return t, route

    def publish(self):
        return Cve.objects.create(cve_id=f"CVE-2026-{1000+Cve.objects.count()}", vendors=["demo", "demo$PRODUCT$example"],
            description="Example service @room @ann:example.org <b>unsafe</b>", created_at=now()-timedelta(minutes=5),
            metrics={"cvssV3_1": {"data": {"score": "9.8", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}})

    def queue(self, route):
        cve = self.publish()
        jobs.scan(route)
        return Dispatch.objects.get(route=route, cve_id=cve.cve_id)

    def sent(self, room=ROOM):
        return len(self.hs.rooms[room]["events"])


class Connection(SenderCase):
    def test_check_confirms_identity_and_sends_nothing(self):
        """ELM-04, ELM-06, ENC-04"""
        self.hs.room(OTHER, {lab.SENDER: "invite", ANN: "join"})
        job = self.go("check")
        sender = MatrixSender.objects.get()
        self.assertEqual(job.state, "failed")
        self.assertIn("Confirm this sender session in Element", job.note)
        self.assertEqual((sender.device, sender.trusted), ("NIGHTWATCH", None))
        self.assertEqual(self.hs.devices[lab.SENDER]["NIGHTWATCH"]["keys"]["ed25519:NIGHTWATCH"], sender.fingerprint)
        self.bot.trust("NIGHTWATCH")
        self.assertEqual(self.go("check").note, "Connection available.")
        self.assertEqual((self.c.health, self.c.identity), ("healthy", "NIGHTWATCH · "+lab.SENDER))
        for part in ("/join", "/send/", "/sendToDevice/", "/read_markers", "/receipt", "/presence", "/typing"):
            self.assertFalse([r for r in self.hs.requests if part in r["path"]], part)
        for r in self.hs.requests:
            self.assertNotIn(TOKEN, r["raw"] + json.dumps(r["body"]))
            self.assertEqual(r["token"], "" if r["path"].endswith("/versions") else "Bearer "+TOKEN)
            self.assertTrue(r["path"].startswith(lab.BASE+"/_matrix/client/"))

    def test_wrong_account_device_or_guest(self):
        """ELM-05"""
        self.hs.tokens[TOKEN] = ("@someone:example.org", "NIGHTWATCH")
        self.assertIn("different Matrix account", self.go("check").note)
        self.assertTrue(self.c.paused)
        self.hs.tokens[TOKEN] = (lab.SENDER, "NIGHTWATCH")
        Channel.objects.update(paused=False)
        self.hs.guest = True
        self.assertIn("different Matrix account", self.go("check").note)
        self.hs.guest = False
        Channel.objects.update(paused=False)
        self.hs.tokens[TOKEN] = (lab.SENDER, None)
        self.assertIn("no device", self.go("check").note)
        self.hs.tokens[TOKEN] = (lab.SENDER, "NIGHTWATCH")
        Channel.objects.update(paused=False)
        self.connect()
        self.hs.tokens[TOKEN] = (lab.SENDER, "REPLACED")
        self.assertIn("sender session changed", self.go("check").note)
        self.assertTrue(self.c.paused)
        self.assertFalse(self.hs.count("PUT", "/"))

    def test_session_of_another_app_is_refused(self):
        """ENC-04"""
        self.client_for(self.bot, "NIGHTWATCH")
        self.assertIn("already belongs to another app", self.go("check").note)
        self.assertFalse(self.hs.count("POST", "/keys/upload"))

    def test_untrusted_certificate_and_unapproved_address(self):
        """ELM-02, ELM-03"""
        with tempfile.TemporaryDirectory() as folder:
            other, _ = lab.authority(Path(folder))
            with patch.object(matrix, "CA_FILE", other):
                self.assertIn("Certificate verification failed", self.go("check").note)
        with patch.dict(os.environ, MATRIX_DESTINATIONS=f"{self.hs.name}=10.9.9.9"):
            self.assertIn("outside the approved list", self.go("check").note)
        with patch.dict(os.environ, MATRIX_DESTINATIONS=""):
            self.assertIn("not on the operator's approved list", self.go("check").note)
        self.assertEqual(self.hs.requests, [])
        self.hs.versions = ["r0.6.1"]
        self.assertIn("does not offer the Matrix version", self.go("check").note)
        self.assertEqual({r["token"] for r in self.hs.requests}, {""})

    def test_unexpected_answers(self):
        """ELM-02"""
        for reply, text in (((302, {}, {"Location": "https://elsewhere.example.org/"}), "redirect blocked"),
                            ((200, b"<html>Element</html>", {}), "did not answer as a Matrix server"),
                            ((404, b"", {}), "No Matrix service at this address"),
                            ((200, b"[" * 100000, {}), "did not answer as a Matrix server")):
            with self.subTest(text):
                self.hs.fail("GET", "/versions", reply)
                self.assertIn(text, self.go("check").note)
        self.assertEqual({r["token"] for r in self.hs.requests}, {""})

    def test_renewal_keeps_the_session(self):
        """ENC-09"""
        self.hs.login(lab.SENDER, "NIGHTWATCH", TOKEN, RENEW)
        self.c.credential = providers.seal(self.c, contract.dump({"access": TOKEN, "refresh": RENEW}))
        self.c.save()
        t, route = self.ready()
        job = self.queue(route)
        self.hs.fail("PUT", "/send/m.room.encrypted/", (401, {"errcode": "M_UNKNOWN_TOKEN", "soft_logout": True}, {}))
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual(job.state, "accepted")
        self.assertEqual(self.hs.count("POST", "/refresh"), 1)
        tries = [r for r in self.hs.requests if "/send/m.room.encrypted/" in r["path"]][-2:]
        self.assertEqual(tries[0]["path"], tries[1]["path"])
        self.assertEqual(tries[0]["body"], tries[1]["body"])
        self.assertEqual(json.loads(providers.unseal(self.c)), {"access": "renewed-access-token", "refresh": "renewed-refresh-token"})
        self.assertIn(job.cve_id, self.phone.read(ROOM)[-1]["body"])

    def test_renewal_for_another_session_is_refused(self):
        """ENC-09"""
        self.connect()
        self.hs.refresh[RENEW] = (lab.SENDER, "SOMEONE")
        self.c.credential = providers.seal(self.c, contract.dump({"access": "expired-token", "refresh": RENEW}))
        self.c.save()
        self.assertIn("sender session changed", self.go("check").note)
        self.assertTrue(self.c.paused)

    def test_revoked_session_pauses_only_this_connection(self):
        """ENC-12, MXD-15"""
        t, route = self.ready()
        job = self.queue(route)
        bot = Channel.objects.create(organization=self.org, name="Chat", provider="telegram", operator=self.user,
                                     health="healthy", checked=now(), identity="@lab")
        before = self.sent()
        self.hs.tokens.clear()
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual(job.state, "failed")
        self.assertTrue(self.c.paused)
        self.assertEqual(self.sent(), before)
        bot.refresh_from_db()
        self.assertEqual((bot.paused, bot.health), (False, "healthy"))
        stored = str(list(Dispatch.objects.values())) + str(list(NoticeAttempt.objects.values())) + str(Channel.objects.values())
        self.assertNotIn(TOKEN, stored)

    def test_sender_identity_reset(self):
        """ENC-04"""
        self.ready()
        self.bot.reset()
        self.assertIn("identity changed", self.go("check").note)
        self.assertTrue(self.c.paused)
        Channel.objects.update(paused=False)
        self.assertIn("Confirm this sender session", self.go("check").note)
        self.bot.trust("NIGHTWATCH")
        self.assertEqual(self.go("check").state, "ok")
        # The room approval named the old identity.
        self.assertEqual(MatrixRoom.objects.get().approved, "")


class Rooms(SenderCase):
    def test_exact_invitation_only(self):
        """ELM-06, ELM-07, ELM-08"""
        self.connect()
        for room in (ROOM, OTHER):
            self.hs.room(room, {lab.SENDER: "invite", ANN: "join"})
        t = self.add()
        self.go("room", t)
        about = matrix.overview(t)
        self.assertEqual((about["state"], about["step"]), ("Invitation waiting", "join"))
        self.assertFalse(self.hs.count("POST", "/join"))
        self.assertEqual(self.go("join", t).state, "ok")
        states = {r: self.hs.rooms[r]["state"]["m.room.member", lab.SENDER][1]["membership"] for r in (ROOM, OTHER)}
        self.assertEqual(states, {ROOM: "join", OTHER: "invite"})
        stranger = self.add("!unknown:example.org", "Missing")
        self.assertIn("no open invitation", self.go("join", stranger).note)
        self.assertEqual(self.hs.count("POST", "/join"), 1)
        self.assertEqual(self.c.health, "failed")

    def test_version_twelve_room(self):
        """ELM-08"""
        room = "!" + "aB3_-x" * 7 + "Q"
        self.hs.room(room, {lab.SENDER: "join", ANN: "join"}, version="12", creator=ANN)
        t, _ = self.ready(room)
        self.assertEqual((t.address, t.canonical), (room, room))

    def test_rules_that_block_approval(self):
        """ELM-10, ELM-15, ENC-02"""
        self.connect()
        cases = [
            (dict(encryption=None), "not encrypted"), (dict(encryption={"algorithm": "org.unknown"}), "does not support"),
            (dict(join_rules={"join_rule": "public"}), "without an invitation"), (dict(join_rules={"join_rule": "restricted"}), "without an invitation"),
            (dict(guest_access={"guest_access": "can_join"}, join_rules={"join_rule": "knock"}), "without an invitation"), (dict(history_visibility={"history_visibility": "world_readable"}), "Anyone can read"),
            (dict(tombstone={"replacement_room": OTHER}), "replaced"), (dict(bridge={"bridgebot": "@b:example.org"}), "bridge"),
            (dict(power_levels={"users": {}, "events_default": 0, "events": {"m.room.encrypted": 50}}), "not allowed to post"),
        ]
        for number, (state, text) in enumerate(cases):
            with self.subTest(text, state=state):
                room = f"!case{number}:example.org"
                self.hs.room(room, {lab.SENDER: "join", ANN: "join"}, creator=ANN, **state)
                t = self.add(room, f"Case {number}")
                self.go("room", t)
                about = MatrixRoom.objects.get(recipient=t)
                self.assertIn(text, " ".join(about.issues))
                with self.assertRaises(jobs.Canceled):
                    matrix.approve(t, self.user, {"audience": about.audience, "confirm_audience": "yes"})
        self.assertFalse(self.hs.count("PUT", "/"))

    def test_room_as_element_creates_it(self):
        """ELM-15. Element allows guests by default and hides that setting while the room is invite-only."""
        self.hs.room(ROOM, {lab.SENDER: "join", ANN: "join"}, creator=ANN, guest_access={"guest_access": "can_join"})
        t, route = self.ready()
        self.assertIn(("Guest accounts", "Only with an invitation"), matrix.overview(t)["rows"])
        self.hs.put_state(ROOM, "m.room.join_rules", {"join_rule": "public"})
        job, before = self.queue(route), self.sent()
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual((job.state, self.sent()), ("held", before))

    def test_people_without_element_block_approval(self):
        """ENC-04"""
        self.connect()
        lab.Account(self.hs, BOB, identity=False)
        self.hs.member(ROOM, BOB, "invite")
        t = self.add()
        self.go("room", t)
        room = MatrixRoom.objects.get()
        self.assertIn("1 member without a verified Element session", room.issues[0])
        self.assertEqual(matrix.unlock(room), [[ANN, "join", self.ann.public(self.ann.master), 1, 1], [BOB, "invite", "", 0, 0]])
        self.assertNotIn(ANN, room.roster + str(room.facts))
        self.assertEqual(self.go("room", self.add("!gone:example.org", "Gone")).state, "failed")
        self.assertEqual(self.c.health, "healthy")

    def test_changes_after_approval_hold_the_room(self):
        """ELM-15, ENC-02, ENC-03, ENC-05, MXD-03"""
        def history(): self.hs.put_state(ROOM, "m.room.history_visibility", {"history_visibility": "joined"})
        def newcomer(): (lab.Account(self.hs, BOB), self.client_for(lab.Account(self.hs, BOB), "BOB1"), self.hs.member(ROOM, BOB, "invite"))
        def bridge(): self.hs.put_state(ROOM, "uk.half-shot.bridge", {"protocol": {"id": "irc"}}, "irc")
        def replaced(): self.hs.put_state(ROOM, "m.room.tombstone", {"replacement_room": OTHER})
        def plain(): self.hs.rooms[ROOM]["state"].pop(("m.room.encryption", ""))
        def kicked(): self.hs.member(ROOM, lab.SENDER, "leave")
        def gone(): self.hs.member(ROOM, ANN, "leave")
        def garbled(): self.hs.put_state(ROOM, "m.room.name", ["not", "an", "object"])

        self.hs.room(OTHER, {lab.SENDER: "join", ANN: "join"})
        healthy, other = self.ready(OTHER, "Unaffected")
        for change in (history, newcomer, bridge, replaced, plain, kicked, gone, garbled):
            with self.subTest(change.__name__):
                self.hs.room(ROOM, {lab.SENDER: "join", ANN: "join"})
                t, route = self.ready(alias=change.__name__)
                job = self.queue(route)
                shared = self.hs.count("PUT", "/sendToDevice/")
                before = self.sent()
                change()
                self.run_worker(3)
                job.refresh_from_db()
                t.refresh_from_db()
                self.assertEqual((job.state, t.enabled, self.sent()), ("held", False, before))
                self.assertEqual(self.hs.count("PUT", "/sendToDevice/"), shared)
                self.assertTrue(MatrixRoom.objects.get(recipient=t).reason)
                self.assertEqual((self.c.health, self.c.paused), ("healthy", False))
                t.delete()
                Dispatch.objects.filter(route=other).delete()
        healthy.refresh_from_db()
        self.assertTrue(healthy.enabled)
        job = self.queue(other)
        # The scan also finds the earlier records. Messages that are due together have no fixed order.
        Dispatch.objects.filter(route=other).exclude(pk=job.pk).delete()
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual(job.state, "accepted")

    def test_scheduled_check_notices_a_change(self):
        """ELM-15, MXD-16"""
        t, route = self.ready()
        lab.Account(self.hs, BOB)
        self.hs.member(ROOM, BOB, "invite")
        self.assertEqual(self.go("check").state, "ok")
        t.refresh_from_db()
        self.assertFalse(t.enabled)
        self.assertEqual(matrix.rooms(self.c)[0]["state"], "Needs approval")
        self.assertIn("members, their identity or the room rules changed", matrix.rooms(self.c)[0]["reason"])
        self.assertEqual(self.c.health, "healthy")

    def test_manual_check_notices_a_change(self):
        """ELM-15"""
        t, route = self.ready()
        self.assertEqual(self.go("room", t).state, "ok")
        self.ann.reset()
        self.ann.trust("PHONE")
        job = self.go("room", t)
        t.refresh_from_db()
        self.assertEqual((job.state, t.enabled, matrix.overview(t)["step"]), ("failed", False, "approve"))
        self.approve(t)
        self.assertIsNone(t.verified)

    def test_new_audience_needs_a_new_code_and_gets_no_old_message(self):
        """ENC-05, ENC-13, MXD-03, MXD-05"""
        t, route = self.ready()
        first = self.queue(route)
        self.run_worker()
        held = self.queue(route)
        bob = lab.Account(self.hs, BOB)
        laptop = self.client_for(bob, "BOB1")
        self.hs.member(ROOM, BOB, "join")
        self.run_worker()
        revision = t.revision
        self.approve(t)
        held.refresh_from_db()
        route.refresh_from_db()
        self.assertEqual((held.state, route.active, t.verified, t.revision), ("canceled", False, None, revision+1))
        self.verify(t, laptop)
        # Only the code sent after the approval is readable. The alert from before is not.
        seen = laptop.read(ROOM)
        self.assertEqual([bool(m) for m in seen], [False, False, True])
        # Bob leaves. After another approval the next message uses a key he never receives.
        self.hs.member(ROOM, BOB, "leave")
        self.go("check")
        self.approve(t)
        self.verify(t)
        self.assertIsNone(laptop.read(ROOM)[-1])
        self.assertTrue(self.phone.read(ROOM)[-1])
        first.refresh_from_db()
        self.assertEqual(first.state, "accepted")

    def test_accepting_an_approved_invitation_changes_nothing(self):
        """ELM-15"""
        bob = lab.Account(self.hs, BOB)
        laptop = self.client_for(bob, "BOB1")
        self.hs.member(ROOM, BOB, "invite")
        t, route = self.ready()
        self.hs.member(ROOM, BOB, "join")
        job = self.queue(route)
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual(job.state, "accepted")
        self.assertIn(job.cve_id, laptop.read(ROOM)[-1]["body"])

    def test_review_date_passes(self):
        """ELM-15"""
        t, route = self.ready()
        job = self.queue(route)
        MatrixRoom.objects.update(review_by=now().date()-timedelta(days=1))
        before = self.sent()
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual((job.state, self.sent()), ("held", before))
        self.assertIn("review is overdue", job.note)
        self.approve(t)
        # The same people read the code before, so no new code is needed.
        matrix.ready(t)
        self.assertTrue(t.verified)


class Delivery(SenderCase):
    def test_encrypted_alert_reaches_the_approved_person_only(self):
        """ELM-12, ENC-01, ENC-11, MXD-08"""
        t, route = self.ready()
        stolen = self.client_for(self.ann, "UNKNOWN", trusted=False)
        outsider = self.client_for(lab.Account(self.hs, BOB), "BOB1")
        job = self.queue(route)
        self.run_worker()
        job.refresh_from_db()
        t.refresh_from_db()
        event = self.hs.rooms[ROOM]["events"][-1]
        self.assertEqual((job.state, job.note), ("accepted", "Accepted by homeserver."))
        self.assertEqual((t.address, t.canonical, job.receipt["event"]), (ROOM, ROOM, event["event_id"]))
        self.assertEqual((job.receipt["sessions"], job.receipt["known"]), (1, 1))
        self.assertEqual((event["type"], set(event["content"])), ("m.room.encrypted",
                         {"algorithm", "sender_key", "ciphertext", "session_id", "device_id"}))
        message = self.phone.read(ROOM)[-1]
        self.assertEqual(set(message), {"msgtype", "body", "m.mentions"})
        self.assertEqual((message["msgtype"], message["m.mentions"]), ("m.text", {}))
        self.assertIn(job.cve_id, message["body"])
        self.assertNotIn("formatted_body", message)
        for client in (stolen, outsider):
            self.assertIsNone(client.read(ROOM)[-1])
        traffic = json.dumps([[r["path"], r["body"]] for r in self.hs.requests], ensure_ascii=False)
        for secret in (job.cve_id, message["body"][:40], "کد تأیید"):
            self.assertNotIn(secret, traffic)
        allowed = re.compile(r"/company/_matrix/client/(versions|v3/(account/whoami|keys/(upload|query|claim)|sync|sendToDevice/m\.room\.encrypted/\w+"
                             r"|rooms/[^/]+/(state|join|send/m\.room\.encrypted/\w+)))")
        for r in self.hs.requests:
            self.assertRegex(r["path"], allowed)
            if r["path"].endswith("/sync"):
                self.assertIn(json.loads(r["query"]["filter"][0])["room"]["rooms"], ([], [ROOM]))

    def test_people_and_keys_are_never_stored(self):
        """ENC-11, ENC-14"""
        import sqlite3
        t, route = self.ready()
        self.hs.put_state(ROOM, "m.room.topic", {"topic": "private-sentinel"})
        self.hs.rooms[ROOM]["events"].append({"type": "m.room.message", "event_id": "$x", "sender": ANN, "origin_server_ts": 1,
                                              "content": {"msgtype": "m.text", "body": "chat-sentinel"}})
        self.queue(route)
        self.run_worker()
        sender = MatrixSender.objects.get()
        folder = Path(os.environ["MATRIX_STATE"])/sender.store.hex
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["lock", "sender.db", "use"])
        raw = (folder/"sender.db").read_bytes()
        for secret in (TOKEN, "sentinel", os.environ["MATRIX_SECRET_KEY"], "CVE-2026"):
            self.assertNotIn(secret.encode(), raw)
        with sqlite3.connect(folder/"sender.db") as db:
            self.assertEqual(db.execute("select count(*) from megolminboundsessions").fetchone()[0], 0)
        db.close()
        rows = str([list(m.objects.values()) for m in (Channel, Dispatch, MatrixRoom, MatrixSender, NoticeAttempt)])
        for secret in (TOKEN, "sentinel", ANN):
            self.assertNotIn(secret, rows)

    def test_nothing_private_is_logged(self):
        """ENC-11, ENC-14. The application's own settings log everything at debug level."""
        seen = []
        handler = logging.Handler()
        handler.emit = lambda record: seen.append(f"{record.name} {record.getMessage()} {record.args}")
        logger = logging.getLogger()
        level = logger.level
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        try:
            logging.getLogger("dashboards").debug("The handler works.")
            t, route = self.ready()
            job = self.queue(route)
            self.run_worker()
            self.hs.tokens.clear()
            self.queue(route)
            self.run_worker()
        finally:
            logger.removeHandler(handler)
            logger.setLevel(level)
        text = "\n".join(seen)
        self.assertIn("The handler works.", text)
        for private in ("example.org", TOKEN, "NIGHTWATCH", "PHONE", job.cve_id, os.environ["MATRIX_SECRET_KEY"]):
            self.assertNotIn(private, text)

    def test_restart_keeps_the_session(self):
        """ENC-06, ENC-13"""
        t, route = self.ready()
        before = self.sent()
        for _ in range(3):
            self.queue(route)
            self.run_worker()
        self.run_worker(3)
        self.assertEqual(self.sent(), before+3)
        self.assertEqual(self.hs.count("POST", "/keys/upload"), 1)
        events = self.hs.rooms[ROOM]["events"]
        self.assertEqual(len({e["content"]["session_id"] for e in events}), len(events))
        self.assertEqual({e["content"]["device_id"] for e in events}, {"NIGHTWATCH"})
        self.assertTrue(all(self.phone.read(ROOM)))

    def test_one_time_keys_are_refilled(self):
        """ENC-06"""
        self.connect()
        self.hs.once[lab.SENDER, "NIGHTWATCH"] = {}
        self.assertEqual(self.go("check").state, "ok")
        self.assertGreater(len(self.hs.once[lab.SENDER, "NIGHTWATCH"]), 20)

    def test_second_process_cannot_use_the_session(self):
        """ENC-07, MXD-04"""
        from dashboards.notify import matrix_device
        t, route = self.ready()
        job = self.queue(route)
        before, sender = self.sent(), MatrixSender.objects.get()
        with matrix_device.exclusive(matrix_device.root()/sender.store.hex/"lock"):
            self.run_worker()
        job.refresh_from_db()
        self.assertEqual((job.state, self.sent()), ("queued", before))
        self.assertIn("Another process", job.note)
        # Another copy moved on between reading and claiming the counter.
        MatrixSender.objects.update(uses=sender.uses+3)
        with self.assertRaises(providers.Problem):
            matrix_device.advance(sender, matrix_device.root()/sender.store.hex)
        MatrixSender.objects.update(uses=sender.uses)
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual((job.state, self.sent()), ("accepted", before+1))

    def test_busy_connection_is_not_claimed_twice(self):
        """ENC-07"""
        t, route = self.ready()
        self.queue(route)
        self.queue(route)
        Dispatch.objects.filter(state="queued").update(due=now())
        Channel.objects.update(available_at=now())
        self.assertEqual(len(jobs.claim(True)), 1)
        Channel.objects.update(available_at=now())
        self.assertEqual(jobs.claim(True), [])

    def test_lost_or_restored_state_never_sends(self):
        """ENC-08, ENC-14, MXD-15"""
        from dashboards.notify import matrix_device
        t, route = self.ready()
        folder = matrix_device.root()/MatrixSender.objects.get().store.hex
        backup = folder.with_name("backup")
        shutil.copytree(folder, backup)
        self.queue(route)
        self.run_worker()
        before = self.sent()

        def blocked(text):
            self.queue(route)
            self.run_worker()
            self.assertIn(text, self.c.detail)
            self.assertEqual((self.c.paused, self.sent()), (True, before))
            Channel.objects.update(paused=False)
            Dispatch.objects.exclude(state="accepted").delete()

        current = folder.with_name("current")
        folder.rename(current)
        shutil.copytree(backup, folder)
        blocked("does not match this database")
        shutil.rmtree(folder)
        blocked("stored sender session is missing")
        shutil.rmtree(folder)
        current.rename(folder)
        # The database is older than the session, as after restoring a backup on the same host.
        MatrixSender.objects.update(uses=1)
        blocked("does not match this database")

    def test_rate_limits(self):
        """MXD-06"""
        t, route = self.ready()
        self.hs.room(OTHER, {lab.SENDER: "join", ANN: "join"})
        for headers, body, low in (({"Retry-After": "120"}, {"retry_after_ms": 5000}, 120), ({}, {"retry_after_ms": 300000}, 300),
                                   ({}, {}, 60), ({"Retry-After": "soon"}, {"retry_after_ms": "x"}, 60)):
            with self.subTest(low=low, body=body):
                job = self.queue(route)
                before = self.sent()
                self.hs.fail("PUT", "/send/m.room.encrypted/", (429, {"errcode": "M_LIMIT_EXCEEDED", **body}, headers))
                self.run_worker()
                job.refresh_from_db()
                self.assertEqual((job.state, job.note, self.sent()), ("queued", "Homeserver rate limit.", before))
                wait = (job.due-now()).total_seconds()
                self.assertTrue(low-5 <= wait <= low+20, wait)
                self.assertGreater(self.c.available_at, now()+timedelta(seconds=low-5))
                first = job.receipt["transaction"]
                self.run_worker()
                job.refresh_from_db()
                self.assertEqual((job.state, self.sent(), job.receipt["transaction"]), ("accepted", before+1, first))

    def test_unknown_outcomes_are_never_repeated(self):
        """MXD-07, ENC-10"""
        t, route = self.ready()
        for reply in ((None, {}, {}, "after"), (200, {}, {}, "after"), (200, {"event_id": "no"}, {}, "after"),
                                        (502, {}, {}, "after"), (200, b"proxy page", {}, "after")):
            with self.subTest(reply=reply[:2]):
                job = self.queue(route)
                before = self.sent()
                self.hs.fail("PUT", "/send/m.room.encrypted/", reply)
                self.run_worker(3)
                job.refresh_from_db()
                self.assertEqual((job.state, self.sent()), ("uncertain", before+1))
                self.assertTrue(job.receipt["transaction"] and "event" not in job.receipt)
        # A replaced session cannot repeat an earlier message, even after an administrator marks it as missing.
        job = self.queue(route)
        self.hs.fail("PUT", "/send/m.room.encrypted/", (None, {}, {}, "after"))
        self.run_worker()
        self.c.revision += 1
        self.c.save()
        matrix.reset(self.c)
        job.refresh_from_db()
        jobs.ledger(job, "failed", "Non-delivery confirmed by administrator.")
        with self.assertRaises(jobs.Canceled):
            jobs.inspect(job)

    def test_failures_before_sending(self):
        """MXD-04, MXD-06"""
        t, route = self.ready()
        job = self.queue(route)
        before = self.sent()
        self.hs.fail("GET", "/state", (503, {}, {}))
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual((job.state, self.sent()), ("queued", before))
        self.hs.fail("POST", "/keys/query", "pass", (200, {"device_keys": {}, "failures": {"example.org": {}}}, {}))
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual((job.state, job.note), ("queued", "The current sessions of a room member could not be read."))
        self.assertEqual(self.c.health, "failed" if self.c.detail.startswith("Homeserver unavailable") else "healthy")
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual((job.state, self.sent()), ("accepted", before+1))

    def test_server_cannot_add_a_listener(self):
        """ENC-04. A hostile homeserver adds a session, changes its keys or forges an identity."""
        t, route = self.ready()
        spy = self.client_for(lab.Account(self.hs, "@spy:example.org"), "SPY")
        real = self.hs.devices[ANN]["PHONE"]
        fake = json.loads(json.dumps(self.hs.devices["@spy:example.org"]["SPY"]))
        for change in ({"SPY": dict(fake, user_id=ANN)}, {"SPY": fake},
                       {"PHONE": dict(real, keys={**real["keys"], "curve25519:PHONE": fake["keys"]["curve25519:SPY"]})}):
            with self.subTest(change=list(change)):
                self.hs.devices[ANN] = {"PHONE": real, **change}
                job = self.queue(route)
                self.run_worker()
                job.refresh_from_db()
                self.assertIn(job.state, ("accepted", "queued"))
                self.assertFalse(self.hs.inbox.get((ANN, "SPY")))
                self.assertFalse(any(spy.read(ROOM)))
                Dispatch.objects.filter(pk=job.pk).delete()
        self.hs.devices[ANN] = {"PHONE": real}
        self.hs.signers[ANN] = self.hs.signers["@spy:example.org"]
        job, before = self.queue(route), self.sent()
        self.run_worker()
        self.assertEqual(self.sent(), before)

    def test_missing_keys_wait_instead_of_sending_unreadable_text(self):
        """ENC-02, MXD-14"""
        t, route = self.ready()
        tablet = self.client_for(self.ann, "TABLET")
        self.hs.once[ANN, "TABLET"] = {}
        job = self.queue(route)
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual((job.state, job.receipt["sessions"], job.receipt["known"]), ("accepted", 1, 2))
        self.assertIsNone(tablet.read(ROOM)[-1])
        del self.hs.devices[ANN]["PHONE"]
        job, before = self.queue(route), self.sent()
        self.run_worker()
        job.refresh_from_db()
        self.assertEqual((job.state, self.sent()), ("queued", before))
        self.assertIn("No verified session", job.note)
        self.assertEqual(self.c.health, "healthy")

    def test_quiet_digest(self):
        """MXD-10"""
        t, route = self.ready()
        MatrixRoom.objects.update(quiet=True)
        self.queue(route)
        self.run_worker()
        self.assertEqual(self.phone.read(ROOM)[-1]["msgtype"], "m.text")
        daily = NoticeRoute.objects.create(project=self.project, recipient=t, owner=self.user, mode="daily", active=True, daily_at=time(8, 30),
            policy_revision=self.policy.revision, timezone="UTC", starts=now()-timedelta(days=1))
        jobs.scan(daily)
        self.run_worker()
        job = Dispatch.objects.get(route=daily)
        self.assertEqual((job.state, self.phone.read(ROOM)[-1]["msgtype"]), ("accepted", "m.notice"))

    def test_worker_command(self):
        """ELM-01, MXD-16"""
        from django.core.management import call_command
        from dashboards.notify import matrix_device
        self.connect()
        stray = matrix_device.root()/("0"*32)
        stray.mkdir()
        os.utime(stray, (1, 1))
        # The worker replaces old database connections. This test runs inside one.
        with patch("dashboards.management.commands.matrix_worker.close_old_connections") as refresh:
            call_command("matrix_worker", once=True)
        refresh.assert_called_once_with()
        self.assertTrue(matrix.sender_online())
        self.assertFalse(stray.exists())
        self.assertTrue((matrix_device.root()/MatrixSender.objects.get().store.hex).exists())
        self.assertEqual(NoticePulse.objects.filter(pk=1).count(), 0)
