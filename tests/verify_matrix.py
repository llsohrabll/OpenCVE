"""Send through the running Matrix sender to a real homeserver and read the result as another person.

For a disposable installation only. The homeserver, accounts, room and alerts are synthetic.
"""
import hashlib
import hmac
import json
import re
import secrets
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote, urlencode

from django.db import transaction
from django.utils.timezone import now

from cves.models import Cve
from dashboards.ai import contract
from dashboards.matrix_lab import Account, Element
from dashboards.models import SelectionPolicy
from dashboards.notify import jobs, matrix, providers
from dashboards.notify.models import Channel, Dispatch, MatrixRoom, MatrixSender, NoticeRoute, Recipient
from organizations.models import Membership, Organization
from projects.models import Project
from users.models import User

SHARED = "nightwatch-ci-only"
CLIENT = "/_matrix/client/v3"


class Real:
    """What the lab clients need from a homeserver, over its public API."""

    def __init__(self):
        self.url = "https://" + next(iter(matrix.destinations()))
        tls = ssl.create_default_context(cafile=str(matrix.CA_FILE))
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls))
        self.devices, self.masters, self.signers, self.inbox, self.rooms = {}, {}, {}, {}, {}
        self.tokens, self.passwords, self.since = {}, {}, {}

    def call(self, method, path, body=None, who=None, allow=()):
        request = urllib.request.Request(self.url+path, None if body is None else json.dumps(body).encode(), method=method,
                                         headers={"Content-Type": "application/json"})
        if who:
            request.add_header("Authorization", "Bearer "+self.tokens[who])
        try:
            with self.http.open(request, timeout=20) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as error:
            reply = json.loads(error.read() or b"{}")
            if error.code in allow:
                return reply
            raise AssertionError(f"{method} {path.partition('?')[0]}: {error.code} {reply.get('errcode')} {reply.get('error')}") from None

    def register(self, name):
        path, password = "/_synapse/admin/v1/register", secrets.token_urlsafe(16)
        nonce = self.call("GET", path)["nonce"]
        mac = hmac.new(SHARED.encode(), "\0".join((nonce, name, password, "notadmin")).encode(), hashlib.sha1).hexdigest()
        user = self.call("POST", path, dict(nonce=nonce, username=name, password=password, admin=False, mac=mac))["user_id"]
        self.passwords[user] = password
        return user

    def login(self, user, device, renew=False):
        reply = self.call("POST", CLIENT+"/login", dict(type="m.login.password", password=self.passwords[user], device_id=device,
                          identifier={"type": "m.id.user", "user": user}, refresh_token=renew))
        self.tokens[user, device] = reply["access_token"]
        return reply

    def identity(self, user, device):
        """Set up cross-signing as Element does on first sign-in."""
        account = Account(self, user)
        body = {"master_key": self.masters[user], "self_signing_key": self.signers[user]}
        path = CLIENT+"/keys/device_signing/upload"
        reply = self.call("POST", path, body, (user, device), allow=(401,))
        if "session" in reply:
            body["auth"] = dict(type="m.login.password", session=reply["session"], password=self.passwords[user],
                                identifier={"type": "m.id.user", "user": user})
            self.call("POST", path, body, (user, device))
        return account

    def upload(self, user, device, body):
        self.call("POST", CLIENT+"/keys/upload", body, (user, device))
        self.devices.setdefault(user, {})[device] = body["device_keys"]

    def trust(self, account, device, who):
        found = self.call("POST", CLIENT+"/keys/query", {"device_keys": {account.user: []}}, who)["device_keys"]
        self.devices[account.user][device] = found[account.user][device]
        account.trust(device)
        signed = {account.user: {device: self.devices[account.user][device]}}
        assert not self.call("POST", CLIENT+"/keys/signatures/upload", signed, who).get("failures")

    def sync(self, client):
        who = (client.user, client.device)
        query = {"timeout": 0, "filter": json.dumps({"room": {"timeline": {"limit": 50}}})}
        if who in self.since:
            query["since"] = self.since[who]
        reply = self.call("GET", CLIENT+"/sync?"+urlencode(query), who=who)
        self.since[who] = reply["next_batch"]
        self.inbox.setdefault(who, []).extend(reply.get("to_device", {}).get("events", []))
        seen = self.rooms.setdefault(who, {})
        for room, data in reply.get("rooms", {}).get("join", {}).items():
            seen.setdefault(room, []).extend(e for e in data["timeline"]["events"] if e["type"] not in STATE)


STATE = {"m.room."+k for k in ("create", "member", "power_levels", "join_rules", "history_visibility", "guest_access", "encryption", "name")}


class Reader(Element):
    def latest(self, room):
        self.server.sync(self)
        events = self.server.rooms[self.user, self.device].get(room, [])
        assert events and all(e["type"] == "m.room.encrypted" for e in events), [e["type"] for e in events]
        view = type("View", (), dict(inbox=self.server.inbox, rooms={room: {"events": events}}))
        server, self.server = self.server, view
        try:
            return self.read(room)[-1]
        finally:
            self.server = server


def main(folder):
    hs = Real()
    bot, ann, bob = (hs.register(name+secrets.token_hex(3)) for name in ("nightwatch", "ann", "bob"))
    first = hs.login(bot, "NIGHTWATCH", renew=True)
    for who in ((bot, "ELEMENT"), (ann, "PHONE"), (ann, "UNVERIFIED"), (bob, "LAPTOP")):
        hs.login(*who)
    sender = hs.identity(bot, "ELEMENT")
    person, other = hs.identity(ann, "PHONE"), hs.identity(bob, "LAPTOP")
    phone, unverified, laptop = (Reader(hs, a, d, folder, False) for a, d in ((person, "PHONE"), (person, "UNVERIFIED"), (other, "LAPTOP")))
    hs.trust(person, "PHONE", (ann, "PHONE"))
    hs.trust(other, "LAPTOP", (bob, "LAPTOP"))
    room = hs.call("POST", CLIENT+"/createRoom", dict(name="SOC pilot", preset="private_chat", invite=[bot], initial_state=[
        dict(type="m.room.encryption", state_key="", content={"algorithm": matrix.ALGORITHM}),
        dict(type="m.room.guest_access", state_key="", content={"guest_access": "can_join"})]), (ann, "PHONE"))["room_id"]

    user = User.objects.create(username="matrix-ci-"+secrets.token_hex(4), is_superuser=True, is_staff=True)
    org = Organization.objects.create(name=user.username)
    Membership.objects.create(user=user, organization=org, role="owner", date_joined=now())
    project = Project.objects.create(organization=org, name="Pilot", subscriptions={"vendors": ["demo"], "products": []})
    policy = SelectionPolicy.objects.create(project=project, mode="all", enabled_since=now()-timedelta(days=2))
    c = Channel(organization=org, name="Element", provider="element", operator=user,
                config={"server": next(iter(matrix.destinations())), "user": bot})
    c.credential = providers.seal(c, contract.dump({"access": first["access_token"], "refresh": first["refresh_token"]}))
    c.save()

    def wait(job):
        end = time.monotonic()+90
        while time.monotonic() < end:
            job.refresh_from_db()
            if job.state not in ("queued", "working"):
                return job
            time.sleep(.5)
        raise AssertionError(f"{job.kind} is still {job.state}: {job.note}")

    def go(kind, expected, t=None):
        c.refresh_from_db()
        Channel.objects.filter(pk=c.pk).update(available_at=now())
        job = wait(Dispatch.objects.create(channel=c, actor=user, recipient=t, kind=kind, versions=jobs.versions(c, t)))
        assert job.state == expected, (kind, job.state, job.note)
        print(f"{kind}: {job.state} · {job.note}", flush=True)
        return job

    assert "Confirm this sender session" in go("check", "failed").note
    hs.trust(sender, "NIGHTWATCH", (bot, "ELEMENT"))
    assert hs.devices[bot]["NIGHTWATCH"]["keys"]["ed25519:NIGHTWATCH"] == MatrixSender.objects.get(channel=c).fingerprint
    go("check", "ok")

    t = Recipient.objects.create(channel=c, alias="SOC", address=room)
    t.projects.add(project)
    go("room", "ok", t)
    assert matrix.overview(t)["step"] == "join"
    go("join", "ok", t)
    go("room", "ok", t)
    about = MatrixRoom.objects.get(recipient=t)
    assert not about.issues and about.facts["encryption"] == matrix.ALGORITHM, about.issues
    t.refresh_from_db()
    with transaction.atomic():
        matrix.approve(t, user, {"audience": about.audience, "confirm_audience": "yes"})
    t.refresh_from_db()
    go("verify", "accepted", t)
    code = re.search(r"\d{6}", phone.latest(room)["body"])[0]
    assert unverified.latest(room) is None
    t.refresh_from_db()
    with transaction.atomic():
        assert jobs.confirm(t, code)
    t.enabled = True
    t.save()

    route = NoticeRoute.objects.create(project=project, recipient=t, owner=user, mode="instant", active=True, timezone="UTC",
                                       policy_revision=policy.revision, starts=now()-timedelta(days=1))

    def alert():
        cve = Cve.objects.create(cve_id=f"CVE-2099-{secrets.randbelow(900000)+100000}", vendors=["demo", "demo$PRODUCT$example"],
            description="Synthetic alert for a disposable room.", created_at=now()-timedelta(minutes=5),
            metrics={"cvssV3_1": {"data": {"score": "9.8", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}})
        with transaction.atomic():
            jobs.scan(route)
        Channel.objects.filter(pk=c.pk).update(available_at=now())
        return wait(Dispatch.objects.get(route=route, cve_id=cve.cve_id))

    # Longer than the access token's lifetime on this homeserver, so the next message needs a renewed one.
    time.sleep(TOKEN_LIFETIME)
    job = alert()
    assert (job.state, job.receipt["sessions"]) == ("accepted", 1), (job.state, job.note)
    message = phone.latest(room)
    assert job.cve_id in message["body"] and message["msgtype"] == "m.text" and message["m.mentions"] == {}
    assert unverified.latest(room) is None
    c.refresh_from_db()
    assert json.loads(providers.unseal(c))["access"] != first["access_token"], "The access token was not renewed."
    print("alert: encrypted, accepted and read by the approved person only", flush=True)

    hs.call("POST", f"{CLIENT}/rooms/{quote(room, safe='')}/invite", {"user_id": bob}, (ann, "PHONE"))
    job = alert()
    assert job.state == "held", (job.state, job.note)
    print("new invitation: held ·", job.note, flush=True)
    for client in (phone, unverified, laptop):
        client.close()


TOKEN_LIFETIME = 20
with tempfile.TemporaryDirectory() as folder:
    main(Path(folder))
print("Matrix delivery verified against a real homeserver.")
