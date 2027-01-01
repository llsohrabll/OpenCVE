"""The Matrix sender session: identity, trust, rooms and encrypted delivery.

Only the optional Matrix worker imports this module. matrix-nio handles the encryption, its sessions
and their storage. Every network request goes through matrix.Api. Room conversations are never
requested, and room keys are never written to disk.
"""
import hashlib
import hmac
import json
import logging
import os
import shutil
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from django.utils.timezone import now
from nio.crypto import Olm
from nio.crypto.memorystores import GroupSessionStore
from nio.events.to_device import OlmEvent, ToDeviceEvent
from nio.responses import KeysClaimResponse, KeysQueryResponse, KeysUploadResponse
from nio.store import SqliteStore

from dashboards.ai import contract, transport
from . import matrix, providers
from .matrix import Problem
from .models import Channel, MatrixRoom, MatrixSender

# These libraries log people, sessions and every stored value. The application logs at debug level by default.
for name in ("nio", "peewee"):
    logging.getLogger(name).setLevel(logging.CRITICAL + 1)

OPERATION = 75
PAYLOAD = 48 * 1024
TEXT = 16 * 1024
KEYS = 20
SILENT = {"presence": {"types": []}, "account_data": {"types": []}}
STORE = "sender.db"


def root():
    return Path(os.environ.get("MATRIX_STATE", "/app/matrix-state"))


class Store(SqliteStore):
    """Keeps the sender's own session. It never keeps a key that could decrypt a room message."""

    def save_inbound_group_session(self, session):
        pass

    def load_inbound_group_sessions(self):
        return GroupSessionStore()


@contextmanager
def exclusive(path):
    """One process per sender session on this machine."""
    with open(path, "a+b") as handle:
        try:
            try:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except ImportError:
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise Problem("Another process is using this sender session.", retry=60) from None
        yield


def secret(sender):
    """Encrypts the stored session. Without the deployment key a copied volume is unusable."""
    providers.key(matrix.PROVIDER)
    material = f"matrix-store.{sender.pk}.{sender.store}".encode()
    return hmac.new(os.environ[matrix.SECRET].encode(), material, hashlib.sha256).hexdigest()


def advance(sender, folder):
    """Count every use in the database and beside the stored session.

    A restored or copied session does not match any more. It must not send, because its
    encryption state may already have been used.
    """
    mark = folder / "use"
    try:
        found = int(mark.read_text("ascii"))
    except FileNotFoundError:
        found = None
    except (OSError, ValueError):
        found = -1
    if found is None and sender.uses:
        raise Problem("The stored sender session is missing. Provide a new session for this sender.", blocked=True)
    # The worker can stop between the two writes below, so one step ahead is normal.
    if found is not None and found not in (sender.uses, sender.uses + 1):
        raise Problem("The stored sender session does not match this database. Provide a new session.", blocked=True)
    step = sender.uses + 1
    temporary = folder / "use.new"
    temporary.write_text(str(step), "ascii")
    os.replace(temporary, mark)
    if not MatrixSender.objects.filter(pk=sender.pk, store=sender.store, uses=sender.uses).update(uses=step):
        raise Problem("Another process is using this sender session.", retry=60)
    sender.uses = step


def signed(olm, item, signer, user):
    """Does this object carry a valid signature by the given public key of this user?"""
    try:
        return bool(signer) and olm.verify_json(item, signer, user, signer)
    except Exception:
        return False


def public(reply, kind, usage, user):
    item = (reply.get(kind) or {}).get(user)
    keys = item.get("keys") if isinstance(item, dict) else None
    if not isinstance(keys, dict) or len(keys) != 1 or item.get("user_id") != user or usage not in (item.get("usage") or ()):
        return None, ""
    name, value = next(iter(keys.items()))
    return (item, value) if isinstance(value, str) and name == "ed25519:" + value else (None, "")


def identity(olm, reply, user):
    """Return the person's identity key, the sessions that identity signed, and all of their sessions."""
    found = (reply.get("device_keys") or {}).get(user)
    devices = {}
    for name, item in (found if isinstance(found, dict) else {}).items():
        keys = item.get("keys") if isinstance(item, dict) else None
        if (isinstance(keys, dict) and item.get("user_id") == user and item.get("device_id") == name
                and isinstance(item.get("signatures"), dict)
                and all(isinstance(keys.get(f"{kind}:{name}"), str) for kind in ("ed25519", "curve25519"))):
            devices[name] = item
    _, master = public(reply, "master_keys", "master", user)
    own, signer = public(reply, "self_signing_keys", "self_signing", user)
    if not master or not own or not signed(olm, own, master, user):
        return master, {}, devices
    trusted = {name: (item["keys"]["ed25519:" + name], item["keys"]["curve25519:" + name]) for name, item in devices.items()
               if signed(olm, item, signer, user) and signed_by_device(olm, item, user, name)}
    return master, trusted, devices


def signed_by_device(olm, item, user, name):
    try:
        return olm.verify_json(item, item["keys"]["ed25519:" + name], user, name)
    except Exception:
        return False


class Session:
    def __init__(self, channel, sender, api, olm):
        self.channel, self.sender, self.api, self.olm = channel, sender, api, olm
        self.user = channel.config["user"]
        self.fresh = False

    # The sender's own account and session

    def keys(self, users, room=False):
        reply = self.api.call("POST", "v3", "keys", "query", body={"device_keys": {u: [] for u in users}, "timeout": 10000})
        if not isinstance(reply, dict) or reply.get("failures"):
            raise Problem("The current sessions of a room member could not be read." if room else
                          "The sender account's sessions could not be read.", retry=300, room=room)
        return reply

    def register(self):
        """Publish this session's public keys once. A session used by another app is refused."""
        reply = self.keys([self.user])
        master, trusted, devices = identity(self.olm, reply, self.user)
        mine, own = devices.get(self.sender.device), self.olm.account.identity_keys
        if mine:
            listed = mine["keys"]
            if (listed["ed25519:" + self.sender.device], listed["curve25519:" + self.sender.device]) != (own["ed25519"], own["curve25519"]):
                raise Problem("This session already belongs to another app. Provide a new session for Nightwatch only.", blocked=True)
            if not self.olm.account.shared:
                self.olm.handle_response(KeysUploadResponse(0, 0))
        elif self.olm.account.shared:
            raise Problem("The homeserver no longer knows this sender session. Provide a new one.", blocked=True)
        else:
            self.publish()
        self.sender.fingerprint = own["ed25519"]
        known = trusted.get(self.sender.device) == (own["ed25519"], own["curve25519"])
        if self.sender.master and self.sender.trusted and master != self.sender.master:
            self.sender.trusted = None
            self.sender.save()
            raise Problem("The sender account's identity changed. Confirm the sender session in Element again.", blocked=True)
        self.sender.master = master
        self.sender.trusted = (self.sender.trusted or now()) if known else None
        self.sender.save()
        self.fresh = True

    def publish(self):
        content = self.olm.share_keys()
        # Save the private halves first. A lost answer must not leave keys on the server that nobody holds.
        self.olm.save_account()
        reply = self.api.call("POST", "v3", "keys", "upload", body=content)
        counts = reply.get("one_time_key_counts") if isinstance(reply, dict) else None
        if not isinstance(counts, dict):
            raise Problem("This address did not answer as a Matrix server.")
        self.olm.handle_response(KeysUploadResponse(0, matrix.number(counts.get("signed_curve25519"), 0)))

    def sync(self):
        """Receive encrypted session messages addressed to this sender. No rooms, people or presence."""
        query = {"filter": contract.dump({"room": {"rooms": []}, **SILENT}), "timeout": "0", "set_presence": "offline"}
        since = self.olm.store.load_sync_token()
        if since:
            query["since"] = since
        reply = self.api.call("GET", "v3", "sync", query=query)
        if not isinstance(reply, dict) or not isinstance(reply.get("next_batch"), str):
            raise Problem("This address did not answer as a Matrix server.")
        for event in ((reply.get("to_device") or {}).get("events") or ())[:500]:
            if not isinstance(event, dict) or event.get("type") != "m.room.encrypted":
                continue
            try:
                parsed = ToDeviceEvent.parse_event(event)
                if isinstance(parsed, OlmEvent):
                    self.olm.decrypt_event(parsed)
            except Exception:
                continue
        # Keys from other people are only needed to keep the one-to-one sessions healthy.
        self.olm.inbound_group_store = GroupSessionStore()
        self.olm.store.save_sync_token(reply["next_batch"])
        left = (reply.get("device_one_time_keys_count") or {}).get("signed_curve25519")
        self.olm.uploaded_key_count = matrix.number(left, 0)
        if self.olm.uploaded_key_count < KEYS:
            self.publish()
        self.sender.synced = now()
        self.sender.save(update_fields=["synced"])

    def confirmed(self):
        if not self.fresh:
            self.register()
        if not self.sender.trusted:
            raise Problem("Confirm this sender session in Element. The exact command is shown on this connection.")

    # Rooms

    def invited(self, room):
        rooms = {"rooms": [room], "timeline": {"limit": 0}, "state": {"types": []}, "ephemeral": {"types": []}, "account_data": {"types": []}}
        reply = self.api.call("GET", "v3", "sync", query={
            "filter": contract.dump({"room": rooms, **SILENT}), "timeout": "0", "set_presence": "offline"})
        return isinstance(reply, dict) and room in ((reply.get("rooms") or {}).get("invite") or {})

    def inspect(self, room):
        """Read the room as it is now. Nothing is joined, sent or marked as read."""
        try:
            rows = self.api.call("GET", "v3", "rooms", room, "state")
        except Problem as error:
            if not error.room:
                raise
            if self.invited(room):
                return dict(facts={"pending": True}, roster=[], issues=["Accept the invitation to this room first."], audience="", trusted={})
            raise
        facts, people, issues = matrix.describe(rows, self.user)
        roster, trusted, known = [], {}, {}
        if people and len(people) <= matrix.MEMBERS:
            reply = self.keys(sorted(people), room=True)
            for user, state in sorted(people.items()):
                master, trusted[user], known[user] = identity(self.olm, reply, user)
                roster.append([user, state, master, len(trusted[user]), len(known[user])])
            self.olm.handle_response(KeysQueryResponse(known, {}))
            unready = sum(not row[3] for row in roster)
            if unready:
                issues.append(f"{unready} member{'s' if unready > 1 else ''} {matrix.UNREADY}")
        facts.update(sessions=sum(row[3] for row in roster), unverified=sum(row[4] - row[3] for row in roster))
        return dict(facts=facts, roster=roster, issues=issues, trusted=trusted,
                    audience=matrix.audience(room, facts, roster, self.sender.master))

    def observe(self, t):
        """Save what the connection page shows. The member list is sealed."""
        room, _ = MatrixRoom.objects.get_or_create(recipient=t)
        try:
            seen = self.inspect(t.address)
        except Problem as error:
            if error.room and not error.retry:
                # An older observation must not be approved after the room became unreachable.
                room.issues, room.audience, room.roster, room.checked = [str(error)], "", "", now()
                room.save(update_fields=["issues", "audience", "roster", "checked", "updated_at"])
            raise
        room.facts, room.issues, room.audience = seen["facts"], seen["issues"], seen["audience"]
        room.roster, room.checked = matrix.lock(t.pk, seen["roster"]), now()
        room.save(update_fields=["facts", "issues", "audience", "roster", "checked", "updated_at"])
        return seen

    def authorize(self, t):
        """The room must still be exactly what a person approved."""
        room = matrix.standing(t)
        seen = self.observe(t)
        # People without a current session were approved as they are. They simply cannot read new messages.
        blocking = [issue for issue in seen["issues"] if not issue.endswith(matrix.UNREADY)]
        if blocking:
            raise Problem(blocking[0], room=True)
        if seen["audience"] != room.approved:
            raise Problem("The members, their identity or the room rules changed. Compare them and approve the room again.", room=True)
        return seen

    def join(self, t):
        if not self.invited(t.address):
            raise Problem("There is no open invitation for exactly this room ID.")
        reply = self.api.call("POST", "v3", "rooms", t.address, "join", body={})
        if not isinstance(reply, dict) or reply.get("room_id") != t.address:
            raise Problem("The homeserver joined a different room. Check the room ID.")

    # Delivery

    def select(self, trusted):
        """Only sessions signed by an approved identity may receive the message key."""
        chosen = set()
        for user, good in trusted.items():
            for device in list(self.olm.device_store.active_user_devices(user)):
                if good.get(device.id) == (device.ed25519, device.curve25519):
                    self.olm.verify_device(device)
                    chosen.add((user, device.id))
                else:
                    self.olm.blacklist_device(device)
        return chosen

    def share(self, room, users, chosen):
        """A new message key for every message, so a former member can never read a later alert."""
        missing = {user: {name: "signed_curve25519" for name in names if (user, name) in chosen}
                   for user, names in self.olm.get_missing_sessions(users).items()}
        missing = {user: names for user, names in missing.items() if names}
        if missing:
            reply = self.api.call("POST", "v3", "keys", "claim", body={"one_time_keys": missing, "timeout": 10000})
            keys = reply.get("one_time_keys") if isinstance(reply, dict) else None
            usable = {user: {name: key for name, key in names.items() if name in missing[user] and isinstance(key, dict) and key}
                      for user, names in (keys if isinstance(keys, dict) else {}).items()
                      if user in missing and isinstance(names, dict)}
            self.olm.handle_response(KeysClaimResponse(usable, {}, room))
        self.olm.outbound_group_sessions.pop(room, None)
        reached = set()
        while True:
            sharing, content = self.olm.share_group_session(room, users, ignore_missing_sessions=True)
            if not sharing:
                break
            if not sharing <= chosen:
                raise Problem("An unapproved session was selected. Nothing was sent.", blocked=True)
            self.api.call("PUT", "v3", "sendToDevice", "m.room.encrypted", uuid.uuid4().hex, body=content)
            self.olm.outbound_group_sessions[room].users_shared_with.update(sharing)
            reached |= sharing
        if not reached:
            raise Problem("No verified session in this room can receive the message right now.", retry=300, room=True)
        self.olm.outbound_group_sessions[room].mark_as_shared()
        return reached

    def send(self, t, text, logical, record, started, quiet=False):
        """Returns the homeserver's receipt. It proves acceptance, not that anyone read the message."""
        room = t.address
        if len(text.encode()) > TEXT:
            raise Problem("The message is too long for this channel.")
        seen = self.authorize(t)
        users = [row[0] for row in seen["roster"]]
        reached = self.share(room, users, self.select(seen["trusted"]))
        # The empty mention list is explicit. Names inside advisory text never notify anyone.
        content = {"msgtype": "m.notice" if quiet and t.room.quiet else "m.text", "body": text, "m.mentions": {}}
        body = self.olm.group_encrypt(room, {"type": "m.room.message", "content": content})
        self.olm.outbound_group_sessions.pop(room, None)
        self.olm.inbound_group_store = GroupSessionStore()
        if len(contract.dump(body)) > PAYLOAD:
            raise Problem("The message is too long for this channel.")
        # The same message on the same session keeps its ID, so the homeserver drops a repeated request.
        payload = contract.digest(content)
        transaction = contract.digest([str(logical), payload, self.sender.device, self.api.server])[:40]
        receipt = dict(transaction=transaction, payload=payload, device=self.sender.device,
                       sessions=len(reached), known=seen["facts"]["sessions"])
        record(receipt)
        reply = self.api.call("PUT", "v3", "rooms", room, "send", "m.room.encrypted", transaction, body=body, started=started)
        event = reply.get("event_id") if isinstance(reply, dict) else None
        if not matrix.whole(matrix.EVENT, event):
            raise Problem("The homeserver returned an incomplete receipt.", uncertain=True)
        receipt["event"] = event
        record(receipt)
        return event


def renewal(c, credential):
    """Exchange the refresh token once. The new pair is saved before it is used."""
    def renew(api):
        reply = api.once("POST", ("v3", "refresh"), {"refresh_token": credential["refresh"]}, None, True, None)
        token = reply.get("access_token") if isinstance(reply, dict) else None
        following = reply.get("refresh_token", credential["refresh"]) if isinstance(reply, dict) else None
        if not matrix.whole(matrix.TOKEN, token, 4096) or not matrix.whole(matrix.TOKEN, following, 4096):
            raise Problem("The sender session could not be renewed. Provide a new one.", blocked=True)
        sealed = providers.seal(c, contract.dump(dict(access=token, refresh=following)))
        if not Channel.objects.filter(pk=c.pk, revision=c.revision, credential=c.credential).update(credential=sealed):
            raise Problem("The connection changed during this operation.", retry=60)
        c.credential = sealed
        account(c, MatrixSender.objects.get(channel=c), matrix.Api(api.server, token))
        return token
    return renew


def account(c, sender, api):
    """The token must belong to the expected account and to the session confirmed earlier."""
    me = api.call("GET", "v3", "account", "whoami")
    me = me if isinstance(me, dict) else {}
    if me.get("user_id") != c.config["user"] or me.get("is_guest"):
        raise Problem("This session belongs to a different Matrix account.", blocked=True)
    device = me.get("device_id")
    if not matrix.whole(matrix.DEVICE, device):
        raise Problem("This credential has no device. Provide a session created for Nightwatch.", blocked=True)
    if sender.device and device != sender.device:
        raise Problem("The sender session changed. Replace the credential and confirm the new session.", blocked=True)
    sender.device = device


@contextmanager
def session(c):
    """Open the sender for one operation. Nothing is kept in memory afterwards."""
    credential = json.loads(providers.unseal(c))
    server = c.config["server"]
    api = matrix.Api(server, credential["access"], renewal(c, credential) if credential.get("refresh") else None)
    versions = matrix.Api(server, "").call("GET", "versions", public=True)
    offered = [v for v in (versions.get("versions") if isinstance(versions, dict) else None) or () if isinstance(v, str)]
    if not any(v.startswith("v1.") for v in offered):
        raise Problem("This homeserver does not offer the Matrix version that Nightwatch needs.")
    sender, _ = MatrixSender.objects.get_or_create(channel=c)
    account(c, sender, api)
    sender.api = max(offered, key=lambda v: [int(n) if n.isdecimal() else 0 for n in v.lstrip("vr").split(".")])[:20]
    sender.save(update_fields=["device", "api"])
    folder = root() / sender.store.hex
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        with exclusive(folder / "lock"):
            advance(sender, folder)
            store = Store(c.config["user"], sender.device, str(folder), secret(sender), STORE)
            try:
                yield Session(c, sender, api, Olm(c.config["user"], sender.device, store))
            finally:
                store.database.close()
    except OSError as error:
        if isinstance(error, TimeoutError):
            raise
        raise Problem("The sender state volume is not writable.", blocked=True) from None


def check(c):
    """Connection, account, trust and every approved room. Sends nothing and joins nothing."""
    with session(c) as s:
        s.register()
        s.sync()
        s.confirmed()
        for t in c.recipients.filter(room__approved__gt="", verified__isnull=False).order_by("room__checked")[:20]:
            try:
                s.authorize(t)
            except Problem as error:
                if not error.room:
                    raise
                if not error.retry:
                    matrix.pause(t, str(error))
        return f"{s.sender.device} · {s.user}"[:128]


def visit(c, t, join):
    with session(c) as s:
        s.register()
        s.sync()
        s.confirmed()
        if join:
            s.join(t)
        room = MatrixRoom.objects.filter(recipient=t).first()
        if room and room.approved and not matrix.overdue(room):
            s.authorize(t)
        else:
            s.observe(t)


def deliver(c, job, text, record, started):
    with session(c) as s:
        s.register()
        s.sync()
        s.confirmed()
        return s.send(job.recipient, text, job.message_id, record, started, job.kind in ("daily", "weekly"))


def contact(c, job, text=None, record=None):
    """The Matrix counterpart of providers.contact. Errors carry no server text."""
    started = False

    def submitted():
        nonlocal started
        started = True

    try:
        with transport.deadline(OPERATION):
            if job.kind == "check":
                return check(c)
            if job.kind in ("room", "join"):
                return visit(c, job.recipient, job.kind == "join")
            return deliver(c, job, text, record, submitted)
    except Problem:
        raise
    except TimeoutError:
        raise Problem("Connection interrupted or timed out.", uncertain=started, retry=0 if started else 60) from None
    except Exception:
        raise Problem("Unexpected response or sender state error.", uncertain=started) from None


def tidy():
    """Remove sessions that no connection uses any more, after a week."""
    used = {s.hex for s in MatrixSender.objects.values_list("store", flat=True)}
    if not root().is_dir():
        return
    for folder in root().iterdir():
        try:
            uuid.UUID(folder.name)
        except ValueError:
            continue
        mark = folder / "use"
        if folder.is_dir() and folder.name not in used and time.time() - (mark if mark.exists() else folder).stat().st_mtime > 7*86400:
            shutil.rmtree(folder, ignore_errors=True)
