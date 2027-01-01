"""Matrix servers, rooms and approvals.

The encryption library is not imported here, so the web process never loads it. Only the
optional Matrix worker opens a connection or a sender session (see matrix_device.py).
"""
import http.client
import json
import os
import re
import socket
import ssl
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import quote, urlencode

from django.db import transaction
from django.utils.timezone import now

from dashboards.ai import contract, transport
from dashboards.ai.jobs import Canceled
from .providers import Problem, key, tls_context

PROVIDER = "element"
SECRET = "MATRIX_SECRET_KEY"
CA_FILE = Path("/app/matrix-trust/ca.crt")
ALGORITHM = "m.megolm.v1.aes-sha2"
MEMBERS = 50
REVIEW = timedelta(days=90)
FRESH = timedelta(minutes=35)
ONLINE = timedelta(minutes=3)
LIMIT = 4 * 1024 * 1024

SERVER = r"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?"
USER = re.compile(rf"@[!-9;-~]+:{SERVER}")
# Older rooms end in a server name. Version 12 rooms are a bare hash. Case matters in both.
ROOM = re.compile(rf"!(?:[!-9;-~]+:{SERVER}|[A-Za-z0-9_-]{{43}})")
EVENT = re.compile(r"\$[!-~]{1,254}")
DEVICE = re.compile(r"[!-.0-~]{1,128}")
TOKEN = re.compile(r"[!-~]{8,4096}")
ENTRY = re.compile(r"(?P<host>[a-z0-9.-]+):(?P<port>[0-9]{1,5})(?P<path>(?:/[A-Za-z0-9._~-]+){0,6})=(?P<ip>[0-9A-Fa-f:.]+)")

UNREADY = "without a verified Element session cannot read encrypted alerts."
CLIENTS = ("Element Web", "Element Desktop", "Element Android", "Element iOS", "Element X Android", "Element X iOS")
ALERTS = {"yes": "Alert appeared", "no": "No alert", "untested": "Alert not tested"}


class Expired(Problem):
    """The homeserver no longer accepts this access token."""


def whole(pattern, value, size=255):
    return isinstance(value, str) and len(value.encode()) <= size and bool(pattern.fullmatch(value))


# Approved servers

def destinations():
    """Only the site operator can add a homeserver. Organizations choose from this list."""
    found = {}
    for entry in os.environ.get("MATRIX_DESTINATIONS", "").split():
        match = ENTRY.fullmatch(entry)
        if not match or not transport.DNS.fullmatch(match["host"]) or not 1 <= int(match["port"]) <= 65535:
            continue
        try:
            address = transport.safe_ip(match["ip"])
        except transport.Failure:
            continue
        found.setdefault(f"{match['host']}:{match['port']}{match['path']}", []).append(address)
    return found


def configured():
    """Why Element cannot be set up yet, or nothing."""
    try:
        key(PROVIDER)
    except Problem:
        return "Run python3 deploy.py matrix-key on the server first."
    return "" if destinations() else "Ask the site operator to add the homeserver to MATRIX_DESTINATIONS first."


def trust():
    try:
        return CA_FILE.read_text("ascii") if CA_FILE.exists() else ""
    except (OSError, ValueError):
        raise Problem("The Matrix CA file cannot be read.") from None


def locate(server):
    """Connect to an approved address only, even if DNS answers with something else."""
    allowed = destinations().get(server)
    if not allowed:
        raise Problem("This homeserver is not on the operator's approved list.")
    host = server.partition(":")[0]
    port, slash, path = server.partition(":")[2].partition("/")
    try:
        answers = {transport.safe_ip(r[4][0]) for r in socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)}
    except transport.Failure:
        raise Problem("DNS returned an address outside the approved list.") from None
    except socket.gaierror:
        raise Problem("DNS lookup failed.", retry=60) from None
    usable = sorted(answers & set(allowed), key=lambda ip: (":" in ip, ip))
    if not answers or not answers <= set(allowed) or not usable:
        raise Problem("DNS returned an address outside the approved list.")
    return host, int(port), slash + path, usable[0]


def wait(headers, reply):
    """Retry-After wins over the older millisecond field. One minute without either."""
    value = headers.get("Retry-After", "")
    try:
        delay = int(value)
    except ValueError:
        try:
            delay = (parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()
        except (ValueError, TypeError):
            delay = reply.get("retry_after_ms")
            delay = delay / 1000 if type(delay) in (int, float) else 60
    return max(60, min(int(delay) + 1, 86400))


class Api:
    """One HTTPS request at a time to the approved server. The token is only ever sent as a header."""

    def __init__(self, server, token, renew=None):
        self.server, self.token, self.renew = server, token, renew

    def call(self, method, *path, body=None, query=None, public=False, started=None):
        try:
            return self.once(method, path, body, query, public, started)
        except Expired:
            if public or not self.renew:
                raise
            # One renewal for the same session. The repeated request keeps its transaction ID.
            renew, self.renew = self.renew, None
            self.token = renew(self)
            return self.once(method, path, body, query, public, started)

    def once(self, method, path, body, query, public, started):
        host, port, base, ip = locate(self.server)
        target = base + "/_matrix/client/" + "/".join(quote(p, safe="") for p in path)
        if query:
            target += "?" + urlencode(query)
        headers = {"Host": host if port == 443 else f"{host}:{port}", "Accept": "application/json", "Connection": "close"}
        if not public:
            headers["Authorization"] = "Bearer " + self.token
        data = None if body is None else contract.dump(body).encode()
        if data is not None:
            headers["Content-Type"] = "application/json"
        room = path[1:2] == ("rooms",)
        sending = False
        try:
            ctx = tls_context(trust())
            with closing(http.client.HTTPSConnection(host, port, timeout=15, context=ctx)) as conn:
                with socket.create_connection((ip, port), 8) as raw:
                    conn.sock = ctx.wrap_socket(raw, server_hostname=host)
                    conn.auto_open = False
                    if started:
                        started()
                        sending = True
                    conn.request(method, target, data, headers)
                    with conn.getresponse() as res:
                        code, kind, raw_body = res.status, res.headers.get_content_type(), res.read(LIMIT + 1)
                        return self.read(code, kind, raw_body, res.headers, room, sending)
        except Problem:
            raise
        except ssl.SSLCertVerificationError:
            raise Problem("Certificate verification failed. Check name, validity and CA.") from None
        except ssl.SSLError:
            raise Problem("TLS negotiation failed.", uncertain=sending) from None
        except (TimeoutError, OSError, http.client.HTTPException):
            raise Problem("Connection interrupted or timed out.", uncertain=sending, retry=0 if sending else 60) from None

    @staticmethod
    def read(code, kind, data, headers, room, sending):
        if 300 <= code < 400:
            raise Problem("Unexpected redirect blocked.")
        if len(data) > LIMIT:
            raise Problem("The homeserver's answer is too large. Use a small, dedicated room.", uncertain=sending and code == 200)
        try:
            reply = json.loads(data) if kind == "application/json" else None
        except (ValueError, RecursionError):
            reply = None
        error = reply.get("errcode") if isinstance(reply, dict) else ""
        if code == 429:
            raise Problem("Homeserver rate limit.", retry=wait(headers, reply if isinstance(reply, dict) else {}))
        if code >= 500:
            raise Problem("Homeserver unavailable.", uncertain=sending, retry=0 if sending else 60)
        if code == 401:
            raise Expired("The homeserver no longer accepts this sender session. Provide a new one.", blocked=True)
        if code == 403 and room:
            raise Problem("The sender has no access to this room or may not post in it.", room=True)
        if code == 404 and room:
            raise Problem("The homeserver does not know this room.", room=True)
        if code == 413 or error == "M_TOO_LARGE":
            raise Problem("The homeserver rejected this message as too large.")
        if code != 200:
            raise Problem("No Matrix service at this address. Check the approved server and base path."
                          if code == 404 and not error else "The homeserver rejected this request.")
        if not isinstance(reply, (dict, list)):
            raise Problem("This address did not answer as a Matrix server.", uncertain=sending)
        return reply


# Rooms

def latest(rows):
    """Current state by type and key. Anything malformed is treated as an unknown room."""
    state = {}
    if not isinstance(rows, list):
        raise Problem("The homeserver returned an unreadable room state.", room=True)
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("type"), str) or not isinstance(row.get("state_key"), str)
                or not isinstance(row.get("content"), dict)):
            raise Problem("The homeserver returned an unreadable room state.", room=True)
        state[row["type"], row["state_key"]] = row
    return state


def number(value, default):
    return value if type(value) is int else default


def describe(rows, user):
    """Public facts about one room, its current audience and everything that prevents delivery."""
    state = latest(rows)

    def content(kind):
        return state.get((kind, ""), {}).get("content", {})

    create, levels = state.get(("m.room.create", ""), {}), content("m.room.power_levels")
    about = create.get("content", {})
    members = {k: row["content"].get("membership") for (kind, k), row in state.items() if kind == "m.room.member"}
    present = {k: m for k, m in members.items() if m in ("join", "invite", "knock")}
    others = {k: m for k, m in present.items() if k != user}
    need = number((levels.get("events") or {}).get("m.room.encrypted"), number(levels.get("events_default"), 0))
    have = number((levels.get("users") or {}).get(user), number(levels.get("users_default"), 0))
    facts = dict(
        name=str(content("m.room.name").get("name") or "")[:100],
        version=str(about.get("room_version", "1"))[:20],
        encryption=str(content("m.room.encryption").get("algorithm") or "")[:60],
        history=str(content("m.room.history_visibility").get("history_visibility", "shared"))[:20],
        join=str(content("m.room.join_rules").get("join_rule", "invite"))[:20],
        guests=content("m.room.guest_access").get("guest_access") == "can_join",
        federated=about.get("m.federate") is not False,
        joined=sum(m == "join" for m in others.values()), invited=sum(m == "invite" for m in others.values()),
        bridges=sum("bridge" in kind and bool(row["content"]) for (kind, _), row in state.items()),
        need=need, have=have)
    creators = {create.get("sender"), *(about.get("additional_creators") or ())} if facts["version"] == "12" else set()
    issues = []
    if members.get(user) != "join":
        issues.append("The sender has not joined this room.")
    if about.get("type") == "m.space":
        issues.append("This is a space, not a room.")
    if ("m.room.tombstone", "") in state:
        issues.append("This room was replaced. Nightwatch never follows a replacement by itself.")
    if not facts["encryption"]:
        issues.append("This room is not encrypted.")
    elif facts["encryption"] != ALGORITHM:
        issues.append("This room uses an encryption method that Nightwatch does not support.")
    # Element turns guest access on in every new room. With invitations only, a guest is on the reviewed list like anyone else.
    if facts["join"] != "invite":
        issues.append("People can enter without an invitation. Make the room invite-only.")
    if facts["history"] not in ("shared", "invited", "joined"):
        issues.append("Anyone can read this room's history.")
    if facts["bridges"]:
        issues.append("A bridge can copy messages out of this room.")
    if "knock" in others.values():
        issues.append("Someone is waiting to be let in. Accept or reject the request.")
    if not others:
        issues.append("Nobody else is in this room.")
    if len(others) > MEMBERS:
        issues.append(f"Use a dedicated room with at most {MEMBERS} people.")
    if have < need and user not in creators:
        issues.append("The sender is not allowed to post encrypted messages here.")
    return facts, others, issues


def audience(room, facts, roster, sender):
    """What an approval covers. A new member, identity or rule needs a new approval.

    Invited people are approved together with the members, so accepting that invitation changes nothing.
    """
    rules = {k: facts[k] for k in ("version", "encryption", "history", "join", "guests", "federated", "bridges")}
    return contract.digest([room, rules, sorted([user, master] for user, _, master, *_ in roster), sender])


def unlock(room):
    """The member list is sealed in the database and shown only on the connection page."""
    if not room.roster:
        return []
    try:
        target, rows = json.loads(key(PROVIDER).decrypt(room.roster.encode()))
    except Exception:
        return []
    return rows if target == str(room.recipient_id) else []


def lock(recipient_id, roster):
    return key(PROVIDER).encrypt(contract.dump([str(recipient_id), roster]).encode()).decode()


def overdue(room):
    return bool(room.review_by and room.review_by < now().date())


def standing(t):
    """The saved approval of a room, or the reason it cannot be used."""
    from .models import MatrixRoom
    room = MatrixRoom.objects.filter(recipient=t).first()
    if not room or not room.approved:
        raise Problem(room.reason if room and room.reason else "Check and approve this room first.", room=True)
    if overdue(room):
        raise Problem("The room review is overdue. Approve the room again.", room=True)
    return room


@transaction.atomic
def pause(t, reason):
    """Stop one room. Other rooms on the same connection keep working."""
    from . import jobs
    from .models import MatrixRoom, Recipient
    Recipient.objects.filter(pk=t.pk).update(enabled=False)
    MatrixRoom.objects.filter(recipient=t).update(approved="", reason=reason[:200])
    jobs.control(t.dispatch_set, "pause", reason[:200])


def reset(c, session=True):
    """A changed connection needs every room checked again. A replaced session starts with an empty store."""
    from .models import MatrixRoom, MatrixSender
    MatrixRoom.objects.filter(recipient__channel=c).update(approved="", verified_for="",
        reason="The connection changed. Check and approve this room again.")
    if session:
        MatrixSender.objects.update_or_create(channel=c, defaults=dict(store=uuid.uuid4(), uses=0, device="",
            fingerprint="", master="", trusted=None, synced=None, api=""))


def confirmed(t):
    """Someone in the approved audience read the code. Bind that proof to this audience."""
    from .models import MatrixRoom
    room = standing(t)
    MatrixRoom.objects.filter(pk=room.pk).update(verified_for=room.approved)


def ready(t):
    """A verified room may only be enabled for the audience that read its code."""
    room = standing(t)
    if room.verified_for != room.approved:
        raise Canceled("The audience changed after verification. Send a new code.")


def approve(t, user, data):
    """One person compares the list with the approved team. A new audience also needs a new code."""
    from .models import MatrixRoom
    room = MatrixRoom.objects.select_for_update().filter(recipient=t).first()
    if not room or not room.checked or now() - room.checked > FRESH:
        raise Canceled("Check this room again before approving it.")
    if room.issues:
        raise Canceled(room.issues[0])
    if data.get("audience") != room.audience:
        raise Canceled("The room changed while this page was open. Compare the members again.")
    if data.get("confirm_audience") != "yes":
        raise Canceled("Confirm that every person listed may read these alerts.")
    if room.verified_for != room.audience:
        # Any earlier code was read by a different group of people. Messages prepared for it are not reused.
        from . import jobs
        jobs.control(t.dispatch_set, "cancel")
        t.routes.update(active=False)
        t.verified, t.enabled, t.challenge, t.expires = None, False, "", None
        t.revision += 1
        t.save()
    room.approved, room.reason, room.approver, room.approved_at = room.audience, "", user, now()
    room.review_by = now().date() + REVIEW
    room.save()


def tested(t, user, data):
    """A person's own observation on one client. Nothing here is inferred from a server answer."""
    from .models import MatrixRoom
    room = MatrixRoom.objects.select_for_update().filter(recipient=t).first()
    client, version = data.get("client"), " ".join(data.get("client_version", "").split())
    if not room or not t.verified:
        raise Canceled("Verify this room first.")
    if client not in CLIENTS or data.get("readable") not in ("yes", "no") or data.get("alert") not in ALERTS or len(version) > 40:
        raise Canceled("Choose the client and what you saw on it.")
    room.clients = [dict(client=client, version=version, readable=data["readable"] == "yes", alert=data["alert"],
                         at=now().isoformat(), by=user.get_username()), *room.clients][:12]
    room.save(update_fields=["clients", "updated_at"])


# What administrators see

def overview(t):
    """One room's own status. Acceptance, approval and a person's confirmation stay separate facts."""
    room = getattr(t, "room", None)
    if not room or not room.checked:
        return dict(room=room, state="Not checked", step="check")
    f = room.facts
    if f.get("pending"):
        return dict(room=room, state="Invitation waiting", step="join")
    if room.reason or overdue(room) or not room.approved:
        state, step = ("Review overdue" if overdue(room) else "Needs approval"), "approve"
    elif not t.verified:
        state, step = "Approved · Unverified", "verify"
    else:
        state, step = ("Enabled" if t.enabled else "Verified · Paused"), ""
    HISTORY = {"shared": "Members, including those who join later", "invited": "From the invitation on", "joined": "From joining on"}
    rows = [("Room name", f["name"] or "Not set"), ("Encryption", "On" if f["encryption"] == ALGORITHM else "Not usable"),
            ("Who can enter", "Invited people only" if f["join"] == "invite" else "Not limited to invitations"),
            ("Guest accounts", "Only with an invitation" if f["guests"] else "Blocked"),
            ("Who can read older messages", HISTORY.get(f["history"], "Anyone")),
            ("People", f"{f['joined']} joined · {f['invited']} invited"),
            ("Verified sessions", f"{f['sessions']}" + (f" · {f['unverified']} unverified, no alerts there" if f["unverified"] else "")),
            ("Other homeservers", "Can take part" if f["federated"] else "Blocked"), ("Room version", f["version"])]
    fresh = now() - room.checked < FRESH
    return dict(room=room, state=state, step=step, rows=rows, members=unlock(room), fresh=fresh,
                changed=bool(room.approved and room.approved != room.audience))


def rooms(c):
    """Names and dates only. Addresses and member lists stay on the connection page."""
    found = []
    for t in c.recipients.order_by("alias"):
        about = overview(t)
        room = about["room"]
        found.append(dict(alias=t.alias, state=about["state"], reason=room.reason if room else "", accepted=t.last_sent,
                          test=next(iter(room.clients), None) if room else None))
    return found


def sender_online():
    from .models import NoticePulse
    pulse = NoticePulse.objects.filter(pk=2).first()
    return bool(pulse and now() - pulse.seen < ONLINE)
