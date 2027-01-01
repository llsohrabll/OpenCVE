"""A small Matrix homeserver and independent Element-like clients for tests. Never used in production.

Everything runs on this machine over real HTTPS. The clients use their own encryption state, so a test
can show that an approved person reads a message and that the server, or anyone else, cannot.
"""
import base64
import json
import ssl
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

HOST, BASE, IP = "matrix.example.org", "/company", "10.20.30.40"
SENDER = "@nightwatch:example.org"
CIPHER = "m.megolm.v1.aes-sha2"


def encoded(raw):
    return base64.b64encode(raw).rstrip(b"=").decode()


def canonical(item):
    return json.dumps({k: v for k, v in item.items() if k not in ("signatures", "unsigned")},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def authority(folder, name=HOST):
    """One throwaway CA and a server certificate for the lab name."""
    def issue(subject, key, issuer, signer, ca):
        start = datetime.now(timezone.utc)-timedelta(days=1)
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(start+timedelta(days=30))
                   .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False))
        if ca:
            builder = builder.add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
        else:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        return builder.sign(signer, hashes.SHA256())

    def title(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    root, leaf = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca = issue(title("Lab CA"), root, title("Lab CA"), root, True)
    cert = issue(title(name), leaf, title("Lab CA"), root, False)
    pem = serialization.Encoding.PEM
    (folder/"ca.crt").write_bytes(ca.public_bytes(pem))
    (folder/"server.pem").write_bytes(cert.public_bytes(pem) + leaf.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return folder/"ca.crt", folder/"server.pem"


class Account:
    """A person's cross-signing identity, as Element creates it on first sign-in."""

    def __init__(self, server, user, identity=True):
        self.server, self.user = server, user
        server.devices.setdefault(user, {})
        if identity:
            self.reset()

    def reset(self):
        self.master, self.signer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.server.masters[self.user] = self.item("master", self.master)
        own = self.item("self_signing", self.signer)
        self.server.signers[self.user] = self.sign(own, self.master)
        for device in self.server.devices[self.user].values():
            device["signatures"][self.user] = {k: v for k, v in device["signatures"][self.user].items() if len(k) < 50}

    @staticmethod
    def public(key):
        return encoded(key.public_key().public_bytes_raw())

    def item(self, usage, key):
        return {"user_id": self.user, "usage": [usage], "keys": {"ed25519:"+self.public(key): self.public(key)}}

    def sign(self, item, key):
        item.setdefault("signatures", {}).setdefault(self.user, {})["ed25519:"+self.public(key)] = encoded(key.sign(canonical(item)))
        return item

    def trust(self, device):
        """What /verify does in Element: the identity signs one exact session key."""
        self.sign(self.server.devices[self.user][device], self.signer)


class Element:
    """One signed-in client. Its keys never touch Nightwatch's code."""

    def __init__(self, server, account, device, folder, trusted=True):
        from nio.crypto import Olm
        from nio.responses import KeysUploadResponse
        from nio.store import SqliteStore
        self.server, self.account, self.user, self.device = server, account, account.user, device
        folder = Path(folder)/(account.user.strip("@").replace(":", "_")+"_"+device)
        folder.mkdir()
        self.store = SqliteStore(self.user, device, str(folder), "lab", "client.db")
        self.olm = Olm(self.user, device, self.store)
        server.upload(self.user, device, self.olm.share_keys())
        self.olm.handle_response(KeysUploadResponse(0, 50))
        if trusted:
            account.trust(device)

    def receive(self):
        """Take the encrypted session messages that the server holds for this client."""
        from nio.events.to_device import ToDeviceEvent
        for event in self.server.inbox.pop((self.user, self.device), []):
            self.olm.decrypt_event(ToDeviceEvent.parse_event(event))

    def read(self, room):
        """Every message in the room as this person sees it. None where it cannot be decrypted."""
        from nio.events.room_events import MegolmEvent
        self.receive()
        found = []
        for event in self.server.rooms[room]["events"]:
            try:
                shown = self.olm.decrypt_event(MegolmEvent.from_dict(dict(event, room_id=room)), room)
                found.append(getattr(shown, "source", {}).get("content"))
            except Exception:
                found.append(None)
        return found

    def close(self):
        self.store.database.close()


class Homeserver:
    def __init__(self, folder):
        self.ca, pem = authority(Path(folder))
        self.devices, self.masters, self.signers, self.once = {}, {}, {}, {}
        self.rooms, self.inbox, self.requests, self.faults, self.transactions = {}, {}, [], [], {}
        self.tokens = {}
        self.refresh = {}
        self.guest = False
        self.versions = ["r0.6.1", "v1.1", "v1.11"]
        self.lock = threading.RLock()
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def handle_any(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(size)) if size else None
                url = urlsplit(self.path)
                with lab.lock:
                    lab.requests.append(dict(method=self.command, path=unquote(url.path), raw=self.path, body=body,
                                             query=parse_qs(url.query), token=self.headers.get("Authorization", ""), at=time.time()))
                    status, reply, headers = lab.answer(self.command, url.path, parse_qs(url.query), body,
                                                        self.headers.get("Authorization", ""))
                if status is None:
                    self.connection.close()
                    return
                raw = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_PUT = do_POST = handle_any

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, *_):
                pass

        self.http = Server(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pem)
        self.http.socket = ctx.wrap_socket(self.http.socket, server_side=True)
        self.port = self.http.server_address[1]
        self.thread = threading.Thread(target=self.http.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        self.thread.start()

    def close(self):
        self.http.shutdown()
        self.http.server_close()

    # Setup used by tests

    def login(self, user, device, token, refresh=None):
        self.tokens[token] = (user, device)
        if refresh:
            self.refresh[refresh] = (user, device)
        self.devices.setdefault(user, {})

    def room(self, room, members, *, version="10", creator=SENDER, **state):
        """state values replace the safe defaults. None removes an event."""
        content = {"m.room.create": {"room_version": version}, "m.room.name": {"name": "SOC"},
                   "m.room.encryption": {"algorithm": CIPHER}, "m.room.join_rules": {"join_rule": "invite"},
                   "m.room.history_visibility": {"history_visibility": "shared"},
                   "m.room.power_levels": {"users": {creator: 100}, "events_default": 0, "state_default": 50}}
        content.update({"m.room."+k: v for k, v in state.items()})
        self.rooms[room] = dict(events=[], state={(k, ""): (creator, v) for k, v in content.items() if v is not None})
        for user, membership in members.items():
            self.member(room, user, membership)
        return room

    def member(self, room, user, membership):
        self.rooms[room]["state"]["m.room.member", user] = (user, {"membership": membership})

    def put_state(self, room, kind, content, key=""):
        self.rooms[room]["state"][kind, key] = (SENDER, content)

    def fail(self, method, part, *replies):
        """Answer the next matching requests with these (status, body, headers) values, before or after acting."""
        self.faults.append([method, part, list(replies)])

    def count(self, method, part):
        return sum(r["method"] == method and part in r["path"] for r in self.requests)

    def upload(self, user, device, body):
        if body.get("device_keys"):
            self.devices.setdefault(user, {})[device] = body["device_keys"]
        self.once.setdefault((user, device), {}).update(body.get("one_time_keys") or {})
        return {"one_time_key_counts": {"signed_curve25519": len(self.once[user, device])}}

    # Requests

    def answer(self, method, path, query, body, auth):
        after = None
        for fault in self.faults:
            if fault[0] == method and fault[1] in unquote(path) and fault[2]:
                reply = fault[2].pop(0)
                if reply == "pass":
                    break
                if len(reply) == 4:
                    after = reply[:3]
                    break
                return reply
        result = self.route(method, path, query, body, auth)
        return after or result

    def route(self, method, path, query, body, auth):
        if not path.startswith(BASE+"/_matrix/client/"):
            return 404, {}, {}
        parts = [unquote(p) for p in path.removeprefix(BASE+"/_matrix/client/").split("/")]
        if parts == ["versions"]:
            return 200, {"versions": self.versions}, {}
        if parts == ["v3", "refresh"]:
            if body.get("refresh_token") not in self.refresh:
                return 401, {"errcode": "M_UNKNOWN_TOKEN"}, {}
            owner = self.refresh.pop(body["refresh_token"])
            self.tokens = {k: v for k, v in self.tokens.items() if v != owner}
            self.login(*owner, "renewed-access-token", "renewed-refresh-token")
            return 200, {"access_token": "renewed-access-token", "refresh_token": "renewed-refresh-token"}, {}
        if auth.removeprefix("Bearer ") not in self.tokens:
            return 401, {"errcode": "M_UNKNOWN_TOKEN"}, {}
        user, device = self.tokens[auth.removeprefix("Bearer ")]
        if parts == ["v3", "account", "whoami"]:
            return 200, {"user_id": user, "device_id": device, "is_guest": self.guest}, {}
        if parts == ["v3", "keys", "upload"]:
            return 200, self.upload(user, device, body), {}
        if parts == ["v3", "keys", "query"]:
            asked = body["device_keys"]
            return 200, {"device_keys": {u: self.devices.get(u, {}) for u in asked},
                         "master_keys": {u: self.masters[u] for u in asked if u in self.masters},
                         "self_signing_keys": {u: self.signers[u] for u in asked if u in self.signers}, "failures": {}}, {}
        if parts == ["v3", "keys", "claim"]:
            given = {}
            for who, names in body["one_time_keys"].items():
                for name in names:
                    keys = self.once.get((who, name), {})
                    if keys:
                        chosen = next(iter(keys))
                        given.setdefault(who, {})[name] = {chosen: keys.pop(chosen)}
            return 200, {"one_time_keys": given, "failures": {}}, {}
        if parts == ["v3", "sync"]:
            wanted = json.loads(query["filter"][0])["room"]["rooms"]
            invites = {r: {"invite_state": {"events": []}} for r in wanted if r in self.rooms
                       and self.rooms[r]["state"].get(("m.room.member", user), ("", {}))[1].get("membership") == "invite"}
            return 200, {"next_batch": "s"+str(len(self.requests)), "rooms": {"invite": invites},
                         "to_device": {"events": self.inbox.pop((user, device), [])},
                         "device_one_time_keys_count": {"signed_curve25519": len(self.once.get((user, device), {}))}}, {}
        if parts[:2] == ["v3", "sendToDevice"]:
            for who, names in body["messages"].items():
                for name, content in names.items():
                    self.inbox.setdefault((who, name), []).append({"type": parts[2], "sender": user, "content": content})
            return 200, {}, {}
        if parts[:2] == ["v3", "rooms"] and parts[2] in self.rooms:
            room = self.rooms[parts[2]]
            membership = room["state"].get(("m.room.member", user), ("", {}))[1].get("membership")
            if parts[3:] == ["join"]:
                if membership not in ("invite", "join"):
                    return 403, {"errcode": "M_FORBIDDEN"}, {}
                self.member(parts[2], user, "join")
                return 200, {"room_id": parts[2]}, {}
            if membership != "join":
                return 403, {"errcode": "M_FORBIDDEN"}, {}
            if parts[3:] == ["state"]:
                return 200, [{"type": kind, "state_key": key, "sender": sender, "content": content}
                             for (kind, key), (sender, content) in room["state"].items()], {}
            if parts[3] == "send" and method == "PUT":
                key = (device, parts[2], parts[5])
                if key not in self.transactions:
                    event = "$event"+str(len(self.transactions)+1)+"-"+"x"*30
                    self.transactions[key] = event
                    room["events"].append({"type": parts[4], "event_id": event, "sender": user,
                                           "origin_server_ts": int(time.time()*1000), "content": body})
                return 200, {"event_id": self.transactions[key]}, {}
        return 404, {"errcode": "M_NOT_FOUND"}, {}


@contextmanager
def homeserver():
    """Run the lab server and let the sender reach it through the normal approved-address path."""
    import socket

    from dashboards.notify import matrix
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        server = Homeserver(folder)
        server.folder = folder
        server.name = f"{HOST}:{server.port}{BASE}"
        real, connect = socket.getaddrinfo, socket.create_connection

        def lookup(host, port, *args, **kwargs):
            if host == HOST:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (IP, port))]
            return real(host, port, *args, **kwargs)

        def dial(address, *args, **kwargs):
            return connect(("127.0.0.1", address[1]) if address[0] == IP else address, *args, **kwargs)

        environment = {"MATRIX_DESTINATIONS": f"{server.name}={IP}", "MATRIX_STATE": str(Path(folder)/"state")}
        with (patch.dict("os.environ", environment), patch.object(matrix, "CA_FILE", server.ca),
              patch.object(matrix.socket, "getaddrinfo", lookup), patch.object(matrix.socket, "create_connection", dial)):
            try:
                yield server
            finally:
                server.close()
