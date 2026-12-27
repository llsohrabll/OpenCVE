import json
import os
import ssl
from datetime import timedelta
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.test import Client, TestCase
from django.urls import reverse
from django.utils.timezone import now

from cves.models import Cve
from dashboards.ai import contract, jobs, transport
from dashboards.models import AIEndpoint, AIRun, SelectionPolicy
from organizations.models import Membership, Organization
from projects.models import Project
from users.models import User

TOKEN = "fixture-only-never-use"
ORG = "PrivateTeam"
MODEL = "test-instruct"
DEST = "model.example.org:443/v1=10.4.0.8"


def answer(cve=contract.SAMPLE["cve_id"]):
    return {"cve_id": cve, "subject_fa": "بررسی امنیتی", "summary_fa": "نسخه را بررسی کنید",
            "affected_fa": "نسخه متأثر", "impact_fa": "اختلال در سرویس", "actions_fa": ["نسخه را بررسی کنید"],
            "uncertainties_fa": [], "chat_fa": "وضعیت را بررسی کنید", "review_required": False,
            "evidence_ids": [{"field": k, "ids": ["S1"]} for k in
                             ("summary_fa", "affected_fa", "impact_fa", "actions_fa[0]")]}


def chat(cve=contract.SAMPLE["cve_id"]):
    return {"model": MODEL, "choices": [{"message": {"content": contract.dump(answer(cve))}}]}


class ManagerTests(TestCase):
    def setUp(self):
        env = patch.dict(os.environ, AI_SECRET_KEY=Fernet.generate_key().decode(), AI_DESTINATIONS=DEST)
        env.start()
        self.addCleanup(env.stop)
        self.user = User.objects.create(username="operator", is_superuser=True, is_staff=True)
        self.org = Organization.objects.create(name=ORG)
        self.member = Membership.objects.create(user=self.user, organization=self.org, role="owner", date_joined=now())
        self.client.force_login(self.user)
        self.url = reverse("ai_manager")
        self.settings_data = dict(name="Test model", domain="model.example.org", ip="10.4.0.8", port=443,
                                  path="/v1/chat/completions", model=MODEL, seconds=30, daily_limit=1, token=TOKEN)
        self.project = Project.objects.create(organization=self.org, name="SecretProject",
                                               subscriptions={"vendors": ["demo"], "products": []})
        self.cve = Cve.objects.create(cve_id="CVE-2025-1234", vendors=["demo", "demo$PRODUCT$example"],
                                     description="Example service. https://example.org owner@example.org 10.1.2.3",
                                     created_at=now() - timedelta(hours=2))
        self.policy = SelectionPolicy.objects.create(project=self.project, mode="all", enabled_since=now())

    def post(self, action, tab="connection", **data):
        ep = AIEndpoint.objects.first()
        args = {"org": self.org.pk, "revision": ep.revision if ep else 0, "action": action}
        return self.client.post(self.url + "?tab=" + tab, {**args, **data})

    def save(self):
        response = self.post("save", **self.settings_data)
        self.assertEqual(response.status_code, 302)
        return AIEndpoint.objects.get()

    def sample(self):
        ep = self.save()
        self.assertEqual(self.post("sample").status_code, 302)
        with patch.object(transport, "request", return_value=chat()):
            jobs.process()
        ep.refresh_from_db()
        self.assertTrue(jobs.ready(ep))
        self.assertFalse(ep.enabled)
        self.assertEqual(self.post("enable").status_code, 302)
        ep.refresh_from_db()
        return ep

    def inspect(self):
        return self.post("inspect", "prompt", cve=self.cve.cve_id, project=self.project.pk)

    def send(self, approval):
        return self.post("preview", "prompt", cve=self.cve.cve_id, project=self.project.pk, approval=approval)

    def test_permissions_and_forms(self):
        for tab in ("connection", "activity", "prompt", "projects"):
            self.assertContains(self.client.get(self.url, {"tab": tab}), "AI Manager")
        csrf = Client(enforce_csrf_checks=True)
        csrf.force_login(self.user)
        self.assertEqual(csrf.post(self.url, {"action": "sample"}).status_code, 403)
        self.assertEqual(self.post("save", **self.settings_data, org="wrong").status_code, 409)
        self.member.role = "member"
        self.member.save()
        self.assertEqual(self.client.get(self.url).status_code, 404)
        self.assertEqual(self.post("save", **self.settings_data).status_code, 404)
        self.member.role = "owner"
        self.member.save()
        self.user.is_superuser = False
        self.user.save()
        self.assertEqual(self.client.get(self.url).status_code, 404)
        self.client.logout()
        self.assertEqual(self.client.get(self.url).status_code, 302)

    def test_key_scope_rotation_and_no_secret_echo(self):
        ep = self.sample()
        self.assertEqual(ep.path, "/v1")
        self.assertEqual(transport.decrypt(ep), TOKEN)
        self.assertNotIn(TOKEN, ep.credential)
        self.assertNotIn(TOKEN, str(list(ep.runs.values())))
        for tab in ("connection", "activity", "prompt", "projects"):
            self.assertNotContains(self.client.get(self.url, {"tab": tab}), TOKEN)
        self.post("save", **{**self.settings_data, "token": "new-credential"})
        ep.refresh_from_db()
        self.assertTrue(ep.pending and ep.credential)
        self.assertFalse(jobs.ready(ep))
        self.post("discard")
        ep.refresh_from_db()
        self.assertEqual(transport.decrypt(ep), TOKEN)
        self.post("save", **{**self.settings_data, "domain": "changed.example.org", "token": ""})
        ep.refresh_from_db()
        self.assertFalse(ep.credential or ep.pending or ep.enabled)

    def test_invalid_destination_and_changed_policy(self):
        for value in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "224.1.1.1", "168.63.129.16", "::1",
                      "fe80::1", "::ffff:127.0.0.1"):
            with self.assertRaises(transport.Failure):
                transport.safe_ip(value)
        for override in ({"domain": "https://a@b.com"}, {"ip": "10.8.8.8"}, {"path": "/v1/../api"},
                         {"port": "8080"}, {"model": "bad model"}, {"seconds": 0}):
            self.assertNotContains(self.post("save", **{**self.settings_data, **override}), TOKEN)
            self.assertFalse(AIEndpoint.objects.exists())
        ep = self.sample()
        with patch.dict(os.environ, AI_DESTINATIONS=""):
            self.assertFalse(jobs.ready(ep))
        dns = [(None, None, None, None, ("10.4.0.8", 443)), (None, None, None, None, ("10.4.0.7", 443))]
        with patch("socket.getaddrinfo", return_value=dns), patch("socket.socket") as sock:
            with self.assertRaises(transport.Failure):
                transport.request(ep, None, lambda *x: None, lambda: None)
            sock.assert_not_called()

    def test_queue_rate_limit_and_check_does_not_enable(self):
        ep = self.save()
        self.assertEqual(self.post("check").status_code, 302)
        self.assertContains(self.post("sample"), "progress")
        self.assertTrue(self.client.get(self.url, {"poll": "1"}).json()["active"])
        with patch.object(transport, "request", return_value={"data": [{"id": MODEL}]}):
            jobs.process()
        ep.refresh_from_db()
        self.assertFalse(jobs.ready(ep))
        self.assertContains(self.post("sample"), "per minute")
        self.assertContains(self.post("enable"), "successful sample")
        self.assertEqual(ep.runs.get(kind="check").state, "ok")

    def test_permission_lost_before_generation(self):
        self.save()
        self.post("sample")
        self.member.delete()
        with patch.object(transport, "request") as send:
            jobs.process()
            send.assert_not_called()
        self.assertEqual(AIRun.objects.get(kind="sample").state, "canceled")

    def test_revoke_cancels_pending(self):
        ep = self.save()
        self.post("sample")
        self.post("revoke")
        with patch.object(transport, "request") as send:
            jobs.process()
            send.assert_not_called()
        ep.refresh_from_db()
        self.assertFalse(ep.credential or ep.pending)
        self.assertEqual(ep.runs.get(kind="sample").state, "canceled")

    def test_confirmation_deduplication_and_data_boundary(self):
        ep = self.sample()
        response = self.inspect()
        payload = response.context["outbound"]
        for private in (ORG, self.project.name, TOKEN, "owner@", "https://", "10.1.2.3"):
            self.assertNotIn(private, payload)
        self.assertContains(self.send("invalid"), "Inspect the record again")
        self.assertEqual(self.send(response.context["approval"]).status_code, 302)
        with patch.object(transport, "request", return_value=chat(self.cve.cve_id)) as send:
            jobs.process()
            messages = send.call_args.args[1]["messages"]
            self.assertEqual(messages[0]["role"], "system")
            self.assertEqual(messages[1], {"role": "user", "content": payload})
        self.assertEqual(jobs.budget(ep), 0)
        self.assertContains(self.client.get(self.url, {"tab": "activity"}), "Private draft")
        self.assertContains(self.send(response.context["approval"]), "already exists")
        self.cve.cve_id = "CVE-2025-5678"
        self.cve.save()
        self.assertContains(self.send(self.inspect().context["approval"]), "limit reached")

    def test_public_title_and_vector_use_selected_rating(self):
        cve = self.cve
        cve.title = "RCE in Example Server https://example.org owner@example.org"
        cve.metrics = {"cvssV3_1": {"data": {"score": "bad", "vector": "CVSS:3.1/AV:L"}},
                       "cvssV4_0": {"data": {"score": 9.2, "vector": "CVSS:4.0/AV:N/AC:L"}}}
        record = contract.evidence(cve)
        source = record["evidence"][0]
        self.assertIn("RCE in Example Server", source["title"])
        self.assertNotIn("example.org", source["title"])
        self.assertIn("Example service.", source["excerpt"])
        self.assertEqual(source["cvss_attack_vector"], "Network")
        cve.metrics["cvssV4_0"]["data"]["vector"] = {"private": "skip"}
        self.assertIsNone(contract.evidence(cve)["evidence"][0]["cvss_attack_vector"])
        cve.title = "Updated headline"
        self.assertNotEqual(contract.digest(record), contract.digest(contract.evidence(cve)))

    def test_stale_evidence_and_policy(self):
        self.sample()
        token = self.inspect().context["approval"]
        self.cve.description = "changed"
        self.cve.save()
        self.assertContains(self.send(token), "Inspect the record again")
        self.send(self.inspect().context["approval"])
        self.policy.mode = "off"
        self.policy.save()
        with patch.object(transport, "request") as send:
            jobs.process()
            send.assert_not_called()
        self.assertEqual(AIRun.objects.get(kind="preview").state, "canceled")

    def test_history_and_rollback(self):
        ep = self.sample()
        self.post("prompt", "prompt", text=contract.DEFAULT_PROMPT + " test", reason="Testing")
        self.post("rollback", "prompt", restore=ep.prompts.get(version=1).pk, reason="Rollback")
        ep.refresh_from_db()
        self.assertEqual(ep.prompt_version, 3)
        self.assertFalse(ep.enabled or jobs.ready(ep))
        self.assertEqual(ep.prompts.get(version=3).text, contract.DEFAULT_PROMPT)

    def test_three_failures_and_one_recovery(self):
        ep = self.save()
        with patch.object(transport, "request", side_effect=transport.Failure("API rejected the token.")):
            for _ in range(3):
                ep.runs.update(created_at=now()-timedelta(minutes=2))
                self.post("check")
                jobs.process()
            ep.refresh_from_db()
            self.assertGreater(ep.recover_at, now())
            self.assertContains(self.post("sample"), "paused")
            ep.recover_at = now() - timedelta(seconds=1)
            ep.save()
            ep.runs.update(created_at=now()-timedelta(minutes=2))
            jobs.process()
            self.assertFalse(jobs.process())
            self.assertEqual(ep.runs.filter(kind="recovery").count(), 1)

    def test_structured_output_is_held(self):
        ep = self.save()
        for change in ({"cve_id": "CVE-2025-8888"}, {"evidence_ids": []}, {"extra": True},
                       {"actions_fa": ["English only"]}, {"review_required": 1},
                       {"subject_fa": "بررسی\nHeader"}, {"chat_fa": "بررسی https://example.org"},
                       {"summary_fa": "بررسی نسخه 6.99"}, {"impact_fa": "نسخه <b>جدید</b>"}):
            with self.assertRaises(contract.InvalidOutput):
                contract.validate(contract.dump({**answer(), **change}), contract.SAMPLE)
        self.post("sample")
        with patch.object(transport, "request", return_value=chat("CVE-2025-8888")) as send:
            jobs.process()
            self.assertEqual(send.call_count, 2)
        run = ep.runs.get(kind="sample")
        self.assertEqual(run.state, "held")
        self.assertFalse(run.draft)

    def test_provider_errors(self):
        for code, text in [(302, "Redirect"), (401, "token"), (403, "permission"),
                           (404, "route"), (429, "rate"), (503, "unavailable")]:
            with self.assertRaisesRegex(transport.Failure, text):
                transport.status(code, True)
        ep = self.save()
        with patch("socket.getaddrinfo", return_value=[(0,0,0,0,(ep.ip,443))]), patch("socket.socket"), \
                patch("ssl.create_default_context") as ctx, patch.object(transport, "decrypt") as secret:
            ctx.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError()
            with self.assertRaisesRegex(transport.Failure, "trusted"):
                transport.request(ep, None, lambda *x: None, lambda: None)
            secret.assert_not_called()

    def test_prompt_before_config_and_exact_snapshot(self):
        response = self.client.get(self.url, {"tab": "prompt"})
        self.assertContains(response, "Save new version")
        self.assertNotContains(response, "readonly")
        custom = contract.DEFAULT_PROMPT + "\nنسخه ویژه برای آزمون"
        self.assertEqual(self.post("prompt", "prompt", text=custom, reason="Pilot").status_code, 302)
        ep = AIEndpoint.objects.get()
        self.assertFalse(ep.credential or ep.pending or ep.enabled)
        self.assertEqual(ep.prompt_version, 2)
        self.assertEqual(ep.prompts.get(version=1).text, contract.DEFAULT_PROMPT)
        self.save()
        self.post("sample")
        with patch.object(transport, "request", return_value=chat()) as http:
            jobs.process()
            sent = http.call_args.args[1]["messages"]
            self.assertEqual(sent[0], {"role": "system", "content": custom})
            self.assertEqual(json.loads(sent[1]["content"]), contract.SAMPLE)
        run = ep.runs.get(kind="sample")
        self.post("prompt", "prompt", text=contract.DEFAULT_PROMPT, reason="Another revision")
        activity = self.client.get(self.url, {"tab": "activity", "run": run.pk})
        self.assertContains(activity, "System prompt used for this run")
        self.assertEqual(activity.context["used_prompt"].text, custom)

    def test_combo_requires_pinned_reply_id(self):
        self.settings_data.update(seconds=165, reasoning_effort="none", response_model="upstream/service-v2")
        ep = self.save()
        self.assertEqual(ep.seconds, 165)
        with patch.object(transport, "request", return_value=chat()) as http:
            with self.assertRaisesRegex(transport.Failure, "configured ID"):
                transport.execute(ep, contract.DEFAULT_PROMPT, contract.SAMPLE, lambda *_: None, lambda: None)
            body = http.call_args.args[1]
            self.assertEqual(body["model"], MODEL)
            self.assertEqual(body["reasoning_effort"], "none")
            self.assertNotIn("max_tokens", body)
            self.assertIs(body["stream"], True)
        self.post("sample")
        reply = {**chat(), "model": "upstream/service-v2"}
        with patch.object(transport, "request", return_value=reply):
            jobs.process()
        ep.refresh_from_db()
        self.assertTrue(jobs.ready(ep))
        ep.response_model = "different"
        self.assertFalse(jobs.ready(ep))

    def test_bad_routing_settings_and_gateway_status(self):
        for opt in ({"response_model": "unsupported *"}, {"reasoning_effort": "other"}, {"seconds": 221}):
            self.post("save", **{**self.settings_data, **opt})
            self.assertFalse(AIEndpoint.objects.exists())
        with self.assertRaisesRegex(transport.Failure, "timed out"):
            transport.status(524, True)

    def test_https_sample_with_ephemeral_internal_ca(self):
        self._https_sample(False)

    def test_https_stream_with_ephemeral_internal_ca(self):
        self._https_sample(True)

    def _https_sample(self, as_stream):
        # The only connection in this test is a temporary local TLS fixture.
        import tempfile
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from pathlib import Path
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        received = []

        class FakeModel(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                received.append((self.path, self.headers.get("Authorization"),
                                 json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                if as_stream:
                    from .test_ai_streaming import DONE, frame
                    text = contract.dump(answer())
                    data = frame(text[:20], model=MODEL) + frame(text[20:], model=MODEL, finish="stop") + DONE
                else:
                    data = contract.dump(chat()).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8" if as_stream else "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with tempfile.TemporaryDirectory() as folder, HTTPServer(("127.0.0.1", 0), FakeModel) as server:
            key = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "model.example.org")])
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                    .serial_number(x509.random_serial_number()).not_valid_before(now()-timedelta(days=1))
                    .not_valid_after(now()+timedelta(days=1))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName("model.example.org")]), False)
                    .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
                    .sign(key, hashes.SHA256()))
            crt, pem = Path(folder)/"ca.crt", Path(folder)/"fixture.pem"
            crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(crt, pem)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            server.timeout = 8
            server_thread = threading.Thread(target=server.handle_request, daemon=True)
            server_thread.start()
            port = server.server_port
            self.settings_data.update(port=port, seconds=220)
            with patch.dict(os.environ, AI_DESTINATIONS=DEST.replace(":443", f":{port}")), \
                    patch.object(transport, "CA_FILE", crt):
                ep = self.save()
                self.post("sample")
                with patch.object(transport, "approved", return_value="127.0.0.1"):
                    jobs.process()
                run = ep.runs.get(kind="sample")
                self.assertEqual(run.state, "ok", run.note)
                self.assertEqual(len(run.steps), 5)
                self.assertEqual(run.draft, answer())
                self.assertTrue(received[0][2]["stream"])
            server_thread.join(8)
        self.assertEqual(received[0][0], "/v1/chat/completions")
        self.assertTrue(received[0][1] == "Bearer " + TOKEN)
        self.assertEqual(json.loads(received[0][2]["messages"][1]["content"]), contract.SAMPLE)
