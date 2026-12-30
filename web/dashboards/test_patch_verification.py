"""Collector enrollment and installation verification with ephemeral, real signatures."""
import base64
import hashlib
import json
from datetime import timedelta
from io import BytesIO, StringIO
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase
from django.utils import timezone

from dashboards.operations import Asset
from dashboards.remediation.vendor_models import PatchCollector, PatchObservation
from dashboards.remediation.verification import assess, evidence_for, ingest, template
from organizations.models import Organization
from projects.models import Project


class SignedInstallations(TestCase):
    def command(self, *args, data=b""):
        with patch("sys.stdin", SimpleNamespace(buffer=BytesIO(data))):
            return call_command("import_patch_observations", *args, stdout=StringIO())

    def enroll(self, key, project):
        public = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        key_id = self.command(
            "enroll", "--organization", str(project.organization_id),
            "--project", str(project.pk), data=public,
        )
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.assertEqual(key_id, hashlib.sha256(raw).hexdigest())
        return PatchCollector.objects.get(key_id=key_id)

    def setUp(self):
        org = Organization.objects.create(name="North")
        self.project = Project.objects.create(organization=org, name="Servers")
        self.asset = Asset.objects.create(
            organization=org, project=self.project, code="server-1",
            data=dict(vendor="debian", product="openssh", platform="bookworm",
                      package="debian:openssh", version="1:9.2p1-2+deb12u2"),
        )
        self.row = dict(source="debian", identity="openssh", branch="bookworm", stale=False,
                        action="update", fixed="1:9.2p1-2+deb12u3")
        self.key = Ed25519PrivateKey.generate()
        self.collector = self.enroll(self.key, self.project)
        self.start = timezone.now()

    @staticmethod
    def seal(key, body):
        # Serialize independently of the server, as the external collector does.
        raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("ascii")
        return {"payload": body, "signature": base64.b64encode(key.sign(raw)).decode("ascii")}

    def observe(self, seq, key=None, collector=None, **changes):
        body = template(self.asset, collector or self.collector, seq)
        body.update(installed=self.row["fixed"], active=self.row["fixed"],
                    collected=(self.start + timedelta(seconds=seq)).isoformat())
        body.update(changes)
        return self.seal(key or self.key, body)

    def receive(self, envelope):
        with patch.object(timezone, "now", return_value=self.start + timedelta(minutes=1)):
            return ingest(envelope)

    def status(self, at=None, **changes):
        return assess(self.asset, {**self.row, **changes}, evidence_for(self.asset),
                      at=at or self.start + timedelta(minutes=1))["status"]

    def test_operator_round_trip_and_idempotent_import(self):
        body = json.loads(self.command("template", "--asset", self.asset.code, "--key-id",
                                       self.collector.key_id, "--sequence", "1"))
        self.assertEqual(body.pop("mapping")["package"], "debian:openssh")
        body.update(installed=self.row["fixed"], active=self.row["fixed"],
                    collected=timezone.now().isoformat())
        data = json.dumps(self.seal(self.key, body)).encode()
        self.assertEqual(self.command("import", data=data), "Observation accepted")
        self.assertEqual(self.command("import", data=data), "Already imported")
        self.assertEqual(PatchObservation.objects.count(), 1)
        self.assertEqual(self.status(), "verified")

    def test_inventory_threshold_running_and_installed_must_all_agree(self):
        self.assertEqual(self.status(), "update")
        old = self.asset.data["version"]
        self.asset.data["version"] = self.row["fixed"]
        self.asset.save()
        self.start = timezone.now()
        self.assertEqual(self.status(), "review")
        self.receive(self.observe(1, installed=old, active=old))
        self.assertEqual(self.status(), "update")
        self.receive(self.observe(2, active=old))
        self.assertEqual(self.status(), "activation")
        self.receive(self.observe(3, active=""))
        self.assertEqual(self.status(), "review")
        self.receive(self.observe(4, active="1:9.2p1-2+deb12u4"))
        self.assertEqual(self.status(), "review")
        self.receive(self.observe(5))
        self.assertEqual(self.status(), "verified")
        self.assertEqual(self.status(stale=True), "stale")
        self.assertEqual(self.status(branch="trixie"), "review")
        self.assertEqual(self.status(fixed="1:9.2p1-2+deb12u4"), "update")

    def test_windows_requires_exact_kb_product_and_active_build(self):
        self.asset.data = dict(vendor="microsoft", product="windows_11", platform="msrc:12390",
                               build="10.0.26100.99")
        self.asset.save()
        self.start = timezone.now()
        self.row = dict(source="msrc", identity="12390", vendor="Microsoft", stale=False,
                        product="Windows 11 Version 24H2 for x64-based Systems",
                        action="update", kb="KB5000001", fixed="10.0.26100.100",
                        extra={"subtype": "Security Update"})
        later = "10.0.26100.101"
        self.receive(self.observe(1, installed=later, active=later, kbs=["KB5000002"]))
        self.assertEqual(self.status(), "review")
        self.receive(self.observe(2, active=self.asset.data["build"], kbs=[self.row["kb"]]))
        self.assertEqual(self.status(), "activation")
        self.receive(self.observe(3, kbs=[self.row["kb"]]))
        self.assertEqual(self.status(), "verified")
        self.assertEqual(self.status(identity="12391"), "review")
        self.assertEqual(self.status(fixed="10.0.22621.100"), "review")

    def test_key_scope_includes_project_and_organization(self):
        for org, code in ((self.project.organization, "other"),
                          (Organization.objects.create(name="South"), self.asset.code)):
            sibling = Project.objects.create(organization=org, name="Other")
            other = Asset.objects.create(organization=org, project=sibling, code=code,
                                         data=self.asset.data)
            with self.assertRaises(CommandError):
                self.enroll(self.key, sibling)
            with self.assertRaises(ValueError):
                template(other, self.collector, 1)
            with self.assertRaises(Asset.DoesNotExist):
                self.receive(self.observe(1, asset=str(other.pk), project=str(sibling.pk),
                                          organization=str(org.pk)))
            with self.assertRaises(ValueError):
                self.receive(self.observe(1, project=str(sibling.pk)))
        self.assertFalse(PatchObservation.objects.exists())

    def test_bad_signatures_and_replays_cannot_replace_the_latest_observation(self):
        modified = self.observe(1)
        modified["payload"]["installed"] = "999"
        with self.assertRaises(ValueError):
            self.receive(modified)
        with self.assertRaises(ValueError):
            self.receive(self.observe(1, key=Ed25519PrivateKey.generate()))
        self.assertTrue(self.receive(self.observe(2)))
        self.assertFalse(self.receive(self.observe(2)))
        for conflicting in (self.observe(1), self.observe(2, active=""),
                            self.observe(3, collected=self.start.isoformat())):
            with self.assertRaises(ValueError):
                self.receive(conflicting)
        self.assertEqual(PatchObservation.objects.get().sequence, 2)
        PatchObservation.objects.update(active="999")
        self.assertIsNone(evidence_for(self.asset))

    def test_inventory_change_invalidates_prior_proof_and_prepared_templates(self):
        self.receive(self.observe(1))
        previous = self.observe(2)
        self.asset.data["importance"] = "critical"
        self.asset.save()
        self.assertIsNone(evidence_for(self.asset))
        with self.assertRaises(ValueError):
            self.receive(previous)

    def test_revocation_does_not_restore_an_older_collectors_evidence(self):
        replacement_key = Ed25519PrivateKey.generate()
        replacement = self.enroll(replacement_key, self.project)
        self.start = timezone.now()
        self.receive(self.observe(1))
        self.receive(self.observe(2, key=replacement_key, collector=replacement))
        self.assertEqual(evidence_for(self.asset).collector, replacement)
        self.command("revoke", "--key-id", replacement.key_id)
        self.assertIsNone(evidence_for(self.asset))
        with self.assertRaises(PatchCollector.DoesNotExist):
            self.receive(self.observe(3, key=replacement_key, collector=replacement))
        with self.assertRaises(CommandError):
            self.enroll(replacement_key, self.project)

    def test_collection_window_and_expiry_boundaries(self):
        for timestamp in (self.collector.enrolled - timedelta(seconds=1),
                          self.start + timedelta(minutes=2), self.start.replace(tzinfo=None)):
            with self.assertRaises(ValueError):
                self.receive(self.observe(1, collected=timestamp.isoformat()))
        for metadata, lifetime in (({}, timedelta(days=7)), ({"importance": "critical"}, timedelta(days=1)),
                                   ({"exposure": "internet-facing"}, timedelta(days=1))):
            with self.subTest(metadata=metadata):
                self.asset.data.pop("importance", None)
                self.asset.data.update(metadata)
                self.asset.save()
                # Anchor each signed observation after its inventory revision.
                self.start = timezone.now()
                seq = PatchObservation.objects.count() + 1
                envelope = self.observe(seq)
                boundary = self.start + timedelta(seconds=seq) + lifetime
                with patch.object(timezone, "now", return_value=boundary):
                    with self.assertRaises(ValueError):
                        ingest(envelope)
                self.receive(envelope)
                self.assertEqual(self.status(at=boundary - timedelta(microseconds=1)), "verified")
                self.assertEqual(self.status(at=boundary), "stale")
