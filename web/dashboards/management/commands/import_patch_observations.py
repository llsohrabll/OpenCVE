"""Operators enroll public keys, export per-asset templates and import signed observations."""
import hashlib
import json
import sys
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from django.core.exceptions import ObjectDoesNotExist
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from dashboards.operations import Asset
from dashboards.remediation.verification import ingest, template
from dashboards.remediation.vendor_models import PatchCollector
from dashboards.remediation.vendors import unique_fields
from projects.models import Project


class Command(BaseCommand):
    help = "Enroll or revoke a project collector, export an asset template, or import from stdin."

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest="action", required=True)
        register = sub.add_parser("enroll")
        register.add_argument("--project", required=True, type=UUID)
        register.add_argument("--organization", required=True, type=UUID)
        revoke = sub.add_parser("revoke")
        revoke.add_argument("--key-id", required=True)
        export = sub.add_parser("template")
        export.add_argument("--key-id", required=True)
        export.add_argument("--asset", required=True, help="Exact asset ID from inventory")
        export.add_argument("--sequence", type=int, required=True)
        sub.add_parser("import")

    def handle(self, action, **options):
        try:
            if action in ("enroll", "import"):
                data = sys.stdin.buffer.read(65537)
                if len(data) > 65536:
                    raise ValueError("Maximum input size is 64 KiB")
            if action == "enroll":
                project = Project.objects.get(pk=options["project"], active=True,
                                              organization_id=options["organization"])
                key = load_pem_public_key(data)
                if not isinstance(key, Ed25519PublicKey):
                    raise ValueError("Expected an Ed25519 public key")
                raw = key.public_bytes_raw()
                key_id = hashlib.sha256(raw).hexdigest()
                record, _ = PatchCollector.objects.get_or_create(
                    key_id=key_id, defaults=dict(public_key=raw, organization_id=project.organization_id,
                                                 project=project))
                if (record.project_id != project.pk or record.organization_id != project.organization_id
                        or record.revoked):
                    raise ValueError("Use a distinct new key for each project")
                return key_id
            if action == "revoke":
                if not PatchCollector.objects.filter(key_id=options["key_id"], revoked=None).update(
                        revoked=timezone.now()):
                    raise ValueError("No active key with this ID")
                return "Collector revoked. Its observations are no longer eligible."
            if action == "template":
                collector = PatchCollector.objects.get(key_id=options["key_id"], revoked=None)
                asset = Asset.objects.get(organization_id=collector.organization_id,
                                          project_id=collector.project_id, code=options["asset"], active=True)
                body = template(asset, collector, options["sequence"])
                body["mapping"] = {k: asset.data.get(k, "") for k in ("vendor", "product", "platform", "package")}
                return json.dumps(body, sort_keys=True)
            added = ingest(json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_fields))
            return "Observation accepted" if added else "Already imported"
        except (ObjectDoesNotExist, ValueError, TypeError, KeyError, RecursionError) as exc:
            raise CommandError("Rejected input. Check scope, signature, timestamp, inventory revision and sequence.") from exc
