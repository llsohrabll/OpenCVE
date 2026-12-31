"""Installation evidence. A vendor statement or a manual inventory row cannot prove activation."""
import base64
import hashlib
import json
import re
from datetime import timedelta
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from dashboards.operations import Asset
from . import distro, msrc, network
from .vendor_models import PatchCollector, PatchObservation

LABELS = {"review": "Needs review", "activation": "Activation pending", "verified": "Fix verified",
          "update": "Update needed", "stale": "Evidence stale", "no_fix": "No published fix",
          "unaffected": "Vendor exclusion"}


def encoded(data):
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"), sort_keys=True,
                      allow_nan=False).encode("ascii")


def snapshot(asset):
    return hashlib.sha256(encoded([str(asset.pk), str(asset.project_id), str(asset.organization_id),
                                   asset.updated_at.isoformat(), asset.data])).hexdigest()


def template(asset, collector, sequence):
    if (not asset.active or not asset.project.active or asset.organization_id != collector.organization_id
            or asset.project_id != collector.project_id or collector.revoked):
        raise ValueError("Invalid collector or asset scope")
    return dict(schema=1, organization=str(asset.organization_id), project=str(asset.project_id),
                asset=str(asset.pk), snapshot=snapshot(asset), key_id=collector.key_id, sequence=sequence,
                installed="", active="", collected="", kbs=[])


def lifetime(asset):
    return (timedelta(hours=24) if asset.data.get("importance") == "critical"
            or asset.data.get("exposure") == "internet-facing" else timedelta(days=7))


def verify_signature(collector, payload, signature):
    try:
        sig = base64.b64decode(signature, validate=True)
        Ed25519PublicKey.from_public_bytes(bytes(collector.public_key)).verify(sig, encoded(payload))
    except (InvalidSignature, TypeError, ValueError):
        raise ValueError("Invalid observation signature") from None


@transaction.atomic
def ingest(envelope):
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
        raise ValueError("Expected one signed observation")
    body = envelope["payload"]
    if (not isinstance(body, dict) or not isinstance(body.get("key_id"), str)
            or not re.fullmatch("[a-f0-9]{64}", body["key_id"])):
        raise ValueError("Invalid key identifier")
    collector = PatchCollector.objects.select_for_update().get(key_id=body["key_id"], revoked=None)
    verify_signature(collector, body, envelope["signature"])
    asset = Asset.objects.select_for_update(of=("self",)).select_related("project").get(
        pk=UUID(str(body.get("asset"))), organization_id=collector.organization_id,
        project_id=collector.project_id, active=True, project__active=True,
        project__organization_id=collector.organization_id,
    )
    seq = body.get("sequence")
    expected = template(asset, collector, seq)
    if (type(seq) is not int or not 1 <= seq <= 2**63 - 1 or set(body) != set(expected)
            or type(body["schema"]) is not int or any(body[k] != v for k, v in expected.items()
                                                       if k not in {"installed", "active", "collected", "kbs"})):
        raise ValueError("Observation does not match this asset and inventory revision")
    for name in ("installed", "active"):
        valid = (r"[a-zA-Z0-9][a-zA-Z0-9+._:~^() -]{0,239}|"
                 if asset.data.get("vendor") in network.ALIASES else r"[a-zA-Z0-9+._:~^-]{0,240}")
        if not isinstance(body[name], str) or not re.fullmatch(valid, body[name]):
            raise ValueError("Invalid version")
    kbs = body["kbs"]
    if (not body["installed"] or not isinstance(kbs, list) or len(kbs) > 1000 or
            any(not isinstance(k, str) or not re.fullmatch(r"KB[0-9]{6,8}", k) for k in kbs)):
        raise ValueError("Invalid installed version or KB list")
    collected = parse_datetime(body["collected"]) if isinstance(body["collected"], str) else None
    now = timezone.now()
    if (not collected or timezone.is_naive(collected) or collected > now or collected < collector.enrolled
            or collected < asset.updated_at or now - collected >= lifetime(asset)):
        raise ValueError("Observation is outside the permitted collection window")
    digest = hashlib.sha256(encoded(body)).hexdigest()
    last = PatchObservation.objects.filter(collector=collector, asset=asset).order_by("-sequence").first()
    if last:
        if last.digest == digest:
            return False
        if seq <= last.sequence or collected <= last.collected:
            raise ValueError("Out of order or conflicting observation")
    PatchObservation.objects.create(collector=collector, asset=asset, sequence=seq, collected=collected,
                                    snapshot=body["snapshot"], installed=body["installed"], active=body["active"],
                                    kbs=body["kbs"], proof=envelope, digest=digest)
    return True


def evidence_for(asset):
    if not asset.active or not asset.project.active:
        return None
    record = PatchObservation.objects.filter(
        asset=asset, collector__project_id=asset.project_id,
        collector__organization_id=asset.organization_id
    ).select_related("collector").order_by("-collected", "-id").first()
    if not record or record.collector.revoked or record.snapshot != snapshot(asset):
        return None
    # Never substitute an older assertion after a later revocation.
    try:
        payload = record.proof["payload"]
        verify_signature(record.collector, payload, record.proof["signature"])
        if (payload["snapshot"] != record.snapshot or payload["installed"] != record.installed or
                payload["active"] != record.active or payload["kbs"] != record.kbs or
                parse_datetime(payload["collected"]) != record.collected or
                payload["key_id"] != record.collector.key_id):
            return None
    except (KeyError, TypeError, ValueError):
        return None
    return record


def _out(status, reason):
    return {"status": status, "status_label": LABELS[status], "reason": reason}


def assess(asset, row, evidence, at=None):
    at = at or timezone.now()
    windows = row["source"] == "msrc"
    adapter = network if row["source"] in network.NAMES else msrc if windows else distro
    if row["stale"]:
        return _out("stale", "Publisher refresh required before confirming this remedy.")
    if not adapter.matches(row, asset.data):
        return _out("review", "Release or package identity is unresolved.")
    if row["action"] == "no_fix":
        return _out("no_fix", "The issuer has no published fix for this branch.")
    if row["action"] == "not_affected":
        return _out("unaffected", "The publisher explicitly excludes this release.")
    if row["action"] != "update" or not row["fixed"]:
        return _out("review", "Read the publisher's product-specific guidance.")
    if evidence and not at - lifetime(asset) < evidence.collected <= at:
        return _out("stale", "Collect a fresh observation of the running version.")
    raw = asset.data.get("build") if windows else asset.data.get("version")
    if adapter is network:
        return _out(*network.decision(row, evidence.installed if evidence else raw, evidence))
    installed = adapter.compare(row, evidence.installed if evidence else raw or asset.data.get("version"))
    if installed is None:
        return _out("review", "No supported comparison for this release or servicing channel.")
    if installed < 0:
        return _out("update", "Installed version is below the publisher's fixed version.")
    if not evidence:
        return _out("review", "Inventory meets the version threshold. Signed runtime proof is required.")
    if windows and row["kb"] not in evidence.kbs:
        return _out("review", "A later build alone cannot establish installation of this KB.")
    active = adapter.compare(row, evidence.active)
    if active is None:
        return _out("review", "No matching active version. Verify activation on the system.")
    if active < 0:
        return _out("activation", "Fixed files are installed but the earlier version is still running.")
    if adapter.compare({**row, "fixed": evidence.installed}, evidence.active) != 0:
        return _out("review", "Running and installed versions differ. Collect again after activation.")
    return _out("verified", "Signed evidence confirms this remedy for the installed and running versions.")
