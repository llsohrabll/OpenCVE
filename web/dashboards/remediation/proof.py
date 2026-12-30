"""Private Northstar assessment exercise. No external actions or generic version guesses."""
from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from uuid import UUID

from django.utils import timezone

from dashboards.operations import Asset
from .models import AdvisoryPartition, AdvisoryRevision
from .parser import SOURCE

# Only the explicit release identities certified by this synthetic policy.
# A numerically newer version, different package or different edition proves nothing.
POLICY = "northstar-relay-lab-v1"
BRANCHES = {
    "Meridian 12": ("4.2", "4.2.7-2", "4.2.7-3"),
    "Meridian 11": ("4.1", "4.1", None),
}
ISSUER_EXCLUSION = "excluded_test_platform"
COLLECTOR = "northstar-lab-service-state"


@dataclass(frozen=True)
class Observation:
    """Normalized input from an authenticated lab collector, never from a browser.

    The caller binds the collector and receipt time independently of its payload.
    Inventory data, manual claims and user-provided trust flags cannot grant proof.
    """
    partition_id: UUID
    asset_id: UUID
    collector: str
    sequence: int
    collected: datetime
    received: datetime
    installed: str
    active: str
    platform: str
    architecture: str
    package: str


@dataclass(frozen=True)
class Decision:
    asset_id: UUID
    code: str
    status: str
    reason: str
    exposure: bool = False
    citation: str = ""
    revision: int = 0
    observed: datetime | None = None
    target: str = ""

    @property
    def actionable(self):
        return bool(self.target)


@dataclass(frozen=True)
class Snapshot:
    partition_id: UUID
    as_of: datetime
    decisions: tuple[Decision, ...]
    policy: str = POLICY

    @property
    def ratios(self):
        verified = sum(d.status == "verified" for d in self.decisions)
        exposures = sum(d.exposure for d in self.decisions)
        actionable = sum(d.actionable for d in self.decisions)
        return tuple(f"{verified}/{total}" if total else "N/A" for total in (exposures, actionable))


def _collector_rows(observations, partition_id, as_of):
    by_asset = defaultdict(dict)
    disputed = set()
    for obs in observations:
        if (obs.partition_id != partition_id or obs.collector != COLLECTOR
                or type(obs.sequence) is not int or obs.sequence < 1
                or timezone.is_naive(obs.collected) or timezone.is_naive(obs.received)
                or not obs.collected <= obs.received <= as_of):
            continue
        rows = by_asset[obs.asset_id]
        if obs.sequence in rows:
            previous = rows[obs.sequence]
            if replace(obs, received=previous.received) != previous:
                disputed.add(obs.asset_id)
            if previous.received <= obs.received:
                continue
        rows[obs.sequence] = obs
    for asset_id, rows in by_asset.items():
        ordered = tuple(rows[k] for k in sorted(rows))
        if any(a.collected >= b.collected for a, b in zip(ordered, ordered[1:])):
            disputed.add(asset_id)
        by_asset[asset_id] = ordered
    return by_asset, disputed


def _assess(asset, observations, disputed, statements, usable, as_of):
    def decision(status, reason, **fields):
        return Decision(asset.pk, asset.code, status, reason, **fields)

    data = asset.data
    if data.get("vendor") != "northstar" or data.get("product") != "relay":
        return decision("review", "unknown_product")
    platform = data.get("platform")
    if not observations or disputed:
        return decision("review", "missing_or_conflicting_proof")
    latest = observations[-1]
    if (latest.platform != platform or latest.package != "relay-server"
            or latest.architecture != "amd64"):
        return decision("review", "inconsistent_scope")
    if (platform == ISSUER_EXCLUSION and usable and statements
            and latest.collected + timedelta(hours=24) > as_of):
        return decision("unaffected", "issuer_exclusion", citation="LAB-VULN-8/exclusions/1")
    if platform not in BRANCHES:
        return decision("review", "unknown_platform")
    branch, vulnerable, corrected = BRANCHES[platform]
    baseline = any(
        o.platform == platform and o.package == latest.package
        and o.architecture == latest.architecture and o.active == vulnerable
        for o in observations
    )
    if not baseline:
        return decision("review", "no_affected_baseline")
    scope = dict(product="Relay", branch=branch, platform=platform, architecture=latest.architecture,
                 package=latest.package)
    matches = [r for r in statements if r["scope"] == scope]
    if not usable or len(matches) != 1:
        return decision("review", "untrusted_or_ambiguous_source", exposure=True)
    record = matches[0]
    proof = dict(exposure=True, citation=record["evidence_key"], revision=record["revision"],
                 observed=latest.collected)
    remedy = record["remediation"]
    if remedy["type"] == "withdrawn":
        return decision("review", "remedy_withdrawn", **proof)
    allowed = {v for v in (vulnerable, corrected) if v}
    if latest.installed not in allowed or latest.active not in allowed:
        return decision("review", "unsupported_release", **proof)
    if remedy["type"] == "no_fix":
        return decision("no_fix", "no_published_action", **proof)
    if (remedy["type"] != "vendor_fix" or not corrected
            or remedy["fixed_package"] != corrected):
        return decision("review", "unsupported_target", **proof)
    proof["target"] = corrected
    critical = (data.get("importance") == "critical" or data.get("exposure") == "internet-facing")
    lifetime = timedelta(hours=24) if critical else timedelta(days=7)
    if latest.collected + lifetime <= as_of:
        return decision("review", "stale_observation", **proof)
    if latest.installed != corrected:
        return decision("update_needed", "installed_version_affected", **proof)
    if latest.active != corrected:
        return decision("activation_pending", "old_version_running", **proof)
    return decision("verified", "trusted_installed_and_active", **proof)


def snapshot(user, organization, partition_id, observations, *, as_of):
    """Assess one private project using the current source cut and inventory.

    Keep the returned immutable snapshot for historical display. A later call
    always rechecks access and source health, even if its input list is reused.
    """
    part = AdvisoryPartition.visible(user, organization).get(pk=partition_id, source=SOURCE)
    usable = (part.enabled and not part.paused and not part.incident
              and part.complete_scope == part.scope and part.complete_at is not None
              and part.complete_at <= as_of < part.complete_at + timedelta(hours=6))
    # Pick the newest revision per external ID before matching the scope.
    # Otherwise a narrower replacement could resurrect its broader predecessor.
    latest = AdvisoryRevision.objects.filter(partition=part, created_at__lte=as_of).order_by(
        "external_id", "-number"
    ).distinct("external_id")
    statements = [r.statement for r in latest if r.published <= as_of
                  and r.statement["subject"] == "LAB-VULN-8"]
    by_asset, disputed = _collector_rows(observations, part.pk, as_of)
    assets = Asset.objects.filter(organization=organization, project_id=part.project_id,
                                  active=True).order_by("code")
    decisions = tuple(_assess(a, by_asset.get(a.pk, ()), a.pk in disputed,
                              statements, usable, as_of) for a in assets)
    return Snapshot(part.pk, as_of, decisions)


def changes(before, after):
    """Group new actions or corrections for local comparison. No recipient logic."""
    if before is None:
        return ()
    if before.partition_id != after.partition_id or before.as_of > after.as_of:
        raise ValueError("Compare chronological snapshots within one project scope.")
    prior = {d.asset_id: d for d in before.decisions}
    groups = defaultdict(list)
    for decision in after.decisions:
        old = prior.get(decision.asset_id)
        if old is None:
            continue
        if decision.actionable and decision.target != old.target:
            event = "fix"
        elif old.actionable and decision.reason == "remedy_withdrawn":
            event = "correction"
        else:
            continue
        groups[(event, decision.citation, decision.target)].append(decision.code)
    return tuple((key, tuple(codes)) for key, codes in sorted(groups.items()))
