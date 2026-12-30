"""Fenced, bounded full-index replay for the private Northstar fixture only.

The caller supplies local bytes. There is deliberately no network client, public
query, UI route, background process, live provider trust or delivery capability.
"""
import re
from datetime import datetime, timedelta

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from dashboards.operations import Asset
from .models import AdvisoryJob, AdvisoryPartition, AdvisoryRevision, AdvisoryRun
from .parser import InvalidPage, MAX_PAGES, MAX_RECORDS, SOURCE, digest, parse

LEASE = timedelta(minutes=5)
PAUSE = frozenset({"expired_credential", "revoked_identity", "signature_required",
                   "invalid_signature", "revision_conflict"})


class Unavailable(Exception):
    """Inactive scope, busy worker, outdated lease or a disabled source."""


def _partition(partition_id):
    partition = AdvisoryPartition.objects.select_for_update(of=("self",)).filter(
        pk=partition_id, source=SOURCE, enabled=True, paused=False,
        project__active=True, project__organization=F("organization"),
    ).first()
    if not partition:
        raise Unavailable()
    return partition


@transaction.atomic
def acquire(partition_id):
    part = _partition(partition_id)
    now = timezone.now()
    if part.lease_until and part.lease_until > now:
        raise Unavailable()
    AdvisoryRun.objects.filter(partition=part, state="staging").update(
        state="abandoned", reason="expired_lease", staged={}
    )
    part.fence += 1
    part.lease_until = now + LEASE
    part.save()
    return AdvisoryRun.objects.create(
        partition=part, fence=part.fence, scope=part.scope, input_cursor=part.cursor
    )


def _locked(attempt):
    part = _partition(attempt.partition_id)
    run = AdvisoryRun.objects.select_for_update().get(pk=attempt.pk, partition=part)
    if (part.fence != run.fence or not part.lease_until or part.lease_until <= timezone.now()
            or run.state != "staging" or part.scope != run.scope or part.cursor != run.input_cursor):
        raise Unavailable()
    return part, run


def _quarantine(part, run, reason):
    run.state = "quarantined"
    run.reason = reason
    run.staged = {}
    run.save()
    part.incident = reason
    part.paused = reason in PAUSE
    part.lease_until = None
    part.save()
    return run


@transaction.atomic
def interrupt(attempt, reason):
    """Transport failures preserve staged pages until retry or lease expiry."""
    part, run = _locked(attempt)
    if reason in PAUSE:
        return _quarantine(part, run, reason)
    if reason == "unchanged":
        # This adapter only performs complete reads, never conditional retrieval.
        return _quarantine(part, run, "full_retrieval_required")
    run.reason = part.incident = "incomplete"
    run.save()
    part.save()
    return run


def _merge(staged, records):
    for record in records:
        key = record["advisory"]
        previous = staged.get(key)
        if previous is not None and record != previous:
            # One current revision per identifier in a complete snapshot.
            raise InvalidPage("revision_conflict")
        staged[key] = record
    if len(staged) > MAX_RECORDS:
        raise InvalidPage("record_limit")


def _publish(part, run, cursor):
    if not isinstance(cursor, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", cursor):
        raise InvalidPage("invalid_cursor")
    current = {
        r.external_id: r for r in AdvisoryRevision.objects.filter(partition=part)
        .order_by("external_id", "-number").distinct("external_id")
    }
    # Validate the entire candidate before writing any revisions.
    changes = []
    for key, record in sorted(run.staged.items()):
        prior = current.get(key)
        number = record["revision"]
        if prior and number <= prior.number:
            if number != prior.number or digest(record) != prior.digest:
                raise InvalidPage("revision_conflict")
            continue
        changes.append((key, prior, record))

    missing = sorted(set(current) - set(run.staged))
    for key, prior, record in ([] if missing else changes):
        revision = AdvisoryRevision.objects.create(
            partition=part, external_id=key, previous=prior, created_at=timezone.now(),
            number=record["revision"], digest=digest(record), statement=record,
            published=datetime.fromisoformat(record["published"].replace("Z", "+00:00")),
        )
        scopes = [record["scope"]]
        if prior and prior.statement["scope"] != record["scope"]:
            scopes.insert(0, prior.statement["scope"])
        AdvisoryJob.objects.create(revision=revision, scopes=scopes)

    # Recheck at publication, even if the worker entered the transaction on time.
    now = timezone.now()
    if part.lease_until <= now:
        raise Unavailable()
    part.missing = missing
    part.incident = "missing_from_index" if part.missing else ""
    if not part.missing:
        part.complete_scope = part.scope
        part.complete_at = now
        part.cursor = cursor
    run.state = "incomplete" if part.missing else "complete"
    run.reason = part.incident
    run.count = len(run.staged)
    run.output_cursor = part.cursor
    run.staged = {}
    run.save()
    part.lease_until = None
    part.save()
    return run


@transaction.atomic
def submit(attempt, page, body, *, final_cursor=None, media_type="application/json"):
    """Stage an ordered page or publish an entire snapshot in one transaction."""
    part, run = _locked(attempt)
    if run.next_page != page:
        raise Unavailable()
    try:
        if page > MAX_PAGES or (page == MAX_PAGES and final_cursor is None):
            raise InvalidPage("page_limit")
        _merge(run.staged, parse(body, media_type))
        run.next_page += 1
        if final_cursor is None:
            run.save()
            return run
        return _publish(part, run, final_cursor)
    except InvalidPage as exc:
        return _quarantine(part, run, str(exc))


@transaction.atomic
def process_next(partition_id):
    """Process one invalidation, even after restart. Never mark an asset fixed."""
    part = _partition(partition_id)
    if (part.incident or not part.complete_at or part.complete_scope != part.scope
            or part.complete_at <= timezone.now() - timedelta(hours=6)):
        raise Unavailable()
    job = AdvisoryJob.objects.select_for_update().filter(
        revision__partition=part, processed_at__isnull=True
    ).order_by("created_at", "pk").first()
    if not job:
        return None
    # Intentionally over-select within this project. Product semantics, branches
    # and version matching are a separate step, never inferred from this list.
    assets = Asset.objects.filter(
        organization_id=part.organization_id, project_id=part.project_id, active=True,
        data__vendor="northstar",
        data__product__in=[scope["product"].casefold() for scope in job.scopes],
    ).order_by("pk")
    job.affected_assets = [str(pk) for pk in assets.values_list("pk", flat=True)]
    job.processed_at = timezone.now()
    job.save()
    return job
