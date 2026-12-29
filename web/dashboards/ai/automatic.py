"""Opt-in project discovery and single-flight generation. Never sends a notification."""
from datetime import timedelta

from django.db import transaction
from django.db.models import Q, F
from django.utils.timezone import now

from dashboards import selection
from projects.services.subscriptions import project_subscription_vendor_keys
from . import contract, jobs, transport
from .models import AIDraftMatch, AIDraftRule, AIEndpoint, AIRun


def binding(ep, project, owner):
    return selection_binding(ep, project, owner, transport.signature(ep))


def selection_binding(ep, project, owner, signature):
    """Check project authorization without passing the model key to the mail worker."""
    policy = getattr(project, "selection_policy", None)
    if (not jobs.manager(owner, ep.organization) or not project.active
            or project.organization_id != ep.organization_id or not policy
            or policy.mode not in ("selected", "all") or not policy.enabled_since):
        raise jobs.Canceled("Check project permissions and enable a Smart CVE selection rule.")
    keys = sorted(project_subscription_vendor_keys(project))
    if not keys:
        raise jobs.Canceled("The project has no subscriptions.")
    return contract.digest([str(ep.pk), str(owner.pk), str(project.pk), signature,
                            str(policy.pk), policy.revision, policy.mode, policy.rules, keys])


def confirmation(ep, project, owner, rule):
    # A previously signed form cannot re-enable a rule after it is paused.
    return [binding(ep, project, owner), rule.starts.isoformat() if rule else ""]


def sample_passed(ep):
    return ep.runs.filter(kind="sample", state="ok", revision=ep.revision,
                          signature=ep.verified, draft__has_key="analysis_fa").exists()


def validate(rule):
    ep = rule.endpoint
    if not rule.enabled or not ep.enabled or not jobs.ready(ep):
        raise jobs.Canceled("Automatic drafts paused. Verify the destination and enable previews.")
    if binding(ep, rule.project, rule.owner) != rule.binding:
        raise jobs.Canceled("Selection, subscriptions or AI settings changed. Confirm the project again.")


def stop(rule, note):
    rule.enabled = False
    rule.note = note
    rule.save()
    rule.matches.filter(state="waiting").update(state="skipped", note="Project paused.")
    rule.endpoint.runs.filter(draft_match__rule=rule, state__in=jobs.ACTIVE).update(
        state="canceled", note="Automatic drafting paused.", finished_at=now())


def stop_all(ep):
    for rule in ep.draft_rules.select_for_update().filter(enabled=True):
        stop(rule, "Paused. Review the current settings to start again.")


def enable(ep, project, owner, expected, *, automation_only=False):
    if not ep.enabled or not jobs.ready(ep) or not sample_passed(ep):
        raise jobs.Canceled("Pass a sample with detailed analysis and enable previews first.")
    rule = ep.draft_rules.select_for_update().filter(project=project).first()
    if expected != confirmation(ep, project, owner, rule):
        raise jobs.Canceled("The project or destination changed. Review the current settings.")
    if rule and rule.enabled:
        raise jobs.Canceled("This project is already enabled.")
    return AIDraftRule.objects.update_or_create(endpoint=ep, project=project, defaults=dict(
        enabled=True, owner=owner, starts=now(), scanned=None, binding=expected[0],
        automation_only=automation_only, note="Waiting for new events."))[0]


def verify_match(run):
    match = AIDraftMatch.objects.select_related("rule__project__selection_policy", "rule__owner",
            "rule__endpoint__organization").filter(run=run).first()
    if (not match or match.rule.project_id != run.project_id or match.rule.owner_id != run.actor_id
            or match.rule.endpoint_id != run.endpoint_id or match.event < match.rule.starts
            or match.cve_id != run.cve_id):
        raise jobs.Canceled("Automatic project consent changed.")
    validate(match.rule)
    check_decision(match, match.rule)
    return match.rule.starts


def check_decision(match, rule):
    if rule.automation_only:
        from dashboards.notify.smart import needs_draft
        if not needs_draft(rule.project, match.cve_id, match.event, rule.starts):
            raise jobs.Canceled("No active automation request for this event.")


@transaction.atomic
def discover(pk):
    rule = AIDraftRule.objects.select_for_update(of=("self",)).select_related(
        "endpoint__organization", "owner", "project__selection_policy").get(pk=pk)
    if not rule.enabled:
        return
    try:
        validate(rule)
    except (jobs.Canceled, transport.Failure) as exc:
        stop(rule, str(exc))
        return
    end = now()
    start = max(rule.starts, end - timedelta(days=29),
                rule.scanned - timedelta(hours=26) if rule.scanned else rule.starts)
    if start >= end:
        return
    items = []
    if rule.automation_only:
        # Use the durable decisions, including ones discovered late. Recheck
        # selection and consent before queueing and immediately before model I/O.
        from django.db.models import Exists, OuterRef
        from dashboards.notify.models import AutomationMatch
        linked = rule.matches.filter(cve_id=OuterRef("cve_id"), event=OuterRef("event"))
        pending = AutomationMatch.objects.filter(route__project=rule.project, route__active=True,
            route__recipient__enabled=True, route__recipient__channel__paused=False, route__mode="smart",
            revision=F("route__revision"), action__startswith="ai_", state="waiting",
            event__gte=max(rule.starts, end-timedelta(days=29))).filter(~Exists(linked))
        for cid, when in pending.order_by("event", "cve_id").values_list("cve_id", "event").distinct()[:250]:
            items.append(AIDraftMatch(rule=rule, cve_id=cid, event=when))
        rule.note = f"Automation · {len(items)} new draft requests."
    else:
        report = selection.select([rule.project], start, end)
        for row in report.rows:
            if contract.IDENTIFIER.fullmatch(row.cve.cve_id):
                rank = 2 if row.kev else int(float(row.score or 0) >= 9)
                items.append(AIDraftMatch(rule=rule, cve_id=row.cve.cve_id, event=row.latest, rank=rank))
        rule.note = f"Latest scan window · Matched {len(items)} · Incomplete history {report.incomplete}"
    AIDraftMatch.objects.bulk_create(items, batch_size=250, ignore_conflicts=True)
    rule.scanned = end
    rule.save()


def maintain(heartbeat=None):
    due = AIDraftRule.objects.filter(enabled=True).filter(
        Q(scanned=None) | Q(scanned__lte=now()-timedelta(minutes=3)))
    for pk in list(due.order_by(F("scanned").asc(nulls_first=True))[:20].values_list("pk", flat=True)):
        if heartbeat:
            heartbeat()
        try:
            discover(pk)
        except AIDraftRule.DoesNotExist:
            continue
        except Exception:
            # No exception details or input bodies in the activity feed.
            AIDraftRule.objects.filter(pk=pk).update(note="Local selection unavailable. Will retry.")
    AIDraftMatch.objects.filter(state__in=("skipped","waiting"), event__lt=now()-timedelta(days=30)).delete()


def mark(match, state, note="", run=None, defer=None):
    match.state, match.note, match.run, match.deferred_until = state, note, run, defer
    match.save()


@transaction.atomic
def next_draft():
    """Called only when the AI worker has no interactive calls to process."""
    waiting = AIDraftMatch.objects.filter(state="waiting", rule__enabled=True,
        rule__endpoint__enabled=True).filter(Q(deferred_until=None) | Q(deferred_until__lte=now()))
    first = waiting.order_by("-rank", "event", "id").values("pk", "rule__endpoint_id").first()
    if not first:
        return False
    ep = AIEndpoint.objects.select_for_update(skip_locked=True).filter(pk=first["rule__endpoint_id"]).first()
    if not ep or ep.runs.filter(state__in=jobs.ACTIVE).exists():
        return False
    match = waiting.select_for_update(of=("self",)).select_related(
        "rule__owner", "rule__project__selection_policy").filter(pk=first["pk"]).first()
    if not match:
        return False
    rule = match.rule
    rule.endpoint = ep
    try:
        validate(rule)
    except (jobs.Canceled, transport.Failure) as exc:
        stop(rule, str(exc))
        return True
    if (match.event < rule.starts or rule.matches.filter(cve_id=match.cve_id, event__gt=match.event).exists()):
        mark(match, "skipped", "Superseded by another match.")
        return True
    try:
        check_decision(match, rule)
        project, record = jobs.public_record(rule.owner, ep, rule.project_id, match.cve_id, since=rule.starts)
        proof = contract.digest(record)
        material = jobs.reuse_key(project, record)
        prior = ep.runs.filter(kind="preview", cve_id=match.cve_id, revision=ep.revision,
                               prompt_version=ep.prompt_version, signature=ep.verified).filter(
                                   Q(evidence_hash=proof) | Q(material_hash=material))
        passed = prior.filter(state="ok", draft__has_key="analysis_fa").order_by("-created_at").first()
        if passed:
            if prior.filter(state="ok", draft__has_key="analysis_fa", project=project, evidence_hash=proof,
                            policy_revision=project.selection_policy.revision).exists():
                mark(match, "skipped", "This project already has the same draft.")
                return True
            content = contract.validate(contract.dump(passed.draft), record)
            run = ep.runs.create(kind="preview", origin="shared", state="ok", project=project, actor=rule.owner,
                revision=ep.revision, prompt_version=ep.prompt_version, signature=ep.verified,
                cve_id=match.cve_id, evidence_hash=proof, material_hash=material, policy_revision=project.selection_policy.revision,
                finished_at=now(), draft=content, note="Reused verified evidence. No additional model call.")
        elif prior.filter(origin="automatic", state__in=("held", "failed")).exists():
            mark(match, "skipped", "Earlier attempt needs administrator review.")
            return True
        else:
            today = now().replace(hour=0, minute=0, second=0, microsecond=0)
            used = ep.runs.exclude(origin="shared").filter(kind="preview", cve_id=match.cve_id, created_at__gte=today)
            if (not jobs.budget(ep) and not used.exists()) or used.count() >= 3:
                mark(match, "waiting", "Daily budget reached.", defer=today+timedelta(days=1))
                return True
            run = jobs.enqueue(ep, rule.owner, "preview", project, record, regenerate=True, origin="automatic")
        mark(match, "linked", run=run)
    except (jobs.Canceled, contract.InvalidOutput, transport.Failure) as exc:
        mark(match, "skipped", str(exc))
    return True
