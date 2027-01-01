"""One bounded model check per event and project for stable alerts. Never sends a notification."""
from django.db import transaction
from django.db.models import Case, Exists, F, OuterRef, When
from django.utils.timezone import now

from . import automatic, jobs, profile, stable, transport
from .jobs import Canceled
from .models import AIDraftRule, AIEndpoint, AIRun

DAILY = 3  # Changed evidence can be checked again, but not without limit.


def runs(ep, project, cve_id, evidence):
    """Reuse needs the same organization, project, evidence, model, connection and profile."""
    return ep.runs.filter(kind=AIRun.Kind.STABLE, project=project, cve_id=cve_id, evidence_hash=evidence,
                          material_hash=profile.current(), revision=ep.revision, signature=ep.verified)


def enrolled(project):
    return AIDraftRule.objects.select_related("endpoint__organization", "owner", "project__selection_policy").filter(
        project=project, enabled=True, endpoint__enabled=True, endpoint__organization=project.organization).first()


def queue():
    """Create the next assessment that an active, authorized rule is waiting for."""
    from dashboards.notify import stable_alerts as alerts
    from dashboards.notify.models import AutomationMatch
    from dashboards.notify.smart import CONDITIONS
    urgent = (CONDITIONS["critical"][0], alerts.ESCALATION)
    asked = AIRun.objects.filter(kind=AIRun.Kind.STABLE, project=OuterRef("route__project"), cve_id=OuterRef("cve_id"),
        evidence_hash=OuterRef("evidence"), material_hash=profile.current(), revision=F("endpoint__revision"),
        signature=F("endpoint__verified"), state__in=("queued", "running", "ok", "held"))
    waiting = AutomationMatch.objects.filter(action=alerts.ACTION, state="waiting", route__active=True, route__mode="smart",
        revision=F("route__revision")).filter(~Exists(asked)).annotate(
        later=Case(When(reason__in=urgent, then=0), default=1)).order_by("later", "event", "pk")
    for pk in list(waiting.values_list("pk", flat=True)[:200]):
        with transaction.atomic():
            ticket = AutomationMatch.objects.select_for_update(of=("self",), skip_locked=True).select_related(
                "route__project__selection_policy", "route__project__organization", "route__recipient__channel",
                "route__owner", "route__reviewer").filter(pk=pk, state="waiting").first()
            if ticket and request(ticket, alerts):
                return True
    return False


def request(ticket, alerts):
    from dashboards.notify.jobs import assignee, eligible
    route = ticket.route
    rule = enrolled(route.project)
    ep = rule and AIEndpoint.objects.select_for_update(skip_locked=True).filter(pk=rule.endpoint_id).first()
    if not ep or not profile.active(ep) or ep.runs.filter(state__in=jobs.ACTIVE).exists() or ep.recover_at and ep.recover_at > now():
        return False
    rule.endpoint = ep
    today = ep.runs.filter(kind__in=jobs.METERED, cve_id=ticket.cve_id, created_at__gte=now().replace(
        hour=0, minute=0, second=0, microsecond=0)).exclude(origin="shared")
    if not jobs.budget(ep) and not today.exists() or today.filter(kind=AIRun.Kind.STABLE).count() >= DAILY:
        alerts.settle(ticket, "waiting", "Daily AI limit reached. Checked again tomorrow if the alert has not expired.")
        return False
    try:
        automatic.validate(rule)
        eligible(route, assignee(route))
        facts = alerts.refresh(ticket)[0]
    except (Canceled, transport.Failure):
        return False  # The notification worker records the reason and pauses the rule.
    if ticket.state != "waiting" or runs(ep, route.project, ticket.cve_id, ticket.evidence).filter(
            state__in=("queued", "running", "ok", "held")).exists():
        return False
    ep.runs.create(kind=AIRun.Kind.STABLE, origin="automatic", actor=rule.owner, project=route.project, cve_id=ticket.cve_id,
        evidence_hash=ticket.evidence, material_hash=profile.current(), facts=facts, revision=ep.revision,
        prompt_version=ep.prompt_version, signature=transport.signature(ep), policy_revision=route.policy_revision)
    return True


def verify(run):
    """Called immediately before the model request and again after it."""
    from cves.models import Cve
    from dashboards.notify import stable_alerts as alerts
    from .contract import digest
    ep, rule = run.endpoint, enrolled(run.project) if run.project_id else None
    if not rule or rule.endpoint_id != ep.pk or rule.owner_id != run.actor_id or not profile.active(ep) or run.material_hash != profile.current():
        raise Canceled("The stable profile or project enrollment changed.")
    automatic.validate(rule)
    if not alerts.requested(run.project, run.cve_id, run.evidence_hash):
        raise Canceled("No active rule is waiting for this alert.")
    cve = Cve.objects.filter(cve_id=run.cve_id).first()
    if not cve or digest(stable.facts(cve)) != run.evidence_hash:
        raise Canceled("Public evidence changed. It will be checked again.")
    return run.facts
