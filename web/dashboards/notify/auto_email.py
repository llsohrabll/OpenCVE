"""An explicit per-recipient grant for unattended High and Critical SMTP alerts."""
from django.db.models import Exists, OuterRef

from dashboards.ai import analysis, automatic, contract
from dashboards.ai.jobs import Canceled
from dashboards.ai.models import AIDraftMatch, AIDraftRule
from .models import Dispatch as NoticeJob, NoticeReview, same_destination

KIND = "auto_email"
ACTION = "ai_" + KIND
BANDS = ("critical", "high")


def band(record):
    return {analysis.CRITICAL: "critical", analysis.HIGH: "high"}.get(analysis.severity_theme(record))


def enabled(route):
    return route.mode == "smart" and any(route.automation.get(k) == ACTION for k in BANDS)


def grant(route, *, preview=False):
    """The web process verifies the actual model config. The mail worker only sees its stamp."""
    from . import jobs
    t, p = route.recipient, route.project
    c = t.channel
    if (c.provider != "smtp" or c.organization_id != p.organization_id or not t.canonical
            or not t.enabled or not t.verified or c.paused or not jobs.administer(c.operator, c)
            or not jobs.manager(route.owner, p.organization) or not jobs.manage(route.owner, p)):
        raise Canceled("Automatic email requires an authorized project and a verified SMTP recipient.")
    rule = AIDraftRule.objects.select_related("endpoint", "owner").filter(
        project=p, enabled=True, endpoint__organization=p.organization, endpoint__enabled=True).first()
    if not rule:
        raise Canceled("Enable automatic drafts for this project in AI Manager → Projects first.")
    ep = rule.endpoint
    if preview:
        automatic.validate(rule)
    if (not ep.verified or not ep.credential or ep.pending
            or automatic.selection_binding(ep, p, rule.owner, ep.verified) != rule.binding):
        raise Canceled("Verify the AI connection and confirm the project enrollment again.")
    return contract.digest([str(rule.pk), rule.binding, rule.starts.isoformat(), rule.automation_only,
                            ep.revision, ep.prompt_version, str(route.owner_id), str(t.pk),
                            jobs.fingerprint(t), str(t.verified), str(c.pk), jobs.versions(c, t),
                            [k for k in BANDS if route.automation.get(k) == ACTION]])


def check_grant(route):
    if not enabled(route) or grant(route) != route.automation.get("smtp_consent"):
        raise Canceled("Automatic email settings changed. Preview and confirm the rule again.")


def result(ticket, record):
    """Accept only the enrolled worker's exact decision, evidence, output and current prompt."""
    r = ticket.route
    match = AIDraftMatch.objects.select_related("run", "rule__endpoint").filter(
        rule__project=r.project, cve_id=ticket.cve_id, event=ticket.event, state="linked").first()
    if not match or not match.run_id:
        raise Canceled("No linked automatic summary.")
    rule, run = match.rule, match.run
    ep = rule.endpoint
    if (ticket.action != ACTION or r.automation.get(band(record)) != ACTION
            or ticket.event < rule.starts or run.created_at < ticket.event
            or run.kind != "preview" or run.origin not in ("automatic", "shared") or run.state != "ok"
            or run.actor_id != rule.owner_id or run.project_id != r.project_id
            or run.endpoint_id != ep.pk or run.signature != ep.verified or run.revision != ep.revision
            or run.prompt_version != ep.prompt_version or run.policy_revision != r.policy_revision
            or run.cve_id != ticket.cve_id or run.evidence_hash != ticket.evidence
            or contract.digest(record) != ticket.evidence or record["record_status"] != "published"):
        raise Canceled("Automatic summary or project eligibility changed.")
    content = contract.validate(contract.dump(run.draft), record)
    if (content["review_required"] or not content.get("analysis_fa")
            or any(item["kind"] == "conflict" for item in record["evidence"] if "kind" in item)
            or NoticeReview.objects.filter(run__project=r.project, run__cve_id=ticket.cve_id,
                run__evidence_hash=ticket.evidence, state="rejected").exists()):
        raise Canceled("Summary requires human review. Automatic email withheld.")
    return content, contract.digest([str(run.pk), content])


def collect(route):
    """Pick up finished AI work independently of the overlapping event window."""
    from . import jobs, smart, stable_alerts
    complete = AIDraftMatch.objects.filter(rule__project=route.project,
        cve_id=OuterRef("cve_id"), event=OuterRef("event")).exclude(state="waiting").exclude(
        run__state__in=("queued", "running"))
    waiting = route.decisions.filter(state="waiting", revision=route.revision, action=ACTION)
    for ticket in waiting.filter(Exists(complete)).order_by("event", "pk")[:100]:
        try:
            record, keys = smart.current(ticket, route)
            _, proof = result(ticket, record)
        except (Canceled, contract.InvalidOutput):
            ticket.state = "withheld"
        else:
            if route.recipient_id and NoticeJob.objects.filter(cve_id=ticket.cve_id, kind=stable_alerts.KIND,
                    state__in=(*stable_alerts.TOLD, *jobs.PENDING), **same_destination(route.recipient)).exists():
                ticket.state = "duplicate"
                ticket.save(update_fields=["state", "updated_at"])
                continue
            _, created = jobs.enqueue(route, record, matched=keys, decision=ticket, automatic_hash=proof)
            ticket.state = "queued" if created else "duplicate"
        ticket.save(update_fields=["state", "updated_at"])


def inspect(job, record):
    from . import jobs
    r, ticket = job.route, job.decision
    if (job.kind != KIND or job.review_id or ticket.state != "queued" or job.actor_id != r.owner_id
            or job.event_at != ticket.event or job.channel_id != r.recipient.channel_id):
        raise Canceled("Automatic delivery authorization changed.")
    content, proof = result(ticket, record)
    if job.approved_hash != proof:
        raise Canceled("Automatic summary changed.")
    # Read at delivery time. A withdrawn or replaced fix never leaves with an older draft.
    return dict(jobs.present(r, record, content), notice=KIND), content
