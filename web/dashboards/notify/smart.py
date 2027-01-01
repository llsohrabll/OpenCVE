"""Evaluate smart notification policies locally. No provider or model calls here."""
from datetime import timedelta

from django.db.models import F, Max
from django.utils.timezone import now

from dashboards import selection
from dashboards.ai import analysis, contract
from dashboards.ai.jobs import Canceled
from dashboards.ai.models import AIRun, AIDraftRule
from . import auto_email, followups, stable_alerts
from .models import AutomationMatch, Dispatch, NoticeReview

ACTIONS = {"off": "Dashboard only", "instant": "Immediate facts", "daily": "Daily facts",
           "weekly": "Weekly facts", "ai_instant": "AI · after approval", "ai_daily": "AI · daily report",
           "ai_weekly": "AI · weekly report", auto_email.ACTION: "AI · automatic email",
           stable_alerts.ACTION: "Stable AI · automatic"}
AUTOMATIC = (auto_email.KIND, stable_alerts.KIND)  # Sent without a per-message review.
CONDITIONS = {
    "kev": ("New CISA KEV entry", "instant"),
    "critical": ("Critical · 9.0–10", "instant"),
    "high": ("High · 7.0–8.9", "ai_daily"),
    "medium": ("Medium · 4.0–6.9", "weekly"),
    "low": ("Low · below 4.0", "off"),
    "unknown": ("Unscored or zero", "off"),
}
OPTIONS = ("patch", "updates", "fallback", "bypass", "weekday")
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def urgent(ticket):
    return ticket.reason in ("New CISA KEV entry", CONDITIONS["critical"][0], stable_alerts.ESCALATION)


def material(data):
    # A routine timestamp or EPSS refresh is not a new advisory.
    facts = {k: v for k, v in data.items() if k not in ("updated_at", "epss")}
    facts["evidence"] = [{k: v for k, v in x.items() if k != "date"} for x in data["evidence"]]
    return facts


def audience(route, cid, keys):
    """Previous acceptance alone never grants rights to a different project or address."""
    from .jobs import versions
    if not route.recipient_id:
        return False
    t = route.recipient
    current = {contract.digest(k) for k in keys}
    old = Dispatch.objects.filter(route__project=route.project, recipient=t, channel=t.channel,
        cve_id=cid, state="accepted", finished__gte=now()-timedelta(days=30)).exclude(
        kind__in=("correction", *followups.KINDS))
    return any(v[:2] == versions(t.channel, t)[:2] and current.intersection(prior)
               for v, prior in old.values_list("versions", "matched_keys"))


def decide(route, row, data, keys):
    """Preview and live discovery must make the same decision for the same event."""
    cfg = route.automation
    if data["record_status"] == "withdrawn":
        return "off", "Withdrawal · separate correction check"
    times = row.matches[0]["event_times"]
    events = {name for name, when in times.items() if when == row.latest}
    severity = analysis.severity_theme(data)
    # Explicit High/Critical email consent also covers a simultaneous KEV or update.
    automatic_band = auto_email.band(data)
    if automatic_band and cfg[automatic_band] == auto_email.ACTION:
        return auto_email.ACTION, CONDITIONS[automatic_band][0]
    if automatic_band and cfg[automatic_band] == stable_alerts.ACTION:
        found = stable_alerts.decide(route, data["cve_id"], automatic_band, events)
        if found:
            return found
    if "kev" in times and data.get("kev") and (not route.scanned or times["kev"] >= route.scanned or "kev" in events):
        return cfg["kev"], "New CISA KEV entry"
    if events & {"fix", "affected", "score"}:
        prior = audience(route, data["cve_id"], keys)
        if "fix" in events and cfg["patch"] and prior:
            return "patch", "New remediation reference · prior recipient"
        if events == {"fix"} and not prior:
            return "off", "Patch reference · no prior delivery"
        if cfg["updates"] and prior and not (severity == analysis.CRITICAL and "score" in events):
            return "ai_daily", "Significant change · updated analysis"
    band = {analysis.CRITICAL:"critical", analysis.HIGH:"high", analysis.MEDIUM:"medium",
            analysis.LOW:"low"}.get(severity, "unknown")
    if cfg[band] == stable_alerts.ACTION:
        return "off", stable_alerts.REPEAT
    return cfg[band], CONDITIONS[band][0]


def rows(route, start, end, *, preview=False):
    from .jobs import subscription_keys
    report = selection.select([route.project], start, end, preview=preview)
    keys = subscription_keys(route)
    for row in report.rows:
        if not contract.IDENTIFIER.fullmatch(row.cve.cve_id):
            continue
        data = contract.evidence(row.cve)
        matched = keys.intersection(selection.strings(row.cve.vendors))
        action, reason = decide(route, row, data, matched)
        yield row, data, matched, action, reason


def waiting(project, cid):
    return AutomationMatch.objects.filter(route__project=project, route__active=True, route__mode="smart",
        revision=F("route__revision"), cve_id=cid, state="waiting", action__startswith="ai_",
        event__gte=F("route__starts")).filter(event__gte=now()-timedelta(days=29))


def needs_draft(project, cid, when, since):
    """For projects explicitly restricted to automation, match current, authorized tickets."""
    from .jobs import eligible, assignee
    for ticket in waiting(project, cid).filter(event=when, event__gte=since).select_related(
            "route__project__selection_policy", "route__recipient__channel", "route__owner", "route__reviewer"):
        r = ticket.route
        try:
            eligible(r, assignee(r))
            current(ticket, r)
        except Canceled:
            continue
        return True
    return False


def ticket_for(route, data):
    ticket = waiting(route.project, data["cve_id"]).filter(route=route).order_by("-event").first()
    if not ticket or ticket.action == auto_email.ACTION or ticket.evidence != contract.digest(data):
        raise Canceled("No pending automation decision for this evidence. Check Automation.")
    return ticket


def fallback_allowed(ticket):
    """Only a genuine outage qualifies. An unreviewed, rejected or held result cannot time out."""
    r = ticket.route
    if ticket.action == auto_email.ACTION or not r.automation.get("fallback") or ticket.created_at > now()-timedelta(minutes=30):
        return False
    runs = AIRun.objects.filter(project=r.project, endpoint__organization=r.project.organization,
        cve_id=ticket.cve_id, kind="preview", evidence_hash=ticket.evidence)
    if runs.filter(state__in=("queued", "running", "ok", "held")).exists():
        return False
    if NoticeReview.objects.filter(route=r, run__in=runs).exists():
        return False
    if runs.filter(state="failed", created_at__gte=ticket.event).exists():
        return True
    # Missing or explicitly paused enrollment is not permission to bypass review.
    rule = AIDraftRule.objects.filter(project=r.project, endpoint__organization=r.project.organization,
                                      enabled=True, starts__lte=ticket.event).select_related("endpoint").first()
    return bool(rule and rule.endpoint.recover_at and rule.endpoint.recover_at > now())


def queue(ticket, data, matched, review=None):
    from .jobs import enqueue
    route = ticket.route
    ai = ticket.action.startswith("ai_")
    if ai and not review and not fallback_allowed(ticket):
        return
    job, created = enqueue(route, data, review, matched=matched, decision=ticket)
    if review and not created:
        raise Canceled("An equivalent delivery already exists. Check History.")
    ticket.state = ("approved" if review else "fallback" if ai else "queued") if created else "duplicate"
    ticket.save(update_fields=["state", "updated_at"])
    return job


def reassign(job):
    """Promote a surviving factual match only before the first attempted submission."""
    from django.db import transaction
    from .jobs import eligible, assignee, fingerprint, administer
    if job.kind == stable_alerts.KIND:
        return stable_alerts.reassign(job)
    if job.kind == auto_email.KIND or not job.decision_id or job.attempts or job.submitted or job.review_id or not job.unique_key:
        return
    with transaction.atomic():
        old = Dispatch.objects.select_for_update().filter(pk=job.pk, state="canceled",
            unique_key=job.unique_key, attempts=0, submitted=None).first()
        if not old:
            return
        candidates = AutomationMatch.objects.select_for_update(of=("self",)).filter(
            cve_id=job.cve_id, evidence=job.evidence_hash, state="duplicate", action=job.kind,
            route__active=True, route__project__organization_id=job.channel.organization_id,
            revision=F("route__revision")).select_related("route__project", "route__recipient__channel")
        for ticket in candidates:
            r = ticket.route
            channel = r.recipient.channel
            if (r.project_id == job.route.project_id or fingerprint(r.recipient) != fingerprint(job.recipient)
                    or not administer(channel.operator, channel)):
                continue
            try:
                eligible(r, assignee(r))
                data, matched = current(ticket, r)
            except Canceled:
                continue
            facts = material(data)
            if job.kind == "patch":
                facts["reference_event"] = ticket.event.isoformat()
            if contract.digest([fingerprint(r.recipient), ticket.cve_id, facts, ticket.action]) != old.unique_key:
                continue
            old.unique_key = None
            old.save(update_fields=["unique_key"])
            queue(ticket, data, matched)
            return


def scan(route, start, end):
    from .jobs import ledger
    history = route.decisions.filter(revision=route.revision)
    last = dict(history.values("cve_id").annotate(latest=Max("event")).values_list("cve_id", "latest"))
    for row, data, matched, action, reason in rows(route, start, end):
        cid = data["cve_id"]
        if cid in last and last[cid] >= row.latest:
            continue
        ai = action.startswith("ai_")
        if ai:
            data = analysis.enrich(row.cve)
        stable = action == stable_alerts.ACTION
        proof = stable_alerts.evidence(row.cve) if stable else contract.digest(data if ai else material(data))
        ticket = route.decisions.create(revision=route.revision, cve_id=cid, event=row.latest,
            evidence=proof, action=action, reason=reason,
            state="dashboard" if action=="off" else "waiting")
        if cid in last:
            history.filter(cve_id=cid, event__lt=row.latest, state="waiting").update(state="superseded")
            pending = route.dispatch_set.filter(cve_id=cid, state__in=("queued","held"),
                                                decision__event__lt=row.latest)
            for job in pending:
                # A superseded, unsent row cannot block its replacement.
                job.unique_key = None
                ledger(job, "canceled", "A later automation decision superseded this item.")
        if action == "patch" and followups.covers(route, cid):
            ticket.state = "duplicate"
            ticket.save(update_fields=["state", "updated_at"])
        elif action != "off" and not ai and not stable:
            queue(ticket, data, matched)
    if auto_email.enabled(route):
        auto_email.collect(route)
    if stable_alerts.enabled(route):
        stable_alerts.collect(route)
    # Revisit pending summaries independently of the overlapping event scan.
    if route.automation["fallback"]:
        pending = route.decisions.filter(revision=route.revision, state="waiting",
            event__gte=end-timedelta(days=29), created_at__lte=end-timedelta(minutes=30))
        for ticket in pending.exclude(action=auto_email.ACTION).order_by("updated_at")[:100]:
            if fallback_allowed(ticket):
                try:
                    record, matched = current(ticket, route)
                except Canceled:
                    ticket.state = "superseded"
                else:
                    queue(ticket, record, matched)
            ticket.save(update_fields=["state","updated_at"])


def latest(ticket, route):
    """The project event behind a decision, if it is still the newest one in scope."""
    from .jobs import subscription_keys
    end = now()
    if (ticket.route_id != route.pk or ticket.revision != route.revision or ticket.event < route.starts
            or ticket.event < end-timedelta(days=29)):
        raise Canceled("Automation settings changed or the event expired.")
    result = selection.select([route.project], max(route.starts, end-timedelta(days=29)), end, cve_id=ticket.cve_id)
    if not result.rows or result.rows[0].latest != ticket.event:
        raise Canceled("No longer the latest qualifying project event.")
    row = result.rows[0]
    return row, subscription_keys(route).intersection(selection.strings(row.cve.vendors))


def current(ticket, route):
    row, keys = latest(ticket, route)
    ai = ticket.action.startswith("ai_")
    data = analysis.enrich(row.cve) if ai else contract.evidence(row.cve)
    if not keys or contract.digest(data if ai else material(data)) != ticket.evidence:
        raise Canceled("Automation evidence changed.")
    if (ticket.action == "patch" or ticket.reason.startswith("Significant change")) and not audience(route, ticket.cve_id, keys):
        raise Canceled("Prior audience changed.")
    return data, keys
