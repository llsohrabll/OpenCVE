"""Opt-in High and Critical alerts in fixed Persian wording, one permission per destination.

A project event gets one model check. Each authorized destination then gets its own frozen
message, limits and receipt. Anything that cannot be proven is withheld with a reason.
There is no factual fallback, and one destination never replaces another.
"""
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from django.conf import settings
from django.utils.timezone import now

from dashboards.ai import automatic, contract, profile, stable, stable_fa
from dashboards.ai.jobs import Canceled
from dashboards.ai.models import AIEndpoint, AIRun
from . import auto_email
from .models import AutomationMatch, Dispatch, NoticeReview, NoticeRoute

KIND = ACTION = "stable"
BANDS = auto_email.BANDS
CAP, HOURS = 20, 72
OPTIONS = ("stable_escalate", "stable_cap", "stable_hours")
TOLD = ("accepted", "uncertain", "working")
ESCALATION = "High became Critical · one escalation"
REPEAT = "Already alerted · no repeat"
EXPIRED = "The alert expired before it could be sent."
NO_RECORD = "Waiting for the AI check."


class Changed(Canceled):
    """Nothing was sent. The same event can be checked again with current facts."""


def enabled(route):
    return bool(route and route.mode == "smart" and any(route.automation.get(k) == ACTION for k in BANDS))


def evidence(cve):
    return contract.digest(stable.facts(cve))


def settle(ticket, state, note="", proof=None):
    wanted = (state, note[:180], proof or ticket.evidence)
    if (ticket.state, ticket.note, ticket.evidence) != wanted:
        ticket.state, ticket.note, ticket.evidence = wanted
        ticket.updated_at = now()
        ticket.save(update_fields=["state", "note", "evidence", "updated_at"])


# Permission

def grant(route, *, preview=False):
    """Bind the operator, audience, AI connection, profile and limits. Any change needs a new confirmation."""
    from dashboards.ai import stable_jobs
    from . import jobs
    t, p, cfg = route.recipient, route.project, route.automation
    c = t.channel
    if (c.provider not in stable_fa.CHANNELS or c.organization_id != p.organization_id or not t.canonical or not t.enabled
            or not t.verified or c.paused or not jobs.administer(c.operator, c)
            or not jobs.manager(route.owner, p.organization) or not jobs.manage(route.owner, p)):
        raise Canceled("Stable alerts require an authorized project and a verified recipient.")
    rule = stable_jobs.enrolled(p)
    if not rule:
        raise Canceled("Enable automatic drafts for this project in AI Manager → Projects first.")
    ep = rule.endpoint
    if not profile.active(ep):
        raise Canceled("Activate Stable Persian v1 in AI Manager → Output profiles first.")
    if preview:
        automatic.validate(rule)
    if (not ep.credential or ep.pending
            or automatic.selection_binding(ep, p, rule.owner, ep.verified) != rule.binding):
        raise Canceled("Verify the AI connection and confirm the project enrollment again.")
    return contract.digest([str(rule.pk), rule.binding, rule.starts.isoformat(), ep.revision, ep.stable["profile"], ep.stable["check"],
                            ep.stable["at"], str(route.owner_id), str(t.pk), jobs.fingerprint(t), str(t.verified), str(c.pk), c.identity,
                            jobs.versions(c, t), [k for k in BANDS if cfg.get(k) == ACTION],
                            [cfg.get(k) for k in OPTIONS]])


def check_grant(route):
    if not enabled(route) or grant(route) != route.automation.get("stable_consent"):
        raise Canceled("Stable alert settings changed. Preview and confirm the rule again.")


def same_audience(t):
    """Everything that reaches this exact mailbox or chat inside the organization."""
    return dict(recipient__canonical__iexact=t.canonical, recipient__channel__provider=t.channel.provider,
                recipient__channel__organization_id=t.channel.organization_id)


def overlaps(route, old=None):
    """Other active rules for this address. Two automatic AI senders for one project are not allowed."""
    others = NoticeRoute.objects.filter(active=True, **same_audience(route.recipient)).exclude(
        pk=old.pk if old else None).select_related("project", "recipient__channel")
    rows = [dict(rule=r, legacy=auto_email.enabled(r), stable=enabled(r),
                 blocking=r.project_id == route.project_id and (auto_email.enabled(r) or enabled(r))) for r in others]
    return sorted(rows, key=lambda r: not r["blocking"])


# Decisions

def told(route, cve_id):
    """Automatic AI messages this address already received, with the severity each one stated."""
    t = route.recipient if route.recipient_id else None
    if not t or not t.canonical:
        return []
    rows = Dispatch.objects.filter(cve_id=cve_id, kind__in=(KIND, auto_email.KIND), state__in=TOLD, **same_audience(t))
    return [payload.get("band", "") for payload in rows.values_list("payload", flat=True)]


def decide(route, cve_id, band, events):
    """None leaves a later event to the rule's other settings."""
    from .smart import CONDITIONS
    prior = told(route, cve_id)
    if not prior:
        return ("off", "Patch reference · no prior delivery") if events == {"fix"} else (ACTION, CONDITIONS[band][0])
    if band == "critical" and "score" in events and route.automation.get("stable_escalate") and set(prior) == {"high"}:
        return ACTION, ESCALATION
    return None


def requested(project, cve_id, proof):
    """Is a current, authorized rule still waiting for exactly this evidence?"""
    from .jobs import assignee, eligible
    for ticket in AutomationMatch.objects.filter(route__project=project, route__active=True, cve_id=cve_id, evidence=proof,
            action=ACTION, state="waiting").select_related("route__project__selection_policy", "route__recipient__channel", "route__owner"):
        if ticket.revision != ticket.route.revision:
            continue
        try:
            eligible(ticket.route, assignee(ticket.route))
        except Canceled:
            continue
        return True
    return False


def refresh(ticket):
    """Read current facts. Different evidence reopens the decision, the same evidence never does."""
    from .smart import latest
    route = ticket.route
    if ticket.event < now()-timedelta(hours=int(route.automation.get("stable_hours") or HOURS)):
        settle(ticket, "expired", EXPIRED)
        raise Canceled(EXPIRED)
    try:
        row, keys = latest(ticket, route)
    except Canceled as error:
        settle(ticket, "superseded", str(error))
        raise
    facts = stable.facts(row.cve)
    proof = contract.digest(facts)
    if proof != ticket.evidence:
        settle(ticket, "waiting", "Public evidence changed. Checking it again.", proof)
    if ticket.state == "waiting":
        band = auto_email.band(contract.evidence(row.cve))
        reason = None
        if not band or route.automation.get(band) != ACTION:
            reason = "The severity is no longer selected for automatic alerts."
        try:
            stable.expected(facts)
        except stable.Hold as hold:
            reason = str(hold)
        if reason:
            settle(ticket, "withheld", reason)
    return facts, keys, row


def result(ticket, facts):
    """The accepted assessment for exactly this evidence, model and profile. None means not yet."""
    from dashboards.ai import stable_jobs
    route = ticket.route
    rule = stable_jobs.enrolled(route.project)
    if not rule or not profile.active(rule.endpoint) or ticket.event < rule.starts:
        raise Canceled("The stable profile or project enrollment changed.")
    last = NoticeReview.objects.filter(run__project=route.project, run__cve_id=ticket.cve_id).order_by("-created_at").first()
    if last and last.state == "rejected":
        raise stable.InvalidOutput("A reviewer rejected a summary for this CVE. It needs a person's decision.")
    found = stable_jobs.runs(rule.endpoint, route.project, ticket.cve_id, ticket.evidence).filter(actor=rule.owner)
    run = found.filter(state__in=("ok", "held")).order_by("-created_at").first()
    if not run:
        return None
    if run.state != AIRun.State.OK:
        raise stable.InvalidOutput(run.note)
    if run.draft != stable.canonical(facts):
        raise stable.InvalidOutput("The stored assessment does not match the evidence.")
    return run


def collect(route):
    """Turn finished checks into one frozen message for this destination."""
    tickets = route.decisions.filter(revision=route.revision, action=ACTION, state__in=("waiting", "withheld"))
    oldest = now()-timedelta(hours=int(route.automation.get("stable_hours") or HOURS))
    tickets.filter(state="waiting", event__lt=oldest).update(state="expired", note=EXPIRED, updated_at=now())
    # Waiting sorts before withheld, so a long list of withheld items cannot delay a new alert.
    for ticket in tickets.filter(event__gte=oldest).select_for_update(of=("self",)).order_by("state", "event", "pk")[:100]:
        ticket.route = route
        try:
            facts, keys, row = refresh(ticket)
            if ticket.state != "waiting":
                continue
            run = result(ticket, facts)
            if run:
                offer(ticket, facts, keys, run)
            elif not ticket.note:
                settle(ticket, "waiting", NO_RECORD)
        except (stable.InvalidOutput, stable.Hold) as error:
            settle(ticket, "withheld", str(error))
        except Canceled as error:
            if ticket.state == "waiting":
                settle(ticket, "waiting", str(error))


def compose(ticket, facts, run):
    """Everything that leaves, except the recipient's own address and opt-out link."""
    content, lines = stable_fa.render(facts, run.draft, ticket.route.recipient.channel.provider, settings.WEB_BASE_URL,
                                      ticket.reason == ESCALATION)
    return dict(content=content, map=lines, run=str(run.pk), profile=run.material_hash, facts=ticket.evidence,
                band="critical" if float(facts["cvss"]["score"]) >= 9 else "high", escalated=ticket.reason == ESCALATION)


def unique(address, cve_id, escalated):
    return contract.digest([address, cve_id, KIND, "critical" if escalated else "first"])


def forecast(cve):
    """Evidence and the local decision for reports. No model call."""
    facts = stable.facts(cve)
    try:
        stable.expected(facts)
    except stable.Hold as hold:
        return dict(evidence=contract.digest(facts), held=str(hold))
    return dict(evidence=contract.digest(facts), held="")


def offer(ticket, facts, keys, run):
    from . import jobs, smart
    route = ticket.route
    t = route.recipient
    c = t.channel
    payload = compose(ticket, facts, run)
    # Wording, model and evidence are left out, so changing them can never send a second alert.
    key = unique(jobs.fingerprint(t), ticket.cve_id, payload["escalated"])
    Dispatch.objects.filter(unique_key=key, state="failed").update(unique_key=None)
    legacy = Dispatch.objects.filter(cve_id=ticket.cve_id, kind=auto_email.KIND, state__in=(*TOLD, *jobs.PENDING), **same_audience(t))
    if legacy.exists() and not payload["escalated"]:
        return settle(ticket, "duplicate", "Automatic email already covers this address.")
    stamp, urgent = now(), smart.urgent(ticket)
    due = jobs.schedule(route, stamp, urgent=urgent)
    job, created = Dispatch.objects.get_or_create(unique_key=key, defaults=dict(
        channel=c, recipient=t, route=route, actor=route.owner, kind=KIND, cve_id=ticket.cve_id, evidence_hash=ticket.evidence,
        payload=payload, approved_hash=contract.digest(payload), matched_keys=sorted(map(contract.digest, keys)),
        versions=jobs.versions(c, t, route), decision=ticket, event_at=ticket.event, due=due, quiet_until=due if due > stamp else None))
    if created:
        from dashboards.reporting.tracking import refresh_time
        job.imported_at = refresh_time(job.event_at, stamp)
        job.save(update_fields=["imported_at"])
    settle(ticket, "queued" if created else "duplicate", "" if created else "This address already has this alert.")


def inspect(job):
    """Repeat every check immediately before sending. The frozen text is compared, never rewritten."""
    r, d = job.route, job.decision
    if (not d or job.review_id or d.action != ACTION or d.state != "queued" or d.cve_id != job.cve_id or job.event_at != d.event
            or job.actor_id != r.owner_id or job.channel_id != r.recipient.channel_id or d.revision != r.revision):
        raise Canceled("Stable alert authorization changed.")
    if contract.digest(job.payload) != job.approved_hash:
        raise Canceled("The stored message changed. It was not sent.")
    d.route = r
    if not job.payload["escalated"] and Dispatch.objects.filter(cve_id=job.cve_id,
            kind__in=(KIND, auto_email.KIND), state__in=TOLD, **same_audience(r.recipient)).exclude(pk=job.pk).exists():
        raise Canceled("This address already received an automatic alert for this CVE.")
    before = d.evidence
    facts, _, row = refresh(d)
    if d.evidence != before or d.state != "queued":
        raise Changed("Public evidence changed before sending.")
    try:
        run = result(d, facts)
        if not run or compose(d, facts, run) != job.payload:
            raise Changed("The approved wording, link or assessment changed before sending.")
    except (stable.InvalidOutput, stable.Hold) as error:
        raise Canceled(str(error)) from None
    return dict(contract.evidence(row.cve), notice=KIND, told=True, payload=job.payload["content"]), None


def release(job, error):
    """Free an unsent alert. Changed facts are checked again, a lost permission is not."""
    if job.kind != KIND:
        return
    job.unique_key = None
    d = job.decision
    if not d:
        return
    d.refresh_from_db()
    if isinstance(error, Changed) and d.state in ("queued", "waiting", "withheld"):
        settle(d, "withheld" if d.state == "withheld" else "waiting", d.note or str(error))
    elif d.state == "queued":
        settle(d, "withheld", str(error))


def reassign(job):
    """An unsent alert was canceled. Let it, or another rule for the same address, be decided again."""
    from .jobs import fingerprint
    if job.attempts or job.submitted:
        return
    Dispatch.objects.filter(pk=job.pk, state="canceled").update(unique_key=None)
    AutomationMatch.objects.filter(pk=job.decision_id, state="queued").update(
        state="waiting", note="The rule was paused before sending. Checked again if it resumes in time.")
    for ticket in AutomationMatch.objects.filter(cve_id=job.cve_id, action=ACTION, state="duplicate", route__active=True,
            route__project__organization_id=job.channel.organization_id).select_related("route__recipient__channel"):
        if ticket.revision == ticket.route.revision and fingerprint(ticket.route.recipient) == fingerprint(job.recipient):
            settle(ticket, "waiting", "Another rule's alert for this address was canceled.")


def allowance(job):
    """Return when to try again once this destination's daily limit is used."""
    from . import jobs
    r = job.route
    if job.kind != KIND or job.attempts:
        return None
    zone = ZoneInfo(r.timezone)
    today = now().astimezone(zone).date()
    used = Dispatch.objects.filter(route=r, kind=KIND, submitted__gte=datetime.combine(today, time.min, zone)).count()
    if used < int(r.automation.get("stable_cap") or CAP):
        return None
    return jobs.schedule(r, datetime.combine(today+timedelta(days=1), time.min, zone))


# Preview

def rehearse(route, row, reason):
    """What this event would do, with no model, provider or stored decision."""
    facts = stable.facts(row.cve)
    try:
        assessment = stable.canonical(facts)
    except stable.Hold as hold:
        return dict(send=False, reason=str(hold), messages=[])
    chosen = route.recipient.channel.provider if route.recipient_id else ""
    messages, held = [], ""
    for provider in sorted(stable_fa.CHANNELS, key=lambda k: k != chosen):
        try:
            content, lines = stable_fa.render(facts, assessment, provider, settings.WEB_BASE_URL, reason == ESCALATION)
            messages.append(dict(provider=provider, content=content, map=lines))
        except stable.Hold as hold:
            messages.append(dict(provider=provider, hold=str(hold)))
            held = str(hold) if provider == chosen else held
    return dict(send=not held, reason=held or reason, messages=messages)


# Corrections

def correction(job, entries, feeds):
    """Use the approved wording for a withdrawn fix. None keeps the existing layout."""
    from dashboards.remediation import briefing
    from dashboards.remediation.vendors import PUBLISHERS
    if not enabled(job.route):
        return None
    rows = []
    for entry, feed in zip(entries, feeds):
        source = feed.partition(":")[0]
        vendor, _, product = entry["product"].rpartition(" · ")
        package = source in ("debian", "redhat") and vendor
        rows.append(dict(name=" ".join(filter(None, [vendor, product])), component=product if package else "",
                         platform=vendor if package else "", arch="", branch=entry["branch"], previous=entry["previous"]))
    source = feeds[0].partition(":")[0]
    link = next((href for e in entries for _, href in e["links"]), settings.WEB_BASE_URL.rstrip("/") + "/cve/" + job.cve_id)
    content = stable_fa.correction(job.cve_id, rows[0]["name"], stable_fa.COMPANY.get(source, "شرکت " + PUBLISHERS[source]), rows, link)
    provider = job.channel.provider
    if (len(entries) > briefing.LIMIT or len({f.partition(":")[0] for f in feeds}) > 1 or provider != "smtp" and (
            len(content["text"]) > stable_fa.CHAT or provider == "bale" and stable_fa.UNSAFE & set(content["text"]))):
        return None
    return content if provider == "smtp" else {"text": content["text"]}
