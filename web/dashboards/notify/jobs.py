"""Durable notification jobs. All provider I/O runs outside database transactions."""
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from django.db import transaction
from django.db.models import Q
from django.utils.crypto import constant_time_compare, salted_hmac
from django.utils.timezone import now

from authorization.permissions import PROJECT_AUTOMATIONS_MANAGE, PROJECT_NOTIFICATIONS_MANAGE, PROJECT_NOTIFICATIONS_VIEW
from authorization.policies import get_active_membership, is_org_admin_or_owner, get_project_permissions
from cves.models import Cve
from dashboards import selection
from dashboards.ai import contract
from dashboards.ai.jobs import Canceled, public_record
from dashboards.remediation import briefing
from projects.models import Notification
from . import auto_email, followups, matrix, providers, render, smart, stable_alerts
from .models import (Channel, Recipient, Dispatch, FollowUp, NoticeAttempt, NoticeRoute, NoticeReview, Suppression,
                     NoticePulse, AutomationMatch)

PENDING = ("queued", "held")
# Started by an administrator. These are never retried or resumed automatically.
SETUP = ("check", "verify", "room", "join")
CHECK_INTERVAL = timedelta(minutes=15)
REQUIRED = {PROJECT_NOTIFICATIONS_VIEW, PROJECT_NOTIFICATIONS_MANAGE, PROJECT_AUTOMATIONS_MANAGE}


class PatchesChanged(Canceled):
    """The approved email showed different official fixes from the current publisher data."""


def manager(user, org):
    return bool(user and user.is_active and is_org_admin_or_owner(get_active_membership(user, org)))


def manage(user, p):
    return bool(user and user.is_active and p.active and get_active_membership(user, p.organization)
                and REQUIRED <= get_project_permissions(user, p.organization, p))


def administer(user, c):
    return manager(user, c.organization) and (c.provider != "smtp" or user.is_staff and user.is_superuser)


def fingerprint(t):
    address = t.canonical or t.address
    if t.channel.provider != matrix.PROVIDER:
        address = address.casefold()
    return salted_hmac("notifications.recipient", contract.dump([str(t.channel.organization_id),
                       t.channel.provider, address]), algorithm="sha256").hexdigest()


def suppressed(t, project=None):
    if Suppression.objects.filter(fingerprint=fingerprint(t)).exists():
        return True
    return bool(project and t.channel.provider == "smtp" and Notification.objects.filter(
        project=project, type="email", is_enabled=False,
        configuration__extras__email__iexact=t.canonical or t.address).exists())


def challenge_hash(t, code):
    return salted_hmac("notifications.verify", f"{t.pk}.{t.revision}.{code}", algorithm="sha256").hexdigest()


def confirm(t, code):
    if not t.challenge or not t.expires or now() >= t.expires or t.failures >= 5:
        raise Canceled("Request a new verification code.")
    good = constant_time_compare(t.challenge, challenge_hash(t, code))
    if good and t.channel.provider == matrix.PROVIDER:
        matrix.confirmed(t)
    if good:
        t.verified = now()
        t.enabled = False
        t.challenge = ""
    else:
        t.failures += 1
        if t.failures >= 5:
            t.challenge = ""
    t.save()
    return good


def versions(c, t=None, r=None):
    return [c.revision, t.revision if t else 0, r.revision if r else 0]


def check_job(c, user, target=None, kind=None):
    if c.paused or not c.credential:
        raise Canceled("Resume and configure this connection first.")
    if not administer(user, c):
        raise Canceled("Connection administrator required.")
    kind = kind or ("verify" if target else "check")
    if target and (target.channel_id != c.pk or target.verified and kind == "verify" or c.health != "healthy"
                   or not c.checked or now()-c.checked > timedelta(minutes=35) or suppressed(target)):
        raise Canceled("Check the connection and use an unverified, unsuppressed recipient."
                       if kind == "verify" else "Check the connection first.")
    if kind == "verify" and c.provider == matrix.PROVIDER:
        matrix.standing(target)
    previous = c.dispatches.filter(kind=kind, recipient=target)
    if previous.filter(Q(state__in=("working", "queued")) |
                       Q(created_at__gt=now()-timedelta(seconds=60))).exists():
        raise Canceled("A check is pending or was just run. Wait one minute.")
    if kind == "verify":
        target.challenge, target.expires = "", None
        target.save()
    return Dispatch.objects.create(channel=c, actor=user, recipient=target, kind=kind, versions=versions(c, target))


def priority(rule, data):
    critical = float((data.get("cvss") or {}).get("score", 0)) >= 9
    return (rule == "any" or rule in ("critical", "urgent") and critical
            or rule in ("kev", "urgent") and bool(data.get("kev")))


def schedule(route, start, daily=False, *, weekly=False, urgent=False):
    local = start.astimezone(ZoneInfo(route.timezone))
    if daily or weekly:
        scheduled = datetime.combine(local.date(), route.daily_at, local.tzinfo)
        if weekly:
            scheduled += timedelta(days=(route.automation["weekday"]-local.weekday()) % 7)
        local = scheduled if scheduled > local else scheduled + timedelta(days=7 if weekly else 1)
    if urgent and route.automation.get("bypass"):
        return local.astimezone(timezone.utc)
    a, b = route.quiet_start, route.quiet_end
    if a and (a <= local.time() < b if a < b else local.time() >= a or local.time() < b):
        end = datetime.combine(local.date(), b, local.tzinfo)
        local = end if end > local else end + timedelta(days=1)
    return local.astimezone(timezone.utc)


def assignee(route):
    if route.backup_id and not manage(route.reviewer, route.project):
        return route.backup
    return route.reviewer


def eligible(route, reviewer=None):
    t, p = route.recipient, route.project
    c = t.channel
    if (p.organization_id != c.organization_id or not t.projects.filter(pk=p.pk).exists()
            or not manage(route.owner, p) or not t.verified or suppressed(t, p)):
        raise Canceled("Permission, approved destination or subscription changed.")
    policy = getattr(p, "selection_policy", None)
    if not policy or policy.revision != route.policy_revision or policy.mode not in ("all", "selected"):
        raise Canceled("Selection policy changed. Save the route again.")
    if (route.mode == "review" or route.mode == "smart" and route.reviewer_id) and (
            not reviewer or reviewer.pk not in (route.reviewer_id, route.backup_id) or not manage(reviewer, p)):
        raise Canceled("Only the assigned project reviewer may approve this draft.")
    if not route.active or not t.enabled or c.paused:
        raise Canceled("Route or recipient paused.")
    if auto_email.enabled(route):
        auto_email.check_grant(route)
    if stable_alerts.enabled(route):
        stable_alerts.check_grant(route)


def review_data(route, run, reviewer, *, approved=False):
    eligible(route, reviewer)
    if (run.kind != "preview" or run.state != "ok" or not run.draft or route.mode not in ("review", "smart")
            or run.endpoint.organization_id != route.project.organization_id or run.project_id != route.project_id
            or run.policy_revision != route.policy_revision or run.revision != run.endpoint.revision
            or run.prompt_version != run.endpoint.prompt_version):
        raise Canceled("Draft settings changed. Generate a new preview.")
    _, data = public_record(reviewer, run.endpoint, route.project_id, run.cve_id, run.policy_revision)
    if contract.digest(data) != run.evidence_hash or not priority(route.priority, data):
        raise Canceled("Source or priority changed. Generate a new preview.")
    if route.mode == "smart":
        if not route.reviewer_id:
            raise Canceled("No assigned reviewer.")
        if not approved:
            smart.ticket_for(route, data)
    return data


def subscription_keys(route):
    keys = set(selection.project_subscription_vendor_keys(route.project))
    scope = selection.rules_for(route.project)["scope"]
    return keys.intersection(scope) if scope else keys


def eligible_correction(route, cid):
    # A withdrawn CVE can lose every CPE. Recheck the previously matched
    # subscriptions and the exact verified destination before correcting it.
    current = {contract.digest(k) for k in subscription_keys(route)}
    if not current or "withdrawn" not in selection.rules_for(route.project)["events"]:
        return False
    old = followups.recent(route, route.dispatch_set.filter(state="accepted", cve_id=cid,
            versions=versions(route.recipient.channel, route.recipient, route)))
    return any(current.intersection(keys) for keys in old.values_list("matched_keys", flat=True))


def approval(content, route, cid):
    """A reviewer approves the text together with the official fixes shown beside it."""
    visible = route.recipient.channel.provider == "smtp" or followups.enabled(route)
    shown = briefing.section(cid) if visible else None
    return contract.digest([content, shown] if shown else content)


def present(route, record, draft):
    """Rules with follow-ups name a known fix in the first alert, so it is never sent twice."""
    if followups.enabled(route):
        return dict(briefing.attach(record), told=True)
    return briefing.attach(record) if draft else record


def enqueue(route, data, review=None, *, matched=(), correction=False, decision=None, event=None, automatic_hash=""):
    t = route.recipient
    c = t.channel
    evidence = decision.evidence if decision else contract.digest(data)
    kind = "correction" if correction else route.mode
    if decision:
        kind = decision.action.removeprefix("ai_")
    material = smart.material(data)
    if kind == "patch":
        material["reference_event"] = decision.event.isoformat()
    purpose = "review" if review or automatic_hash else kind
    key = contract.digest([fingerprint(t), data["cve_id"], material, purpose])
    stamp = now()
    timing = dict(daily=kind == "daily", weekly=kind == "weekly",
                  urgent=bool(decision and kind in ("instant", auto_email.KIND) and smart.urgent(decision)))
    due = schedule(route, stamp, **timing)
    quiet = None
    if route.quiet_start:
        from copy import copy
        baseline = copy(route)
        baseline.quiet_start = None
        if due > schedule(baseline, stamp, **timing):
            quiet = due
    job, created = Dispatch.objects.get_or_create(unique_key=key, defaults=dict(
        channel=c, recipient=t, route=route, actor=review.author if review else route.owner, kind=kind,
        cve_id=data["cve_id"], evidence_hash=evidence, review=review,
        matched_keys=sorted(contract.digest(k) for k in matched),
        approved_hash=approval(review.content, route, data["cve_id"]) if review else automatic_hash, versions=versions(c, t, route),
        decision=decision, due=due, quiet_until=quiet, event_at=decision.event if decision else event))
    if created and job.event_at:
        from dashboards.reporting.tracking import refresh_time
        job.imported_at = refresh_time(job.event_at, stamp)
        job.save(update_fields=["imported_at"])
    if not created and job.state == "queued" and not review and not automatic_hash and job.route_id == route.pk and job.evidence_hash != evidence:
        Dispatch.objects.filter(pk=job.pk, state="queued").update(evidence_hash=evidence)
    return job, created


def review(route, run, reviewer, action, form):
    record = review_data(route, run, reviewer)
    entries = NoticeReview.objects.filter(run=run, route=route)
    last = entries.order_by("-version").first()
    version = last.version if last else 0
    content = last.content if last else run.draft
    if form.get("version") != str(version) or form.get("proof") != proof(route, run, content):
        raise Canceled("Preview changed. Reopen this draft before acting.")
    reason = form.get("reason", "").strip()
    if action in ("edit", "reject") and (not reason or len(reason) > 240):
        raise Canceled("Enter a reason up to 240 characters.")
    if (action == "approve" and any(item.get("kind") == "conflict" for item in record["evidence"])
            and (not last or last.state != "edited" or not last.reason)):
        raise Canceled("Conflicting versions. Record a reviewed edit and resolution before approval.")
    if action == "edit":
        content = dict(content)
        for k in contract.FIELDS + (("analysis_fa",) if "analysis_fa" in content else ()):
            content[k] = form.get(k, "").strip()
        for k in ("actions_fa", "uncertainties_fa"):
            content[k] = [s.strip() for s in form.get(k, "").splitlines() if s.strip()]
    content = contract.validate(contract.dump(content), record)
    if last and last.state == "rejected" and action == "approve":
        raise Canceled("Edit or regenerate a rejected draft before approval.")
    past = Dispatch.objects.filter(review__in=entries)
    if past.filter(state__in=("working", "accepted", "uncertain")).exists():
        raise Canceled("A previous delivery needs reconciliation or was already accepted.")
    if action != "approve":
        past.filter(state__in=(*PENDING, "failed")).update(state="canceled", unique_key=None,
            note="Review changed.", finished=now())
    decision = entries.create(run=run, route=route, author=reviewer, version=version+1, reason=reason[:240],
                              content=content, state={"edit":"edited", "reject":"rejected", "approve":"queued"}[action])
    if action == "approve":
        if route.mode == "smart":
            ticket = smart.ticket_for(route, record)
            _, matched = smart.current(ticket, route)
            smart.queue(ticket, record, matched, decision)
            return
        _, created = enqueue(route, record, decision)
        if not created:
            raise Canceled("An equivalent delivery is already recorded. Check History.")


def proof(route, run, content):
    t = route.recipient
    return contract.digest([str(route.pk), str(run.pk), versions(t.channel, t, route),
                            run.evidence_hash, fingerprint(t), approval(content, route, run.cve_id)])


def scan(route):
    """Use a bounded overlap to catch late feeds. Never backfill before activation."""
    eligible(route, assignee(route))
    end = now()
    start = max(route.starts, end-timedelta(days=29),
                route.scanned-timedelta(hours=26) if route.scanned else route.starts)
    if start >= end:
        return
    if route.mode == "smart":
        smart.scan(route, start, end)
        followups.scan(route, end)
        rows = []
    else:
        rows = selection.select([route.project], start, end).rows
    keys = subscription_keys(route)
    for row in rows:
        if not contract.IDENTIFIER.fullmatch(row.cve.cve_id):
            continue
        record = contract.evidence(row.cve)
        if record["record_status"] == "published" and priority(route.priority, record):
            enqueue(route, record, event=row.latest, matched=keys.intersection(selection.strings(row.cve.vendors)))
    if "withdrawn" in selection.rules_for(route.project)["events"]:
        prior = followups.recent(route, route.dispatch_set.filter(state="accepted")).exclude(
            kind="correction").values("cve_id")
        for cve in Cve.objects.filter(cve_id__in=prior, updated_at__gte=start).iterator():
            if selection.REJECTED.match(cve.description or "") and eligible_correction(route, cve.cve_id):
                enqueue(route, contract.evidence(cve), correction=True, event=cve.updated_at)
    route.scanned = end
    route.save(update_fields=["scanned"])


def ledger(job, state, detail):
    job.note = detail
    job.state = state
    job.finished = None if state in ("queued", "working", "held") else now()
    job.save()
    NoticeAttempt.objects.create(dispatch=job, state=state, detail=detail)


def control(qs, mode, note="Paused by operator."):
    if mode == "pause":
        qs.filter(state="queued", kind__in=SETUP).update(
            state="canceled", note="Check canceled.", finished=now())
        qs.filter(state="queued").update(state="held", note=note)
    elif mode == "resume":
        qs.filter(state="held").update(state="queued", note="Recheck before delivery.")
    elif mode == "cancel":
        qs.filter(state__in=PENDING).update(state="canceled", note="Canceled by operator.", finished=now())


def inspect(job):
    t, r, c = job.recipient, job.route, job.channel
    if job.versions != versions(c, t, r) or t and t.channel_id != c.pk:
        raise Canceled("Connection or recipient changed.")
    if c.paused:
        raise Canceled("Connection paused.")
    if job.kind in SETUP:
        if not administer(job.actor, c) or not administer(c.operator, c):
            raise Canceled("Connection operator no longer authorized.")
        if t and (t.verified and job.kind == "verify" or suppressed(t)):
            raise Canceled("Recipient already verified or suppressed.")
        return
    if not r or r.recipient_id != t.pk or not administer(c.operator, c):
        raise Canceled("Delivery route changed.")
    if job.kind in followups.KINDS:
        return followups.inspect(job)
    if job.kind == "correction":
        eligible(r, assignee(r))
        cve = Cve.objects.filter(cve_id=job.cve_id).first()
        if not cve or not eligible_correction(r, job.cve_id):
            raise Canceled("Prior audience changed.")
        data = contract.evidence(cve)
        if data["record_status"] != "withdrawn" or contract.digest(data) != job.evidence_hash:
            raise Canceled("Withdrawal changed.")
        return data, None
    if r.mode == "smart":
        eligible(r, assignee(r))
        if job.kind == stable_alerts.KIND:
            return stable_alerts.inspect(job)
        d = job.decision
        if (not d or job.kind != d.action.removeprefix("ai_") or d.cve_id != job.cve_id
                or job.evidence_hash != d.evidence or d.state not in ("queued","approved","fallback")):
            raise Canceled("Automation decision changed.")
        record, _ = smart.current(d, r)
        if d.action == auto_email.ACTION:
            return auto_email.inspect(job, record)
        if d.action.startswith("ai_"):
            if not job.review_id and (d.state != "fallback" or not smart.fallback_allowed(d)):
                raise Canceled("AI review is required. Factual fallback no longer applies.")
            if job.review_id and d.state != "approved":
                raise Canceled("Approval missing.")
        elif job.review_id:
            raise Canceled("Unexpected review on a factual notice.")
        if not job.review_id:
            return dict(present(r, record, None), notice="fallback" if d.state == "fallback" else d.action), None
    elif r.mode != job.kind:
        raise Canceled("Delivery mode changed.")
    if job.review_id:
        review = job.review
        if (review.route_id != r.pk or review.state != "queued" or job.actor_id != review.author_id
                or NoticeReview.objects.filter(route=r, run=review.run, version__gt=review.version).exists()):
            raise Canceled("Approval superseded.")
        if approval(review.content, r, job.cve_id) != job.approved_hash:
            raise PatchesChanged("Official patch information changed after approval. Review the draft again.")
        record = review_data(r, review.run, job.actor, approved=True)
        draft = contract.validate(contract.dump(review.content), record)
    else:
        eligible(r)
        if r.mode == "review":
            raise Canceled("Approval missing.")
        end = now()
        rows = selection.select([r.project], max(r.starts, end-timedelta(days=29)), end, cve_id=job.cve_id).rows
        if not rows:
            raise Canceled("No longer selected.")
        record, draft = contract.evidence(rows[0].cve), None
    if job.evidence_hash != contract.digest(record) or not priority(r.priority, record):
        raise Canceled("Evidence or eligibility changed.")
    return present(r, record, draft), draft


@transaction.atomic
def claim(element=False):
    """Each worker takes only its own channels. Only the Matrix worker holds the Matrix sender."""
    # A worker lost after submission might already have delivered. Never replay it.
    lost = list(Dispatch.objects.select_for_update(of=("self",), skip_locked=True).filter(
        state="working", updated_at__lt=now()-timedelta(minutes=4)).select_related("channel__organization", "route"))
    # Keep the time of the attempt itself. The worker can be back days later.
    NoticeAttempt.objects.bulk_create([NoticeAttempt(dispatch=job, state="uncertain", created_at=job.updated_at,
        detail="Worker interrupted during this attempt.") for job in lost])
    Dispatch.objects.filter(pk__in=[job.pk for job in lost]).update(
        state="uncertain", note="Worker interrupted. Confirm receipt externally.", finished=now())
    for job in lost:
        if job.route_id:
            from dashboards.governance.audit import log
            log(job.channel.organization, None, "delivery", "uncertain", job, project=job.route.project_id,
                count=job.attempts, provider=job.channel.provider)
    choices = Dispatch.objects.filter(state="queued", due__lte=now(), channel__available_at__lte=now())
    if element:
        # One operation at a time for each sender session.
        busy = Dispatch.objects.filter(state="working", channel__provider=matrix.PROVIDER).values("channel")
        choices = choices.filter(channel__provider=matrix.PROVIDER).exclude(channel__in=busy)
    else:
        choices = choices.exclude(channel__provider=matrix.PROVIDER)
    first = choices.select_for_update(of=("self",), skip_locked=True).order_by("due").first()
    if not first:
        return []
    c = Channel.objects.select_for_update(skip_locked=True).filter(pk=first.channel_id).first()
    if not c:
        return []
    group = [first]
    # Related fixes share one email. A chat message names one CVE, so nothing has to be cut short.
    if first.kind in ("daily", "weekly") or first.kind == followups.KIND and c.provider == "smtp":
        limit = 19 if c.provider == "smtp" else 2
        group += list(choices.select_for_update(of=("self",), skip_locked=True).filter(
            route=first.route, recipient=first.recipient, kind=first.kind, versions=first.versions, message_id=first.message_id
        ).exclude(pk=first.pk).order_by("due")[:limit])
    batch = uuid.uuid4()
    logical = first.message_id or uuid.uuid4()
    for item in group:
        item.message_id = logical
        item.state = "working"
        item.batch = batch
        item.save()
    c.available_at = now()+timedelta(seconds=3)
    c.save(update_fields=["available_at"])
    return [j.pk for j in group]


def record_failure(job, error):
    if error.uncertain:
        ledger(job, "uncertain", "Receipt unknown. Reconcile with the recipient. No automatic resend.")
    elif error.room and not error.retry and job.kind not in SETUP:
        ledger(job, "held", str(error))
    elif error.retry and job.attempts <= 3 and job.kind not in SETUP:
        delay = max(error.retry, (60, 300, 1200)[job.attempts-1]) + secrets.randbelow(15)
        job.due = now()+timedelta(seconds=delay)
        ledger(job, "queued", str(error))
    else:
        ledger(job, "failed", str(error))
    if job.route_id:
        from dashboards.governance.audit import log
        log(job.channel.organization,None,"delivery","automatic_retry" if job.state=="queued" else job.state,
            job,project=job.route.project_id,count=job.attempts,provider=job.channel.provider)


def exchange(ready, items, code):
    """Contact the provider once. Returns what it confirmed about itself or about the message."""
    first = ready[0]
    c, t = first.channel, first.recipient
    text = None
    if first.kind == "verify":
        text = render.challenge(c, t, code)
    elif first.kind not in SETUP:
        items.sort(key=lambda i: (i[0]["record_status"] == "withdrawn", bool(i[0]["kev"]),
                   float((i[0]["cvss"] or {}).get("score", 0)), i[0]["updated_at"]), reverse=True)
        text = render.build(t, items, cadence=first.kind)
    if c.provider != matrix.PROVIDER:
        return providers.contact(c, *(() if first.kind == "check" else (t.address if first.kind == "verify" else t.canonical, text)))
    from . import matrix_device

    def record(receipt):
        for job in ready:
            job.receipt = dict(receipt)
        Dispatch.objects.bulk_update(ready, ["receipt"])

    return matrix_device.contact(c, first, text, record)


def process(element=False):
    ids = claim(element)
    if not ids:
        return False
    ready = []
    items = []
    for job in Dispatch.objects.filter(pk__in=ids).select_related(
            "channel", "recipient__channel", "route__project__selection_policy", "actor", "followup"):
        c, t, r = job.channel, job.recipient, job.route
        if c.paused or r and (not t.enabled or not r.active):
            ledger(job, "held", "Paused. Revalidate or cancel before resuming.")
            continue
        if r:
            bypass = job.decision_id and job.kind in ("instant", *smart.AUTOMATIC) and smart.urgent(job.decision)
            due = schedule(r, now(), urgent=bypass)
            if due > now():
                job.due = job.quiet_until = due
                ledger(job, "queued", "Quiet hours.")
                continue
            later = followups.allowance(job) or stable_alerts.allowance(job)
            if later:
                # Let tomorrow's items share one message again.
                job.due, job.message_id = later, None
                ledger(job, "queued", ("Daily limit for this destination reached. Due the next day."
                                        if job.kind == stable_alerts.KIND else "Daily follow-up limit reached. Due the next day."))
                continue
        try:
            result = inspect(job)
        except (Canceled, contract.InvalidOutput) as err:
            if job.decision_id and job.decision.state == "fallback" and not smart.fallback_allowed(job.decision):
                AutomationMatch.objects.filter(pk=job.decision_id, state="fallback").update(state="waiting")
            if isinstance(err, PatchesChanged):
                # Nothing was accepted. Free the delivery so the reviewer can approve current guidance.
                job.unique_key = None
                AutomationMatch.objects.filter(pk=job.decision_id, state="approved").update(state="waiting")
            followups.release(job, err)
            stable_alerts.release(job, err)
            ledger(job, "canceled", str(err))
            smart.reassign(job)
            continue
        except Exception:
            ledger(job, "held", "Local checks unavailable. Check project permissions and evidence.")
            continue
        if result:
            items.append(result)
            if result[0].get("told") and job.kind not in followups.KINDS:
                job.fixes = followups.shown(job.cve_id)
        ready.append(job)
    if not ready:
        return True
    first = ready[0]
    c, t = first.channel, first.recipient
    started = time.monotonic()
    error = None
    receipt = code = ""
    submitted = now()
    for job in ready:
        job.attempts += 1
        job.submitted = job.submitted or submitted
    Dispatch.objects.bulk_update(ready, ["submitted", "attempts", "fixes"])
    try:
        code = f"{secrets.randbelow(1000000):06d}" if first.kind == "verify" else ""
        receipt = exchange(ready, items, code)
        if first.kind == "check" and c.identity and c.identity != receipt:
            raise providers.Problem("Bot identity changed. Replace the token and reverify.", blocked=True)
    except providers.Problem as exc:
        error = exc
    except Exception:
        error = providers.Problem("Unexpected delivery failure. Check before retrying.", uncertain=True)
    elapsed = round(1000*(time.monotonic()-started))
    with transaction.atomic():
        fresh = Channel.objects.select_for_update().get(pk=c.pk)
        target = Recipient.objects.select_for_update().get(pk=t.pk) if t else None
        if fresh.revision == c.revision:
            if first.kind == "check":
                fresh.next_check = now()+CHECK_INTERVAL
            fresh.latency = elapsed
            if not (error and error.room):
                fresh.checked = now()
            if error and error.room:
                # Only this room is affected. The homeserver answered, and other rooms stay available.
                if not error.retry and target.revision == t.revision:
                    matrix.pause(target, str(error))
            elif error:
                fresh.health = "failed"
                fresh.detail = str(error)
                if error.blocked:
                    fresh.paused = True
                    control(fresh.dispatches, "pause")
                if error.retry:
                    fresh.available_at = max(fresh.available_at, now()+timedelta(seconds=error.retry))
            else:
                fresh.health = "healthy"
                fresh.success = now()
                fresh.detail = {"smtp": "TLS and relay check passed", matrix.PROVIDER: "Homeserver and sender session verified"}.get(
                    c.provider, "Bot API available")
                if first.kind == "check":
                    fresh.identity = receipt
                elif first.kind in ("room", "join"):
                    pass
                elif target.revision == t.revision:
                    target.last_sent = now()
                    if first.kind == "verify":
                        target.canonical = receipt if c.provider in providers.HOSTS else target.address
                        target.expires = now()+timedelta(minutes=10)
                        target.failures = 0
                        target.challenge = challenge_hash(target, code)
                    target.save()
            fresh.save()
        for job in ready:
            if error:
                record_failure(job, error)
            else:
                ledger(job, "ok" if first.kind in SETUP and first.kind != "verify" else "accepted",
                       {"check": "Connection available.", "room": "Room checked.", "join": "Invitation accepted. Room checked."}.get(
                           first.kind, "Accepted by homeserver." if c.provider == matrix.PROVIDER else "Provider accepted the message."))
    return True


def maintain():
    NoticePulse.objects.update_or_create(pk=1, defaults={"seen":now()})
    for pk in Channel.objects.filter(paused=False, next_check__lte=now()).values_list("pk", flat=True)[:50]:
        with transaction.atomic():
            c = Channel.objects.select_for_update().get(pk=pk)
            if c.next_check and c.next_check <= now() and not c.paused:
                try:
                    check_job(c, c.operator)
                except Canceled:
                    if not administer(c.operator, c):
                        c.paused = True
                        c.detail = "Administrator access changed. Reconfigure this connection."
                        c.save(update_fields=["paused","detail"])
                        control(c.dispatches, "pause")
                c.next_check = now()+CHECK_INTERVAL
                c.save(update_fields=["next_check"])
    routes = NoticeRoute.objects.filter(active=True, recipient__enabled=True,
        recipient__channel__paused=False).exclude(mode="review").filter(
        Q(scanned=None) | Q(scanned__lte=now()-timedelta(minutes=3)))
    for pk in routes.order_by("scanned","pk").values_list("pk", flat=True)[:30]:
        try:
            with transaction.atomic():
                route = NoticeRoute.objects.select_for_update().get(pk=pk)
                scan(route)
        except Canceled:
            NoticeRoute.objects.filter(pk=pk).update(active=False)
            # If another project independently authorized the same factual item,
            # recheck its grant before the original route enters the paused queue.
            pending = Dispatch.objects.filter(route_id=pk, state="queued", attempts=0,
                submitted=None, review=None, decision__isnull=False)
            for item in pending:
                with transaction.atomic():
                    original = Dispatch.objects.select_for_update().filter(pk=item.pk,state="queued",
                        attempts=0,submitted=None).first()
                    if original:
                        ledger(original,"canceled","Route grant changed before first submission.")
                        smart.reassign(original)
            control(Dispatch.objects.filter(route_id=pk), "pause")
        except Exception:
            # One malformed source must not prevent other destinations from running.
            NoticeRoute.objects.filter(pk=pk).update(active=False)
            control(Dispatch.objects.filter(route_id=pk), "pause")
            route = NoticeRoute.objects.select_related("recipient").filter(pk=pk).first()
            if route:
                Dispatch.objects.create(route=route, recipient=route.recipient, channel=route.recipient.channel,
                    kind="scan", state="failed", finished=now(), note="Selection failed. Check the source and resume the rule.")
    from dashboards.reporting.tracking import archive
    archive()
    AutomationMatch.objects.filter(event__lt=now()-timedelta(days=30), deliveries__isnull=True).delete()
    FollowUp.objects.filter(event__lt=now()-followups.KEEP, deliveries__isnull=True).delete()
