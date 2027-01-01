"""Opt-in follow-ups for fixes that a publisher confirms after an alert was delivered.

The rule preview, the scheduled scan and the last check before sending all use
decisions(). Only accepted public publisher rows are read. Nothing here calls a
model or reads inventory. An unknown receipt is never treated as a delivery, and
never as permission to send the same thing again.
"""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from django.db.models import Exists, OuterRef
from django.utils.dateparse import parse_datetime
from django.utils.timezone import now

from cves.models import Cve
from dashboards import selection
from dashboards.ai import analysis, contract
from dashboards.ai.jobs import Canceled
from dashboards.remediation import briefing
from dashboards.remediation.vendor_models import OfficialPatch, VendorFeed, VendorRevision
from dashboards.remediation.vendors import MONTHS, current_rows, stale
from .models import AutomationMatch, Dispatch, NoticeRoute

KIND, RETRACTION = "followup", "retraction"
KINDS = (KIND, RETRACTION)
MODES = {"off": "Dashboard only", "first": "Send the first fix", "changes": "Send fixes and changes"}
SEVERITIES = {"high": "High and Critical", "critical": "Critical only", "any": "Any severity"}
OPTIONS = ("followup", "followup_severity", "followup_releases", "followup_cap")
CAP = 10
# Inclusive, in elapsed UTC time. Exactly 30 days qualifies, one second more does not.
WINDOW = timedelta(days=30)
KEEP = timedelta(days=90)
SEND, WAIT, SHOW = "queued", "waiting", "dashboard"
RECEIPT = "Receipt confirmed by administrator."
UNKNOWN = "Receipt of the earlier alert is unknown. Record its outcome in History."
CLAIMED = "Already queued for this address by another rule, or canceled by a manager"
REPLACED = ("superseded", "Replaced by newer publisher, receipt or alert data")
RETRACTED = "در دادهٔ فعلی سازنده، این اصلاحیه برای این شاخه دیگر تأیید نمی‌شود."


class Outdated(Canceled):
    """Publisher data, the receipt or the time window changed after queueing."""

    def __init__(self, decision):
        self.decision = decision
        super().__init__("Not sent. " + (decision.reason if decision else "The fix or its prior audience changed."))


@dataclass
class Decision:
    cve: str
    kind: str
    action: str
    reason: str
    items: list
    data: dict
    matched: set
    basis: str = ""
    since: datetime = None

    @property
    def key(self):
        """One delivery per material change, release and audience. Wording and dates are excluded."""
        return contract.digest([self.cve, self.kind, sorted(i["key"] for i in self.items), self.basis])

    @property
    def event(self):
        """A withdrawn fix is dated by the current revision, a new fix by the one that introduced it."""
        keys = {i["key"] for i in self.items} if self.kind == KIND else ()
        return confirmed_at(self.cve, keys, self.since)


def enabled(route):
    return bool(route and route.mode == "smart" and route.automation.get("followup") in ("first", "changes"))


def squash(value):
    return " ".join(value.split()).casefold()


def snapshot(row):
    """A release keeps its identity when the publisher only rewords its product name."""
    unit = contract.digest([row.revision.feed.source, squash(row.identity), squash(row.branch)])
    return dict(key=contract.digest([unit, squash(row.fixed), squash(row.kb), row.restart]), unit=unit,
                feed=row.revision.feed.key, entry=briefing.entry(row))


def brief(fix):
    """What a delivery keeps: enough to recognize the fix later and to name it in a correction."""
    return dict(key=fix["key"], unit=fix["unit"], feed=fix["feed"],
                entry={k: fix["entry"].get(k, "") for k in ("product", "branch", "fixed", "kb", "previous")})


def shown(cve_id):
    """Every fix an alert can show or link to right now. Store it with that delivery."""
    rows = (snapshot(r) for r in current_rows().filter(cve=cve_id).order_by("pk") if not stale(r.revision.feed))
    return list({r["key"]: brief(r) for r in rows if r["entry"]["state"] == briefing.FIX}.values())


def sent(job):
    """When the message left. A receipt confirmed days later does not extend the window."""
    if job.state == "accepted" and job.note != RECEIPT:
        return job.finished
    attempt = job.history.filter(state="uncertain").order_by("-created_at").first()
    return attempt.created_at if attempt else job.submitted or job.finished


def retained(old):
    """Keep what is needed to explain day 31, only for rules that opted in."""
    opted = NoticeRoute.objects.filter(project=OuterRef("route__project"), recipient=OuterRef("recipient"),
                                       mode="smart", automation__followup__in=["first", "changes"])
    return old.exclude(Exists(opted), state="accepted", finished__gte=now()-KEEP).exclude(
        kind="stable", finished__gte=now()-KEEP)


def recent(route, qs):
    """Longer retention must not widen the existing withdrawal audience."""
    return qs.filter(finished__gte=now()-WINDOW) if enabled(route) else qs


def told(route, cves, skip=None):
    """Replay what this mailbox or chat was already told, across every rule that uses it."""
    t = route.recipient
    rows = Dispatch.objects.filter(cve_id__in=cves, recipient__canonical__iexact=t.canonical,
        recipient__channel__organization_id=t.channel.organization_id,
        recipient__channel__provider=t.channel.provider).exclude(pk=skip).select_related("route")
    known, other, basis = defaultdict(dict), defaultdict(set), defaultdict(dict)
    for job in sorted(rows, key=lambda j: (j.finished or j.updated_at, j.created_at)):
        keys = {f["key"] for f in job.fixes}
        if not keys:
            continue
        facts = known[job.cve_id]
        # A preview is not saved yet, so compare the rule's identity instead of its key.
        own = (job.route.project_id, job.route.recipient_id) == (route.project_id, t.pk) if job.route else False
        if job.state in ("accepted", "uncertain", "working"):
            if job.kind == RETRACTION:
                for key in keys:
                    facts.pop(key, None)
                # A fix confirmed again after a correction is a new message for that release only.
                basis[job.cve_id].update({f["unit"]: str(job.pk) for f in job.fixes})
                continue
            for fix in job.fixes:
                # A confirmed receipt always outranks an unknown one.
                if fix["key"] not in facts or job.state == "accepted":
                    facts[fix["key"]] = (job, fix)
        elif job.kind == KIND and job.state in ("queued", "held") and not own:
            other[job.cve_id] |= keys
        elif job.kind == KIND and job.state == "canceled" and job.unique_key and own:
            # A person canceled this delivery. Do not bring it back with the next fix.
            other[job.cve_id] |= keys
    return known, other, basis


def issued_since(row, moment):
    """Does the publisher's own date place this claim on or after the day of the alert?"""
    source, _, value = row.revision.feed.key.partition(":")
    if source == "msrc":
        # One document covers one month, so only whole months can be compared.
        return (int(value[:4]), MONTHS.index(value[5:])+1) >= (moment.year, moment.month)
    issued = parse_datetime(str(row.extra.get("released") or "")) if source == "redhat" else row.revision.published
    return bool(issued and issued.date() >= moment.date())


def known_then(feeds, moments):
    """What each publisher had already confirmed when the first alert left.

    Publishers add a new document for each month or CVE. Its first import counts as news only if
    that publisher was already followed and dates the claim after the alert. Any other first
    import is history. It appears on the dashboard and is never sent.
    """
    lines, sources, followed = defaultdict(list), {}, {}
    for feed, source, pk, when in VendorRevision.objects.filter(
            feed__source__in=VendorFeed.objects.filter(pk__in={f for group in feeds.values() for f in group}).values(
            "source")).order_by("retrieved", "pk").values_list("feed_id", "feed__source", "pk", "retrieved"):
        lines[feed].append((when, pk))
        sources[feed] = source
        followed.setdefault(source, when)
    wanted, late = defaultdict(set), set()
    for cve, group in feeds.items():
        for feed in group:
            index = bisect_right([when for when, _ in lines[feed]], moments[cve])-1
            revision = lines[feed][max(index, 0)][1]
            wanted[revision].add(cve)
            if index < 0:
                late.add((revision, cve))
    keys, units, history = defaultdict(set), defaultdict(set), defaultdict(set)
    for revision, cves in wanted.items():
        for row in OfficialPatch.objects.filter(revision=revision, cve__in=cves, action="update").select_related(
                "revision__feed"):
            fix = snapshot(row)
            if fix["entry"]["state"] != briefing.FIX:
                continue
            first = (revision, row.cve) in late
            if first and followed[sources[row.revision.feed_id]] <= moments[row.cve] and issued_since(
                    row, moments[row.cve]):
                continue
            (history if first else keys)[row.cve].add(fix["key"])
            units[row.cve].add(fix["unit"])
    return keys, units, history


def confirmed_at(cve, keys, since):
    """The first accepted publisher revision after the alert that contained one of these fixes."""
    rows = OfficialPatch.objects.filter(cve=cve, revision__feed__enabled=True).select_related(
        "revision__feed").order_by("revision__retrieved", "pk")
    for row in rows.filter(revision__retrieved__gt=since, action="update") if keys else ():
        if snapshot(row)["key"] in keys:
            return row.revision.retrieved
    return max((row.revision.retrieved for row in current_rows().filter(cve=cve)), default=since)


def wanted_release(route, fix):
    terms = [squash(s) for s in (route.automation.get("followup_releases") or "").split(",") if s.strip()]
    text = squash(fix["entry"]["product"] + " " + fix["entry"]["branch"])
    return not terms or any(term in text for term in terms)


def severe(route, data):
    level = route.automation.get("followup_severity", "high")
    theme = analysis.severity_theme(data)
    return level == "any" or theme is analysis.CRITICAL or level == "high" and theme is analysis.HIGH


def decisions(route, at, *, replay=None, cve=None, skip=None):
    """Explain every new fix for a CVE this recipient was alerted about. Never writes.

    With replay, judge each fix at the time it was confirmed since that moment.
    """
    from . import jobs
    if not enabled(route) or not route.recipient_id:
        return
    t = route.recipient
    hashed = {contract.digest(k) for k in jobs.subscription_keys(route)}
    version = jobs.versions(t.channel, t)[:2]
    prior = Dispatch.objects.filter(route__project=route.project, recipient=t, channel=t.channel,
        state__in=("accepted", "uncertain")).exclude(cve_id="").exclude(kind="correction").exclude(pk=skip)
    if cve:
        prior = prior.filter(cve_id=cve)
    alerts, rightful = defaultdict(list), set()
    for job in prior:
        if job.versions[:2] == version and hashed.intersection(job.matched_keys):
            rightful.add(job.pk)
            if job.kind not in KINDS:
                alerts[job.cve_id].append((sent(job), job.state == "accepted"))
    if not alerts:
        return

    def within(cid, moment):
        return [item for item in alerts[cid] if timedelta(0) <= moment-item[0] <= WINDOW]

    fixes, listed, feeds = defaultdict(dict), defaultdict(dict), defaultdict(set)
    for row in current_rows().filter(cve__in=alerts).order_by("pk"):
        if stale(row.revision.feed):
            continue
        fix = snapshot(row)
        feeds[row.cve].add(row.revision.feed_id)
        if fix["entry"]["state"] == briefing.FIX:
            fixes[row.cve][fix["key"]] = fix
        else:
            listed[row.cve][fix["unit"]] = fix

    # Compare with what was known at the first alert that can still justify a follow-up.
    moments = {}
    for cid in feeds:
        group = alerts[cid] if replay else within(cid, at)
        first = min([when for when, known in group if known] or [when for when, _ in group]
                    or [max(when for when, _ in alerts[cid])])
        moments[cid] = max(first, replay or route.starts)
    before, released, history = known_then(feeds, moments)
    facts, other, basis = told(route, list(feeds), skip)
    busy = set(Dispatch.objects.filter(route__project=route.project, route__recipient=t, route__mode="smart",
        cve_id__in=feeds, state__in=("queued", "working")).exclude(
        kind__in=(*KINDS, "patch", "correction", "weekly")).values_list("cve_id", flat=True))

    for row in Cve.objects.filter(cve_id__in=feeds).order_by("cve_id"):
        cid = row.cve_id
        data = contract.evidence(row)
        if data["record_status"] != "published":
            continue
        keys, excluded = selection.eligible(route.project, row, at)
        common = dict(cve=cid, data=data, matched=keys, since=moments[cid])

        # Fixes this recipient was told about that the same publisher no longer confirms.
        current = {f["unit"] for f in fixes[cid].values()}
        gone = defaultdict(list)
        for key, (job, fix) in facts[cid].items():
            unit = fix["unit"]
            if key not in fixes[cid] and unit not in current and unit in listed[cid] and job.pk in rightful:
                action = WAIT if job.state != "accepted" else SEND if at-sent(job) <= WINDOW else SHOW
                gone[action].append(dict(fix, entry=retracted(fix["entry"], listed[cid][unit]["entry"]),
                                         told=str(job.pk)))
        for action, items in gone.items():
            yield Decision(kind=RETRACTION, action=action, items=items, basis=max(i["told"] for i in items), reason={
                SEND: "Fix no longer confirmed · correction to prior recipient",
                WAIT: "Fix no longer confirmed · receipt of the earlier message is unknown",
                SHOW: "Fix no longer confirmed · more than 30 days since it was sent"}[action], **common)

        unknown = [f for key, f in fixes[cid].items() if key not in before[cid] and key not in facts[cid]]
        past = [f for f in unknown if f["key"] in history[cid]]
        if past:
            yield Decision(kind=KIND, action=SHOW, reason="First import of this publisher document · never sent",
                           items=past, **common)
        fresh = [f for f in unknown if f["key"] not in history[cid]]
        if not fresh:
            continue
        seen = released[cid] | {fix["unit"] for _, fix in facts[cid].values()}
        chosen = [dict(f, change=f["unit"] in seen) for f in fresh if wanted_release(route, f)]
        items = [f for f in chosen if route.automation["followup"] == "changes" or not f["change"]]
        unclaimed = [f for f in items if f["key"] not in other[cid]]
        inside = within(cid, confirmed_at(cid, {f["key"] for f in items}, moments[cid]) if replay else at)
        if excluded:
            action, reason = SHOW, "Smart CVE selection · " + excluded
        elif not severe(route, data):
            action, reason = SHOW, "Below the follow-up severity"
        elif not chosen:
            action, reason = SHOW, "Outside the chosen products or releases"
        elif not items:
            action, reason = SHOW, "Later change · this rule sends the first fix only"
        elif not inside:
            action, reason = SHOW, "More than 30 days since the previous alert"
        elif not any(known for _, known in inside):
            action, reason = WAIT, UNKNOWN
        elif cid in busy:
            action, reason = WAIT, "A queued alert already includes this fix"
        elif not unclaimed:
            action, reason = WAIT, CLAIMED
        else:
            items, action = unclaimed, SEND
            reason = ("Official fix changed" if all(f["change"] for f in items) else
                      "First confirmed fix") + " · prior recipient"
        items = items or chosen or fresh
        yield Decision(kind=KIND, action=action, reason=reason, items=items,
                       basis=" ".join(sorted({basis[cid].get(f["unit"], "") for f in items})), **common)


def retracted(old, current):
    """Name the earlier claim and link to the publisher's current page for that release."""
    return dict(old, state="retracted", status=RETRACTED, previous=" · ".join(filter(None, [old["fixed"], old["kb"]])),
                fixed="", kb="", restart="", links=current["links"])


def scan(route, end):
    """Record one decision per change. Recheck the waiting ones on every pass."""
    from . import jobs
    if not enabled(route):
        return
    known = {f.key: f for f in route.followups.filter(revision=route.revision)}
    wanted = set()
    for d in decisions(route, end):
        wanted.add(d.key)
        item = known.get(d.key)
        if item and item.state == SEND:
            continue  # Queued, sent, failed or uncertain. History owns the outcome from here.
        if not item:
            item = route.followups.create(revision=route.revision, cve_id=d.cve, key=d.key, kind=d.kind,
                event=d.event, items=[brief(i)["entry"] for i in d.items[:40]], state=WAIT, reason="")
        result = (d.action, d.reason)
        if d.action == SEND and not offer(route, item, d):
            result = (WAIT, CLAIMED)
        settle(item, *result)
    for key, item in known.items():
        if key in wanted or item.state not in (WAIT, SEND):
            continue
        pending = list(item.deliveries.select_for_update().filter(state__in=jobs.PENDING))
        for job in pending:
            job.unique_key = None
            jobs.ledger(job, "canceled", "Newer publisher data replaced this item before it was sent.")
        if pending or item.state == WAIT:
            settle(item, *REPLACED)


def settle(item, state, reason):
    if (item.state, item.reason) != (state, reason):
        item.state, item.reason = state, reason
        item.save(update_fields=["state", "reason", "updated_at"])


def offer(route, item, d):
    from . import jobs
    t = route.recipient
    stamp = now()
    due = jobs.schedule(route, stamp)
    job, created = Dispatch.objects.get_or_create(
        # told() prevents repeats across projects. A canceled item in one never blocks another.
        unique_key=contract.digest([jobs.fingerprint(t), str(route.project_id), d.key]), defaults=dict(
            channel=t.channel, recipient=t, route=route, actor=route.owner, kind=d.kind, cve_id=d.cve,
            evidence_hash=d.key, followup=item, fixes=[brief(i) for i in d.items],
            matched_keys=sorted(map(contract.digest, d.matched)), versions=jobs.versions(t.channel, t, route), event_at=item.event, due=due,
            quiet_until=due if due > stamp else None))
    if created and d.kind == KIND:
        # The confirmed fix replaces an unsent "new reference" hint about the same CVE.
        for hint in route.dispatch_set.select_for_update().filter(kind="patch", cve_id=d.cve, attempts=0,
                                                                  state__in=jobs.PENDING):
            jobs.ledger(hint, "canceled", "Replaced by a confirmed official fix.")
            AutomationMatch.objects.filter(pk=hint.decision_id).update(state="superseded")
    return created


def covers(route, cve_id):
    """The recipient already has a confirmed fix, so a bare reference hint adds nothing."""
    return enabled(route) and any(route.dispatch_set.filter(cve_id=cve_id, state__in=(
        "queued", "held", "working", "accepted", "uncertain")).values_list("fixes", flat=True))


def inspect(job):
    """Repeat the whole decision at delivery time. Send only if it is still the same one."""
    from . import jobs
    r, item = job.route, job.followup
    jobs.eligible(r, jobs.assignee(r))
    if (not enabled(r) or not item or item.route_id != r.pk or item.revision != r.revision or item.state != SEND
            or item.cve_id != job.cve_id or item.key != job.evidence_hash or item.kind != job.kind):
        raise Canceled("Follow-up settings changed.")
    found = [d for d in decisions(r, now(), cve=job.cve_id, skip=job.pk) if d.kind == job.kind]
    match = next((d for d in found if d.key == item.key), None)
    if not match or match.action != SEND:
        raise Outdated(match)
    entries = [i["entry"] for i in match.items]
    if job.kind == RETRACTION:
        from .stable_alerts import correction
        approved = correction(job, entries, [i["feed"] for i in match.items])
        if approved:
            return dict(match.data, notice=job.kind, told=True, payload=approved), None
    return dict(match.data, notice=job.kind, told=True, changed=all(i.get("change") for i in match.items),
                remedies=dict(entries=entries[:briefing.LIMIT], more=max(len(entries)-briefing.LIMIT, 0),
                              outdated=False, unconfirmed="", retracted=job.kind == RETRACTION)), None


def release(job, error):
    """Nothing was sent. Let the next scan decide again from current data."""
    if not isinstance(error, Outdated) or not job.followup_id:
        return
    job.unique_key = None
    d = error.decision
    settle(job.followup, *((d.action, d.reason) if d else REPLACED))


def allowance(job):
    """Return when to try again once today's limit is used. Corrections are never delayed by it."""
    r = job.route
    if job.kind != KIND or job.attempts:
        return None
    zone = ZoneInfo(r.timezone)
    today = now().astimezone(zone).date()
    start = datetime.combine(today, time.min, zone)
    used = Dispatch.objects.filter(route=r, kind=KIND, submitted__gte=start).exclude(
        message_id=job.message_id).values("message_id").distinct().count()
    if used < int(r.automation.get("followup_cap") or CAP):
        return None
    from . import jobs
    return jobs.schedule(r, datetime.combine(today+timedelta(days=1), time.min, zone))
