"""Preview first. Authorize one immutable policy, recipient and project per confirmation."""
from collections import Counter
from datetime import timedelta
from zoneinfo import ZoneInfo

from django.contrib import messages
from django.core import signing
from django.http import Http404
from django.shortcuts import get_object_or_404
from django.utils.timezone import now

from dashboards import selection
from dashboards.ai import contract, transport
from dashboards.ai.jobs import Canceled
from dashboards.ai.models import AIDraftRule
from dashboards.remediation import briefing
from . import auto_email, followups, forms, jobs, smart, stable_alerts
from .models import AutomationMatch, FollowUp, NoticeRoute


def form_for(ctx, *args, **kwargs):
    return forms.AutomationForm(ctx["manageable"], ctx["usable"], ctx["reviewers"], *args, **kwargs)


def page(ctx, params):
    from .views import uid
    routes = ctx["routes"].filter(mode="smart")
    ctx["smart_rules"] = routes
    ctx["decisions"] = AutomationMatch.objects.filter(route__in=routes).select_related(
        "route__project", "route__recipient__channel").prefetch_related("deliveries").order_by("-created_at")[:40]
    ctx["followups"] = FollowUp.objects.filter(route__in=routes).select_related(
        "route__project", "route__recipient__channel").prefetch_related("deliveries").order_by("-created_at")[:40]
    if not ctx["admin"]:
        return
    initial = {"project":ctx.get("chosen")}
    if params.get("preset") == "high-email":
        initial.update({name: auto_email.ACTION if name in auto_email.BANDS else "off"
                        for name in smart.CONDITIONS})
        initial.update(patch=False, updates=False, fallback=False)
    if params.get("preset") == "stable":
        initial.update({name: stable_alerts.ACTION if name in stable_alerts.BANDS else "off" for name in smart.CONDITIONS})
        initial.update(patch=False, updates=False, fallback=False)
    if params.get("copy"):
        # Everything except the destination. The new recipient still needs its own preview and confirmation.
        r = get_object_or_404(routes.filter(project__in=ctx["manageable"]), pk=uid(params["copy"]))
        initial.update({name:getattr(r, name) for name in
            ("project", "reviewer", "backup", "timezone", "daily_at", "quiet_start", "quiet_end")})
        initial.update(r.automation)
        ctx["copying_auto"] = r
    if params.get("edit"):
        r = get_object_or_404(routes.filter(project__in=ctx["manageable"]), pk=uid(params["edit"]))
        initial.update({name:getattr(r, name) for name in
            ("project", "recipient", "reviewer", "backup", "timezone", "daily_at", "quiet_start", "quiet_end")})
        initial.update(r.automation)
        ctx["editing_auto"] = r
    ctx.setdefault("auto_form", form_for(ctx, initial=initial))


def proof(route, old):
    p, t = route.project, route.recipient
    policy = getattr(p, "selection_policy", None)
    return contract.digest([str(route.owner_id), str(p.organization_id), str(p.pk), str(t.pk),
        jobs.fingerprint(t), jobs.versions(t.channel,t,old), str(old.pk) if old else "",
        old.active if old else False, getattr(policy,"revision",None),
        sorted(jobs.subscription_keys(route)), str(route.reviewer_id), str(route.backup_id), route.automation,
        route.timezone, str(route.daily_at), str(route.quiet_start), str(route.quiet_end)])


def rehearse(route, end, days):
    """Apply the follow-up settings to alerts this recipient already received. Nothing is stored or sent."""
    counts, sent, withheld = Counter(), [], []
    start = end-timedelta(days=days)
    for d in followups.decisions(route, end, replay=start):
        if d.event <= start:
            continue
        counts["Would send" if d.action == followups.SEND else "Withheld"] += 1
        group = sent if d.action == followups.SEND else withheld
        if len(group) < 10:
            group.append(dict(cid=d.cve, reason=d.reason, event=d.event, entry=d.items[0]["entry"], more=len(d.items)-1))
    return dict(counts=[(k, counts[k]) for k in ("Would send", "Withheld")], total=counts.total(),
                sent=sent, withheld=withheld)


def submit(request, ctx, save, days=7):
    from .views import home, inactive, status
    user = request.user
    if not ctx["admin"]:
        raise Http404
    ctx["tab"] = "automation"
    form = ctx["auto_form"] = form_for(ctx, request.POST)
    if not form.is_valid():
        return
    v = form.cleaned_data
    p, t = v["project"], v["recipient"]
    cfg = {key:v[key] for key in (*smart.CONDITIONS, *smart.OPTIONS)}
    cfg.update(form.stable_options())
    cfg.update(form.followup_options())
    automatic = any(cfg[k] == auto_email.ACTION for k in auto_email.BANDS)
    needs = cfg["updates"] or any(cfg[k].startswith("ai_") and cfg[k] != auto_email.ACTION
                                 for k in smart.CONDITIONS)
    reviewer = v["reviewer"] if needs else None
    backup = v["backup"] if needs else None
    if backup and (not reviewer or backup == reviewer or not jobs.manage(backup, p)):
        raise Canceled("Choose a different authorized project member as backup reviewer.")
    if reviewer and not jobs.manage(reviewer, p):
        raise Canceled("Choose a reviewer authorized for this project.")
    if t and (not t.projects.filter(pk=p.pk).exists() or jobs.suppressed(t,p)):
        raise Canceled("This recipient is not authorized for that project.")
    policy = getattr(p, "selection_policy", None)
    routes = NoticeRoute.objects.select_for_update() if save else NoticeRoute.objects.all()
    old = routes.filter(project=p, recipient=t, mode="smart").first() if t else None
    route = NoticeRoute(project=p, recipient=t, owner=user, reviewer=reviewer, backup=backup, mode="smart",
        priority="any", timezone=v["timezone"], daily_at=v["daily_at"], quiet_start=v["quiet_start"],
        quiet_end=v["quiet_end"], automation=cfg, policy_revision=getattr(policy, "revision", 0))
    blocking = []
    if not policy or policy.mode not in ("all","selected") or not policy.enabled_since or not jobs.subscription_keys(route):
        blocking.append("Enable Smart CVE selection with at least one current subscription.")
    if not t:
        blocking.append("Choose a verified, enabled recipient to activate this rule.")
    elif status(t.channel) != "Available" or not jobs.administer(t.channel.operator, t.channel):
        blocking.append("Refresh the channel check before enabling delivery.")
    follow = followups.enabled(route)
    if follow and policy and "fix" not in selection.rules_for(p)["events"]:
        blocking.append("Include new patch or remediation references in Smart CVE selection to send follow-ups.")
    if automatic and t:
        try:
            cfg["smtp_consent"] = auto_email.grant(route, preview=True)
        except (Canceled, transport.Failure) as exc:
            blocking.append(str(exc))
    stable_on, overlap = stable_alerts.enabled(route), []
    if (stable_on or automatic) and t:
        overlap = stable_alerts.overlaps(route, old)
        if any(o["blocking"] and (stable_on or o["stable"]) for o in overlap):
            blocking.append("Another rule already sends automatic AI alerts for this project to the same address. Pause one of them first.")
    if stable_on:
        if cfg["stable_escalate"] and cfg["critical"] != stable_alerts.ACTION:
            blocking.append("Use stable alerts for Critical to allow an escalation from High.")
        if cfg["stable_escalate"] and policy and "score" not in selection.rules_for(p)["events"]:
            blocking.append("Include CVSS threshold changes in Smart CVE selection to allow an escalation from High.")
        elif cfg["stable_escalate"] and policy and selection.rules_for(p)["cvss"] is not None:
            blocking.append("Clear the CVSS threshold in Smart CVE selection to allow an escalation from High. "
                            "With a threshold, a later rise to 9.0 is not reported as a change.")
        try:
            if t:
                cfg["stable_consent"] = stable_alerts.grant(route, preview=True)
        except (Canceled, transport.Failure) as exc:
            blocking.append(str(exc))
    if needs and not reviewer:
        blocking.append("Assign an authorized reviewer for AI summaries.")
    if save:
        if blocking:
            raise Canceled(" ".join(blocking))
        try:
            token = signing.loads(request.POST.get("preview_token", ""), salt="automation.preview", max_age=900)
        except signing.BadSignature:
            raise Canceled("Preview the rule again before enabling it.") from None
        if automatic and request.POST.get("authorize_email") != "yes":
            raise Canceled("Confirm automatic email without per-message approval.")
        if stable_on and request.POST.get("authorize_stable") != "yes":
            raise Canceled("Confirm stable alerts to this recipient without per-message approval.")
        if follow and request.POST.get("authorize_followup") != "yes":
            raise Canceled("Confirm follow-up messages about official fixes.")
        if token != proof(route, old) or request.POST.get("authorize") != "yes":
            raise Canceled("The rule, recipient or permissions changed. Preview and confirm again.")
        if old:
            inactive(old.dispatch_set)
            jobs.control(old.dispatch_set, "cancel")
            old.decisions.filter(state__in=("waiting", "withheld") if stable_alerts.enabled(old) else ("waiting",)).update(state="superseded")
            route.pk, route.created_at, route.revision = old.pk, old.created_at, old.revision+1
        route.starts, route.active = now(), True
        route.save(force_update=bool(old))
        from dashboards.reporting.models import ReviewAssignment
        ReviewAssignment.objects.create(route=route, actor=user, revision=route.revision,
            reviewer=reviewer, backup=backup)
        from dashboards.governance.audit import log
        log(ctx["org"],user,"rules","save_auto",route,project=p,revision=route.revision,mode="smart",
            details=dict(reviewer=route.reviewer_id,backup=route.backup_id))
        messages.success(request, "Automation enabled for new events only.")
        return home(ctx["org"], "automation")
    end = now()
    counts, examples, patches = Counter(), [], None
    stable_counts, samples, held = Counter(), [], []
    for row, data, matched, action, reason in smart.rows(route, end-timedelta(days=days), end, preview=True):
        label = smart.ACTIONS.get(action, "Patch notice")
        if action == stable_alerts.ACTION:
            sample = dict(stable_alerts.rehearse(route, row, reason), cid=data["cve_id"], score=row.score)
            stable_counts["Would send" if sample["send"] else "Withheld"] += 1
            group = samples if sample["send"] else held
            if len(group) < (3 if sample["send"] else 10):
                group.append(sample)
            label = "Stable alert if the AI check matches" if sample["send"] else "Withheld"
            reason = sample["reason"]
        elif reason == stable_alerts.REPEAT:
            stable_counts["Already alerted"] += 1
        counts[label] += 1
        if len(examples) < 30:
            examples.append(dict(cid=data["cve_id"], score=row.score, reason=reason, label=label))
            if action == auto_email.ACTION and not (patches and patches["section"]["entries"]):
                # Show the block exactly as the email would. Prefer a CVE with publisher rows.
                found = briefing.section(data["cve_id"])
                if found and (found["entries"] or not patches):
                    patches = dict(cid=data["cve_id"], section=found)
    zone = ZoneInfo(route.timezone)
    ticks = []
    for label, weekly in [("Daily",False), ("Weekly",True)]:
        due = jobs.schedule(route, end, daily=not weekly, weekly=weekly)
        ticks.append((label, due.astimezone(zone).strftime("%a %d %b, %H:%M %Z"), due))
    if follow:
        ctx.update(auto_follow=t and rehearse(route, end, days), auto_follow_rule=dict(
            mode=followups.MODES[cfg["followup"]], severity=followups.SEVERITIES[cfg["followup_severity"]],
            releases=cfg["followup_releases"], cap=cfg["followup_cap"]))
    ctx.update(simulated=True, auto_days=days, auto_target=t, auto_project=p, auto_counts=counts.most_common(),
        auto_examples=examples, auto_patches=patches, auto_total=counts.total(), auto_due=ticks, blockers=blocking,
        existing=old, auto_reviewer=reviewer, auto_backup=backup, selection_summary=selection.describe(selection.rules_for(p)),
        token=None if blocking else signing.dumps(proof(route, old), salt="automation.preview"),
        auto_stable=stable_on and dict(counts=[(k, stable_counts[k]) for k in ("Would send", "Withheld", "Already alerted")],
            samples=samples, held=held, cap=cfg["stable_cap"], hours=cfg["stable_hours"], escalate=cfg["stable_escalate"]),
        auto_overlap=[o for o in overlap if stable_on or o["stable"]],
        auto_email=automatic, needs_ai=needs or automatic or stable_on, ai_enrolled=AIDraftRule.objects.filter(project=p, enabled=True,
            endpoint__organization=ctx["org"], endpoint__enabled=True).exists())
