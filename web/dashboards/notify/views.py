from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
from uuid import UUID

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core import signing
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.timezone import now
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods

from authorization.permissions import PROJECT_NOTIFICATIONS_VIEW
from authorization.policies import get_project_permissions
from dashboards.ai import analysis, contract
from dashboards.ai.jobs import Canceled, enqueue as generate, public_record
from dashboards.ai.models import AIRun, AIEndpoint
from dashboards.workspace import private
from dashboards.governance.audit import log as journal
from organizations.models import Membership, Organization
from projects.models import Automation, Notification
from users.models import User
from . import auto_email, automation_ui, followups, forms, jobs, matrix, providers
from .models import (Channel, MatrixRoom, Recipient, NoticeRoute, NoticeReview, Dispatch, Suppression, NoticePulse,
                     PROVIDERS, STATES)

CONFIGURE = ("save_channel", "check", "pause_channel", "resume_channel", "revoke", "save_recipient", "verify", "confirm",
             "enable", "pause", "check_room", "join_room", "approve_room", "client_test")
TABS = {"channels":"Channels", "routing":"Routing", "automation":"Automation", "review":"Review", "history":"History"}


def uid(value):
    try:
        return UUID(str(value))
    except ValueError:
        raise Http404


def home(org, tab, **params):
    return redirect(reverse("organization_notifications", args=[org.name]) + "?" + urlencode({"tab":tab, **params}))


@login_required
def center(request):
    if not request.current_organization:
        raise Http404
    return home(request.current_organization, "channels")


def status(c):
    if c.paused:
        return "Paused"
    if not c.checked:
        return "Untested"
    if now()-c.checked > timedelta(minutes=35):
        return "Stale"
    return "Available" if c.health == "healthy" else "Unavailable"


def health_rows(org):
    channels = list(Channel.objects.filter(organization=org).order_by("provider","name")) if org else []
    rows = []
    for kind, title in PROVIDERS.items():
        found = [c for c in channels if c.provider == kind]
        if not found:
            rows.append(dict(provider=kind, title=title, state="Not configured", level="unknown"))
        for c in found:
            state = status(c)
            rows.append(dict(provider=kind, title=title, alias=c.name, state=state, checked=c.checked, detail=c.detail,
                             success=c.success, ms=c.latency, enabled=c.recipients.filter(enabled=True).count(),
                             rooms=matrix.rooms(c) if kind == matrix.PROVIDER else None,
                             level={"Available":"healthy","Unavailable":"critical","Stale":"warning"}.get(state,"unknown")))
    pulse = NoticePulse.objects.filter(pk=1).first()
    used = any(c.provider == matrix.PROVIDER for c in channels)
    return dict(notification_rows=rows, matrix_used=used, matrix_worker=used and matrix.sender_online(), notification_worker=bool(pulse and now()-pulse.seen<timedelta(minutes=3)),
                notification_queued=Dispatch.objects.filter(channel__organization=org, state="queued").count(),
                notification_issues=Dispatch.objects.filter(channel__organization=org,
                    state__in=["failed","held","uncertain"]).count())


def revision(data, obj):
    if data.get("revision") != str(obj.revision):
        raise Canceled("Settings changed. Reload before continuing.")


def target_access(request, ctx, data):
    c = get_object_or_404(ctx["channels"].select_for_update(), pk=uid(data.get("channel")))
    if not jobs.administer(request.user, c):
        raise Http404
    revision(data,c)
    return c


def inactive(qs):
    if qs.filter(state="working").exists():
        raise Canceled("A delivery is running. Wait for its result before changing this setting.")


def backlog(qs, data):
    if qs.filter(state="held").exists():
        choice = data.get("backlog")
        if choice not in ("cancel","resume"):
            raise Canceled("Choose whether to cancel or recheck held deliveries.")
        jobs.control(qs,choice)


def configure(request, ctx, action):
    user, org, data = request.user, ctx["org"], request.POST
    if not ctx["admin"]:
        raise Http404
    if action == "save_channel":
        existing = data.get("channel")
        kind = data.get("provider")
        if kind not in PROVIDERS:
            raise Http404
        if kind == matrix.PROVIDER and matrix.configured():
            raise Canceled(matrix.configured())
        c = target_access(request, ctx, data) if existing else Channel(organization=org, provider=kind)
        if c.provider != kind or not jobs.administer(user, c):
            raise Http404
        inactive(c.dispatches)
        form = forms.ChannelForm(c, data)
        if not form.is_valid():
            if "ca" in form.errors:
                form.data = data.copy()
                form.data["ca"] = ""
            ctx.update(channel_form=form, editing=c, tab="channels")
            return
        c.name = form.cleaned_data["name"]
        c.config = form.config
        c.operator = user
        if form.secret or c.config.get("auth") == "relay":
            c.credential = providers.seal(c, form.secret)
        else:
            providers.unseal(c)
        if existing:
            c.revision += 1
            jobs.control(c.dispatches, "cancel")
            NoticeRoute.objects.filter(recipient__channel=c).update(active=False)
            c.recipients.update(enabled=False, verified=None, challenge="", canonical="", expires=None)
        c.paused, c.health, c.identity, c.detail = False, "untested", "", ""
        c.checked = c.success = c.next_check = c.latency = None
        c.save()
        if c.provider == matrix.PROVIDER:
            matrix.reset(c, session=bool(form.secret))
        journal(org,user,"channels",action,c,revision=c.revision,provider=c.provider,mode=c.config.get("auth"))
        messages.success(request, "Saved. Check the connection" + (" to see the session that Element must confirm."
                         if c.provider == matrix.PROVIDER else ", then verify each recipient."))
        return home(org, "channels", channel=c.pk)
    c = target_access(request, ctx, data)
    t = None
    if action == "check":
        jobs.check_job(c,user)
        messages.success(request, "Check queued. No message will be sent. Refresh for the result.")
    elif action in ("pause_channel","resume_channel","revoke"):
        inactive(c.dispatches)
        c.paused = action != "resume_channel"
        if action == "revoke":
            c.credential, c.identity, c.health, c.detail = "", "", "untested", ""
            c.revision += 1
            c.next_check = None
            NoticeRoute.objects.filter(recipient__channel=c).update(active=False)
            c.recipients.update(verified=None, enabled=False, canonical="", challenge="")
            jobs.control(c.dispatches, "cancel")
            if c.provider == matrix.PROVIDER:
                matrix.reset(c)
        elif c.paused:
            jobs.control(c.dispatches, "pause")
        else:
            if not c.credential:
                raise Canceled("Replace the revoked credential first.")
            backlog(c.dispatches, data)
        c.save()
    elif action == "save_recipient":
        t = get_object_or_404(c.recipients, pk=uid(data["target"])) if data.get("target") else None
        form = forms.RecipientForm(c,ctx["manageable"],data)
        if not form.is_valid():
            ctx.update(recipient_form=form, selected=c, editing_target=t, tab="channels")
            return
        if t:
            if data.get("target_revision") != str(t.revision):
                raise Canceled("Recipient changed. Reload the page.")
            inactive(t.dispatch_set)
            t.revision += 1
            jobs.control(t.dispatch_set, "cancel")
            t.routes.update(active=False)
        else:
            t = Recipient(channel=c)
        t.alias, t.address = form.cleaned_data["alias"], form.cleaned_data["address"]
        t.verified, t.enabled, t.canonical, t.challenge, t.expires = None, False, "", "", None
        t.save()
        t.projects.set(form.cleaned_data["projects"])
        if c.provider == matrix.PROVIDER:
            # Everything known about the room belongs to the previous address.
            MatrixRoom.objects.filter(recipient=t).delete()
            MatrixRoom.objects.create(recipient=t, quiet=form.cleaned_data["quiet"])
        messages.success(request,"Room saved. Check it next." if c.provider == matrix.PROVIDER else
                         "Recipient saved. Check the destination before requesting the code.")
    else:
        t = get_object_or_404(c.recipients.select_for_update(), pk=uid(data.get("target")))
        if data.get("target_revision") != str(t.revision):
            raise Canceled("Recipient changed. Reload the page.")
        if action == "verify":
            if data.get("confirm_target") != "yes":
                raise Canceled("Confirm the exact target before sending a code.")
            jobs.check_job(c,user,t)
            messages.success(request,"Verification message queued. Refresh after receiving the code.")
        elif action == "confirm":
            if jobs.confirm(t,data.get("code","").strip()[:12]):
                messages.success(request,"Recipient confirmed. Enable it when ready.")
            else:
                action = "rejected_code"
                messages.error(request,"Incorrect verification code.")
        elif action in ("enable","pause"):
            inactive(t.dispatch_set)
            if action == "enable":
                if not t.verified or jobs.suppressed(t) or status(c) != "Available":
                    raise Canceled("A current connection check and verified recipient are required.")
                if c.provider == matrix.PROVIDER:
                    matrix.ready(t)
                backlog(t.dispatch_set,data)
                t.enabled = True
            else:
                jobs.control(t.dispatch_set,"pause")
                t.enabled = False
            t.save()
        elif c.provider != matrix.PROVIDER:
            raise Http404
        elif action == "check_room":
            jobs.check_job(c, user, t, "room")
            messages.success(request, "Room check queued. Nothing is sent to the room. Refresh for the result.")
        elif action == "join_room":
            if data.get("confirm_join") != "yes":
                raise Canceled("Confirm that the sender may join exactly this room.")
            jobs.check_job(c, user, t, "join")
            messages.success(request, "The sender will accept this invitation only. Refresh for the result.")
        elif action == "approve_room":
            inactive(t.dispatch_set)
            matrix.approve(t, user, data)
            messages.success(request, "Audience approved. Send the verification code next." if not t.verified else
                             "Audience approved again. Enable the room when ready.")
        else:
            matrix.tested(t, user, data)
            messages.success(request, "Client result recorded.")
    journal(org,user,"channels",action,t or c,revision=(t or c).revision,provider=c.provider)
    return home(org, "channels", channel=c.pk)


def rule_form(ctx,*args,**kwargs):
    return forms.RouteForm(ctx["manageable"],ctx["usable"],ctx["reviewers"],*args,**kwargs)


def mutate(request, ctx):
    data,user,org = request.POST,request.user,ctx["org"]
    action = data.get("action")
    if action in CONFIGURE:
        return configure(request,ctx,action)
    if action in ("preview_auto", "preview_month", "save_auto"):
        return automation_ui.submit(request, ctx, action == "save_auto", 30 if action == "preview_month" else 7)
    if action == "save_rule":
        form = rule_form(ctx,data)
        if not form.is_valid():
            ctx.update(route_form=form, tab="routing")
            return
        values = form.cleaned_data.copy()
        p,t = values["project"],values["recipient"]
        if not t.projects.filter(pk=p.pk).exists() or jobs.suppressed(t,p):
            raise Canceled("The recipient is not authorized for this project.")
        if status(t.channel) != "Available":
            raise Canceled("Check the connection before routing.")
        policy = getattr(p,"selection_policy",None)
        if not policy or policy.mode not in ("selected","all") or not policy.enabled_since:
            raise Canceled("Enable Smart CVE selection for this project first.")
        if values["mode"] == "review":
            if not ctx["admin"] or not jobs.manage(values["reviewer"],p):
                raise Canceled("An organization administrator must assign a project manager to review.")
        else:
            values["reviewer"] = None
        values.pop("authorize")
        r = NoticeRoute.objects.filter(project=p,recipient=t,mode=values["mode"]).first()
        if data.get("route") and (not r or str(r.pk) != data.get("route")):
            raise Canceled("Create a new rule to change the project, recipient or mode.")
        if r:
            revision(data,r)
            inactive(r.dispatch_set)
            jobs.control(r.dispatch_set, "cancel")
            for k,v in values.items():
                setattr(r,k,v)
            r.revision += 1
        else:
            r = NoticeRoute(**values)
        r.starts,r.scanned,r.policy_revision,r.owner,r.active = now(),None,policy.revision,user,True
        r.save()
        journal(org,user,"rules",action,r,project=p,revision=r.revision,mode=r.mode,details=dict(reviewer=r.reviewer_id))
        messages.success(request,"Route enabled. Automatic alerts start with new events only.")
        return home(org,"routing")
    if action in ("retry","resolve","cancel"):
        job = get_object_or_404(ctx["history"].select_for_update(of=("self",)),pk=uid(data.get("job")))
        if not job.route or not jobs.manage(user,job.route.project):
            raise Http404
        if job.kind == "scan":
            raise Canceled("Resume the rule to scan again.")
        if action == "resolve" and job.state == "uncertain" and ctx["admin"]:
            if data.get("outcome") == "received":
                jobs.ledger(job,"accepted",followups.RECEIPT)
            elif data.get("outcome") == "not_received":
                jobs.ledger(job,"failed","Non-delivery confirmed by administrator.")
            else:
                raise Canceled("Confirm the provider outcome before retrying.")
        elif action == "cancel" and job.state in jobs.PENDING:
            jobs.ledger(job,"canceled","Canceled by project manager.")
        elif action == "retry" and job.state == "failed":
            jobs.inspect(job)
            job.due = jobs.schedule(job.route,now())
            jobs.ledger(job,"queued","Single destination retry requested.")
        else:
            raise Canceled("This delivery cannot be retried.")
        journal(org,user,"delivery",action,job,project=job.route.project_id,mode=job.state)
        return home(org,"history")
    r = get_object_or_404(ctx["routes"].select_for_update(of=("self",)),pk=uid(data.get("route")))
    if not jobs.manage(user, r.project):
        raise Http404
    if action in ("pause_rule","resume_rule"):
        if r.mode == "smart" and not ctx["admin"]:
            raise Http404
        revision(data,r)
        inactive(r.dispatch_set)
        r.active = action=="resume_rule"
        if r.active:
            jobs.eligible(r,jobs.assignee(r))
            backlog(r.dispatch_set,data)
        else:
            jobs.control(r.dispatch_set,"pause")
        r.save()
        journal(org,user,"rules",action,r,revision=r.revision,project=r.project_id,mode=r.mode)
        return home(org,"automation" if r.mode == "smart" else "routing")
    if action not in ("approve","reject","edit","regenerate"):
        raise Http404
    run = get_object_or_404(AIRun.objects.filter(endpoint__organization=org,project=r.project),pk=uid(data.get("run")))
    if action=="regenerate":
        jobs.review_data(r,run,user)
        ep = AIEndpoint.objects.select_for_update().get(organization=org)
        if not jobs.administer(user, r.recipient.channel) or not user.is_staff or not user.is_superuser:
            raise Http404
        p,record = public_record(user,ep,r.project_id,run.cve_id)
        generate(ep,user,"preview",p,record,regenerate=True)
        journal(org,user,"review",action,run,project=p)
        return redirect(reverse("ai_manager")+"?tab=activity")
    jobs.review(r,run,user,action,data)
    journal(org,user,"review",action,run,project=r.project_id,revision=r.revision)
    messages.success(request,{"edit":"Revision saved. Review it before approval.","reject":"Draft rejected.",
                              "approve":"Approved and queued for this destination."}[action])
    return home(org,"history" if action=="approve" else "review")

def reviews(ctx, user, params):
    queue = []
    assigned = ctx["routes"].filter(Q(reviewer=user) | Q(backup=user), mode__in=("review","smart"), active=True)
    if params.get("route"):
        assigned = assigned.filter(pk=uid(params["route"]))
    for r in assigned:
        runs = AIRun.objects.filter(endpoint__organization=ctx["org"], project=r.project, kind="preview",
                                    state="ok").order_by("-created_at")
        if r.mode == "smart":
            from django.db.models import Exists, OuterRef
            runs = runs.filter(Exists(r.decisions.exclude(action=auto_email.ACTION).filter(state="waiting", revision=r.revision,
                cve_id=OuterRef("cve_id"), evidence=OuterRef("evidence_hash"), event__gte=r.starts)))
        if params.get("run"):
            runs = runs.filter(pk=uid(params["run"]))
        for run in runs[:25]:
            if not jobs.manage(user,r.project):
                continue
            last = NoticeReview.objects.filter(route=r,run=run).order_by("-version").first()
            item = dict(run=run,route=r,last=last)
            queue.append(item)
            if params.get("run") and params.get("route"):
                source = jobs.review_data(r,run,user)
                draft = last.content if last else run.draft
                checked = contract.validate(contract.dump(draft),source)
                ctx.update(analysis.context(jobs.present(r, source, checked), checked))
                ctx.update(detail=item, draft=checked, proof=jobs.proof(r,run,draft),
                           fields=[(k,draft[k]) for k in (*contract.FIELDS, "analysis_fa") if k in draft])
    ctx["queue"] = queue


@sensitive_post_parameters("token","password","code","ca","access","refresh")
@private
def notifications(request, ctx, org_name):
    user, org, params = request.user, ctx["org"], request.GET
    tab = params.get("tab","channels")
    if org.name != org_name or tab not in TABS or not user.is_active:
        raise Http404
    projects = ctx["projects"].filter(active=True).distinct()
    granted = [p for p in projects if PROJECT_NOTIFICATIONS_VIEW in get_project_permissions(user, org, p)]
    visible = projects.filter(pk__in=[p.pk for p in granted])
    managed = projects.filter(pk__in=[p.pk for p in granted if jobs.manage(user,p)])
    if not ctx["admin"] and not granted:
        raise Http404
    connections = Channel.objects.filter(organization=org).order_by("provider","name")
    allowed = Recipient.objects.filter(channel__organization=org,verified__isnull=False,enabled=True,
        channel__paused=False, projects__in=managed).select_related("channel").distinct()
    reviewers = User.objects.filter(is_active=True, pk__in=Membership.objects.filter(
        organization=org,date_joined__isnull=False).values_list("user_id",flat=True))
    if not ctx["admin"]:
        reviewers = reviewers.none()
    routes = NoticeRoute.objects.filter(project__in=visible,recipient__channel__organization=org).select_related(
        "recipient__channel","project","reviewer")
    history = Dispatch.objects.filter(channel__organization=org).filter(
        Q(route__project__in=visible) | Q(route__isnull=True,channel__in=connections if ctx["admin"] else connections.none())
    ).select_related("channel","route__project","recipient","review","decision","followup")
    ctx.update(tab=tab,tabs=TABS,providers=PROVIDERS,states=STATES,channels=connections,usable=allowed,
               visible=visible,manageable=managed,reviewers=reviewers,routes=routes,history=history,
               site_admin=ctx["admin"] and user.is_staff and user.is_superuser)
    if request.method=="POST":
        try:
            with transaction.atomic():
                if request.POST.get("action") != "preview_auto":
                    Organization.objects.select_for_update().get(pk=org.pk)
                response = mutate(request,ctx)
                if response:
                    return response
        except (Canceled,providers.Problem,contract.InvalidOutput) as err:
            ctx["error"] = str(err)
        except IntegrityError:
            ctx["error"] = "That name or route already exists."
    try:
        if params.get("project"):
            project = get_object_or_404(visible,pk=uid(params["project"]))
            ctx.update(chosen=project,routes=routes.filter(project=project))
            history=history.filter(route__project=project)
        if ctx["tab"]=="channels":
            ctx.update(health_rows(org), matrix_clients=matrix.CLIENTS, matrix_alerts=matrix.ALERTS)
            if ctx["admin"]:
                for c in connections:
                    c.manage = jobs.administer(user,c)
                    c.status_label = status(c)
                    c.last = c.dispatches.order_by("-created_at").first()
                    c.session = getattr(c, "sender", None) if c.provider == matrix.PROVIDER else None
                if "channel_form" not in ctx and params.get("add"):
                    kind = params["add"]
                    c = Channel(provider=kind,organization=org)
                    if kind not in PROVIDERS or not jobs.administer(user,c):
                        raise Http404
                    if kind == matrix.PROVIDER and matrix.configured():
                        raise Canceled(matrix.configured())
                    form = forms.ChannelForm(c)
                    if kind=="smtp" and params.get("relay")=="1":
                        form.initial.update(auth="relay",port=25,security="starttls")
                    ctx.update(editing=c,channel_form=form)
                elif params.get("channel"):
                    c = get_object_or_404(connections,pk=uid(params["channel"]))
                    if not jobs.administer(user,c):
                        raise Http404
                    if params.get("edit") and "channel_form" not in ctx:
                        ctx.update(editing=c,channel_form=forms.ChannelForm(c))
                    if "recipient_form" not in ctx:
                        t = get_object_or_404(c.recipients,pk=uid(params["target"])) if params.get("target") else None
                        initial = {"address":t.address,"alias":t.alias,"projects":t.projects.all()} if t else {}
                        if t and hasattr(t, "room"):
                            initial["quiet"] = t.room.quiet
                        ctx.update(selected=c,editing_target=t,recipient_form=forms.RecipientForm(c,managed,initial=initial))
                if ctx.get("selected"):
                    ctx["selected"].status_label=status(ctx["selected"])
                    ctx["targets"]=ctx["selected"].recipients.all()
                    for t in ctx["targets"]:
                        t.blocked=jobs.suppressed(t)
                        t.last=t.dispatch_set.order_by("-created_at").first()
                        if ctx["selected"].provider == matrix.PROVIDER:
                            t.about = matrix.overview(t)
                try:
                    providers.key()
                except providers.Problem as err:
                    ctx["error"]=str(err)
        elif ctx["tab"]=="automation":
            automation_ui.page(ctx, params)
        elif ctx["tab"]=="routing":
            routes = ctx["routes"] = ctx["routes"].exclude(mode="smart")
            initial={"project":ctx.get("chosen")}
            if params.get("edit"):
                r=get_object_or_404(routes.filter(project__in=managed),pk=uid(params["edit"]))
                ctx["editing_rule"]=r
                initial={k:getattr(r,k) for k in forms.RouteForm.base_fields if k!="authorize"}
            ctx.setdefault("route_form",rule_form(ctx,initial=initial))
            ctx["legacy"]=Notification.objects.filter(project__in=visible,is_enabled=True).exists() or Automation.objects.filter(project__in=visible).exists()
        elif ctx["tab"]=="review":
            reviews(ctx,user,params)
        else:
            if params.get("state") in STATES:
                history=history.filter(state=params["state"])
            if params.get("alias"):
                history=history.filter(recipient__alias__icontains=params["alias"][:64])
            if params.get("cve"):
                history=history.filter(cve_id=params["cve"][:20].upper())
            if params.get("day"):
                try:
                    day=datetime.strptime(params["day"],"%Y-%m-%d").replace(tzinfo=timezone.utc)
                    history=history.filter(created_at__gte=day,created_at__lt=day+timedelta(days=1))
                except (ValueError,OverflowError):
                    ctx["error"]="Enter a valid calendar date."
            ctx["deliveries"]=history.order_by("-created_at").prefetch_related("history")[:100]
    except (Canceled,contract.InvalidOutput) as err:
        ctx["error"]=str(err)
    return render(request,"operations/notifications.html",ctx)


@never_cache
@require_http_methods(["GET","POST"])
def stop(request,token):
    try:
        pk,rev=signing.loads(token,salt="notification-stop")
    except signing.BadSignature:
        raise Http404
    with transaction.atomic():
        t=get_object_or_404(Recipient.objects.select_for_update(),pk=uid(pk),revision=rev,channel__provider="smtp")
        if request.method=="POST":
            Suppression.objects.get_or_create(organization=t.channel.organization,fingerprint=jobs.fingerprint(t))
            t.enabled=False
            t.save()
            jobs.control(t.dispatch_set,"cancel")
            journal(t.channel.organization,None,"channels","unsubscribe",t,provider="smtp")
    return render(request,"operations/notification_stop.html",{"done":request.method=="POST"})
