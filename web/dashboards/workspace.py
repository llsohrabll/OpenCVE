"""Organization selection comes from validated membership middleware on every request."""
import csv
from datetime import date, timedelta
from functools import wraps
from statistics import median

from django.contrib.auth.decorators import login_required
from django.core import signing
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Q, Count, F
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.timezone import now
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from authorization.permissions import PROJECT_TRACKER_ASSIGN, PROJECT_TRACKER_COMMENT, PROJECT_TRACKER_UPDATE_STATUS
from authorization.policies import get_active_membership, is_org_admin_or_owner, get_project_permissions
from authorization.querysets import accessible_projects
from cves.constants import PRODUCT_SEPARATOR as SEP
from cves.models import Cve
from dashboards import inventory
from dashboards.selection import SelectionLimit
from dashboards.ecosystems import ECOSYSTEMS
from dashboards.evidence import RESULTS
from dashboards.operations import Asset, Finding, ImportBatch, Policy, RuleSet
from dashboards.triage import CLOSED, PRIORITIES, deadline, log
from projects.models import CveComment, CveTracker
from projects.services.subscriptions import cve_matches_project_subscriptions

STATUSES=dict(CveTracker.STATUS_CHOICES)
EDIT={PROJECT_TRACKER_ASSIGN,PROJECT_TRACKER_UPDATE_STATUS,PROJECT_TRACKER_COMMENT}


def private(view):
    @never_cache
    @login_required
    @require_http_methods(["GET","HEAD","POST"])
    @wraps(view)
    def inner(request,*args,**kwargs):
        org=request.current_organization
        if not org and view.__name__=="attention":
            return redirect("home")
        membership=get_active_membership(request.user,org)
        if not membership:
            raise Http404
        if request.method=="POST" and request.POST.get("org")!=str(org.pk):
            return HttpResponse("Organization changed. Reload before saving.",status=409)
        projects=accessible_projects(request.user,org).filter(active=True)
        try:
            return view(request,dict(org=org,admin=is_org_admin_or_owner(membership),projects=projects,
                                     today=now().date()),*args,**kwargs)
        except SelectionLimit:
            return HttpResponse("Preview too large. Choose a shorter period or a smaller project.", status=422)
    return inner


def scoped(ctx):
    return Asset.objects.filter(organization=ctx["org"],active=True,project__in=ctx["projects"])


def download(rows,filename):
    response=HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"]=f'attachment; filename="{filename}.csv"'
    writer=csv.writer(response)
    for row in rows:
        writer.writerow([("'"+v if v.lstrip().startswith(("=","+","-","@")) else v) for v in map(str,row)])
    return response


@private
def assets(request,ctx,batch_id=None):
    from dashboards.governance.audit import log as journal
    org=ctx["org"]
    if batch_id or request.method=="POST" or request.GET.get("template"):
        if not ctx["admin"]:
            raise Http404
    if request.GET.get("template"):
        return download([inventory.FIELDS,["WEB-01","php","php","8.2.3","Production","internet-facing",
                         "Web team","Linux","","","high","","upsert"]],"inventory")
    batch=None
    if batch_id:
        batch=get_object_or_404(ImportBatch,organization=org,project__in=ctx["projects"],pk=batch_id)
        if request.GET.get("errors"):
            journal(org,request.user,"exports","errors",batch,project=batch.project_id)
            return download([["Record","Asset ID","Problem"],*batch.errors],"inventory-errors")
    if request.method=="POST":
        try:
            if not batch:
                project=next((x for x in ctx["projects"] if str(x.pk)==request.POST.get("project")),None)
                if not project:
                    raise Http404
                preview=inventory.preview(org,project,request.user,request.FILES.get("file"),request.POST)
                return redirect("asset_batch",batch_id=preview.pk)
            action=request.POST.get("action")
            if action not in ("apply","undo"):
                raise Http404
            with transaction.atomic():
                inventory.apply_batch(org,batch,request.user,undo=action=="undo")
                journal(org,request.user,"inventory",action,batch,project=batch.project_id)
            return redirect("asset_batch",batch_id=batch.pk)
        except ValueError as exc:
            ctx["error"]=str(exc)
    if ctx["admin"]:
        ctx["batches"]=ImportBatch.objects.filter(organization=org,project__in=ctx["projects"]).select_related(
            "actor","project").order_by("-created_at")[:12]
    items=scoped(ctx).select_related("project").annotate(
        matches=Count("findings",filter=Q(findings__active=True))).order_by("code")
    ctx.update(batch=batch,items=Paginator(items,30).get_page(request.GET.get("page")))
    return render(request,"operations/assets.html",ctx)


def findings(ctx):
    return Finding.objects.filter(asset__in=scoped(ctx),active=True)


def elapsed(qs,field):
    # Median across all accessible records, without returning individual identifiers to the browser.
    hours=[max(0,(end-start).total_seconds()/3600) for start,end in qs.filter(
        **{field+"__isnull":False}).values_list("created_at",field).iterator()]
    return f"{median(hours):.1f} h" if hours else "—"


@private
def attention(request,ctx):
    org=ctx["org"]
    policy=Policy.objects.filter(organization=org).first() or Policy(organization=org)
    if request.method=="POST":
        if not ctx["admin"]:
            raise Http404
        try:
            values=[int(request.POST[k]) for k in ("urgent","high","routine")]
            if not 1<=values[0]<=values[1]<=values[2]<=365:
                raise ValueError
            Policy.objects.update_or_create(organization=org,defaults=dict(zip(("urgent","high","routine"),values)))
            return redirect("attention")
        except (ValueError,KeyError):
            ctx["error"]="Enter increasing deadlines from 1 to 365 days."
    qs=findings(ctx)
    asset=request.GET.get("asset","")
    if asset:
        target=get_object_or_404(scoped(ctx),code=asset)
        qs=qs.filter(asset=target)
        ctx["target"]=target
    result=request.GET.get("result","")
    if result in RESULTS:
        qs=qs.filter(Q(decision=result)|Q(decision="",evidence__result=result))
    opened=qs.exclude(status__in=CLOSED).exclude(Q(decision="unaffected")|Q(decision="",evidence__result="unaffected"))
    overdue=opened.filter(due__lt=ctx["today"])
    # Each recipient sees one digest per authorized project. No additional recipients
    # are inferred from subscriptions or from free-text service owner names.
    personal=opened.filter(owner=request.user)
    if ctx["admin"]:
        personal=opened.filter(Q(owner=request.user)|Q(owner=None))
    alerts=personal.filter(Q(escalated__isnull=False)|Q(priority=1)|Q(due__lt=ctx["today"]))
    exceptions=qs.filter(status="risk_accepted",review_on__lte=ctx["today"]+timedelta(days=7))
    if not ctx["admin"]:
        exceptions=exceptions.filter(owner=request.user)
    digest=qs.filter(Q(pk__in=alerts)|Q(pk__in=exceptions))
    ctx["digests"]=list(digest.values("asset__project__name").annotate(
        n=Count("pk"),urgent=Count("pk",filter=Q(priority=1)),
        exceptions=Count("pk",filter=Q(status="risk_accepted"))).order_by("asset__project__name"))
    queues={"open":("Needs attention",opened),"unassigned":("Unassigned",opened.filter(owner=None)),
            "mine":("Assigned to me",opened.filter(owner=request.user)),
            "alerts":("My alerts",digest),
            "overdue":("Overdue",overdue),"accepted":("Exceptions",qs.filter(status="risk_accepted")),
            "closed":("Resolved",qs.filter(status__in=("resolved","not_applicable"))),"all":("All matches",qs)}
    tab=request.GET.get("tab","all" if asset or result else "open")
    if tab not in queues:
        raise Http404
    ctx["queues"]=[(key,label,query.count()) for key,(label,query) in queues.items()]
    listing=queues[tab][1].select_related("asset","asset__project","cve","owner").defer(
        "cve__description","cve__vendors","cve__metrics","cve__weaknesses").order_by(
            F("escalated").desc(nulls_last=True),F("review_on").asc(nulls_last=True),"priority","due","pk")
    page=Paginator(listing,25).get_page(request.GET.get("page"))
    for f in page:
        f.grade=PRIORITIES[f.priority]
        f.state=STATUSES[f.status]
        f.confidence=RESULTS[f.certainty]
    ctx.update(tab=tab,items=page,policy=policy,results=RESULTS,result=result,
               assignment=elapsed(qs,"assigned"),resolution=elapsed(qs.filter(status="resolved"),"resolved"),
               has_assets=scoped(ctx).exists())
    return render(request,"operations/attention.html",ctx)


def parse_date(value):
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ValueError("Enter a valid date.") from None


def update(request,ctx,f,owners):
    post=request.POST
    if post.get("comment")=="yes" or post.get("sync")=="yes":
        if not cve_matches_project_subscriptions(f.asset.project, f.cve):
            raise ValueError("This CVE is outside the project subscriptions. Save the asset review without sharing it.")
    if f.updated_at.isoformat()!=post.get("revision"):
        raise ValueError("Someone updated this review. Check the latest details and try again.")
    text=post.get("note","").strip()
    if not text or len(text)>3000:
        raise ValueError("Include evidence or a review note, up to 3,000 characters.")
    owner=next((u for u in owners if str(u.pk)==post.get("owner")),None)
    if not owner:
        raise ValueError("Select an active project analyst.")
    action=post.get("action")
    status=post.get("status")
    decision=post.get("decision","")
    policy=Policy.objects.filter(organization=ctx["org"]).first() or Policy()
    if action=="reopen" and f.status in CLOSED:
        decision=f.decision
        status="pending_review"
        due=deadline(policy,f.priority)
        if f.decision=="unaffected" or f.certainty=="unaffected":
            decision="review"
    elif action=="update" and f.status not in CLOSED and status in STATUSES:
        due=parse_date(post.get("due",""))
    else:
        raise ValueError("Reopen closed work before changing its status.")
    if decision and decision not in RESULTS:
        raise Http404
    review=parse_date(post.get("review","")) if status=="risk_accepted" else None
    if review and review<=ctx["today"]:
        raise ValueError("Set a future review date for this exception.")
    if decision!=f.decision:
        f.decision=decision
        f.reviewer=request.user.get_username()
        f.reviewed=now()
    if status=="not_applicable" and f.certainty!="unaffected":
        raise ValueError("Choose Unaffected and supply evidence for a not applicable decision.")
    if f.certainty=="unaffected" and status not in ("not_applicable","resolved"):
        raise ValueError("Close as not applicable or change the version assessment.")
    f.owner=owner
    f.assigned=f.assigned or now()
    f.status=status
    if f.due!=due or status in CLOSED or action=="reopen":
        f.escalated=None
    f.due=due
    f.review_on=review
    f.resolved=now() if status in ("resolved","not_applicable") else None
    f.save()
    log(f,request.user.get_username(),"Reopened" if action=="reopen" else STATUSES[status],
        owner.get_username()+" · "+text)
    if post.get("comment")=="yes":
        CveComment.objects.create(project=f.asset.project,cve=f.cve,author=request.user,body=f.asset.code+" · "+text)
    if post.get("sync")=="yes":
        if Finding.objects.filter(asset__project=f.asset.project,cve=f.cve,active=True).exclude(pk=f.pk).exists():
            raise ValueError("Multiple assets use this project tracker. Save without syncing.")
        CveTracker.update_tracker(f.asset.project,f.cve,assignee=owner,status=status)


@private
def review(request,ctx,pk):
    f=get_object_or_404(findings(ctx).select_related("cve","asset","asset__project","owner"),pk=pk)
    p=f.asset.project
    can_edit=EDIT<=get_project_permissions(request.user,ctx["org"],p)
    owners=[u for u in ctx["org"].get_members().filter(is_active=True)
            if EDIT<=get_project_permissions(u,ctx["org"],p)] if can_edit else []
    if request.method=="POST":
        if not can_edit:
            raise Http404
        try:
            with transaction.atomic():
                Asset.objects.select_for_update().get(pk=f.asset_id)
                current=get_object_or_404(findings(ctx).select_for_update(),pk=f.pk)
                from dashboards.governance.audit import log as journal
                update(request,ctx,current,owners)
                journal(ctx["org"],request.user,"inventory","triage",current,project=current.asset.project_id)
            return redirect("asset_review",pk=f.pk)
        except ValueError as exc:
            ctx["error"]=str(exc)
    vendor=f.asset.data["vendor"]
    key=vendor+SEP+f.asset.data["product"]
    related=[x for x in ctx["projects"] if x.pk!=p.pk and
             (vendor in x.subscriptions.get("vendors",[]) or key in x.subscriptions.get("products",[]))]
    events=f.events.order_by("-created_at")
    in_scope=cve_matches_project_subscriptions(p, f.cve)
    ctx.update(f=f,owners=owners,editable=can_edit,closed=f.status in CLOSED,in_scope=in_scope,
               grade=PRIORITIES[f.priority],confidence=RESULTS[f.certainty],state=STATUSES[f.status],
               related=related,results=RESULTS,statuses=CveTracker.STATUS_CHOICES,
               comments=CveComment.objects.filter(project=p,cve=f.cve).select_related("author").order_by("-created_at")[:20] if in_scope else [],
               tracker=CveTracker.objects.filter(project=p,cve=f.cve).first() if in_scope else None,
               items=Paginator(events,20).get_page(request.GET.get("page")))
    return render(request,"operations/review.html",ctx)


@never_cache
@login_required
@require_http_methods(["GET","HEAD","POST"])
def classification(request):
    if not (request.user.is_active and request.user.is_staff and request.user.is_superuser):
        raise Http404
    current=RuleSet.objects.filter(name="public").first()
    rules=current.enabled if current else []
    ctx=dict(groups=ECOSYSTEMS,rules=rules)
    if request.method=="POST":
        if request.POST.get("token"):
            try:
                payload=signing.loads(request.POST["token"],salt="rule-preview",max_age=600)
                if payload["actor"]!=str(request.user.pk):
                    raise Http404
                with transaction.atomic():
                    obj,_=RuleSet.objects.select_for_update().get_or_create(name="public")
                    if obj.enabled!=payload["old"]:
                        raise signing.BadSignature()
                    obj.enabled=payload["new"]
                    obj.editor=request.user.get_username()
                    obj.save()
                return redirect("classification")
            except signing.BadSignature:
                ctx["error"]="Preview expired or rules changed. Preview again."
        else:
            v,p=[inventory.normalize(request.POST.get(k,"")) for k in ("vendor","product")]
            group=request.POST.get("group")
            rule=[v,p,group]
            if not v or not p or max(len(v),len(p))>160 or "$" in v+p or group not in ECOSYSTEMS:
                ctx["error"]="Enter exact vendor and product identifiers."
            else:
                removing=rule in rules
                proposed=[r for r in rules if r!=rule] if removing else rules+[rule]
                products=Cve.objects.filter(vendors__has_key=v+SEP+p).order_by("-created_at")
                if len(proposed)>50 or (not removing and not products.exists()):
                    ctx["error"]="Check the catalog identifiers and the limit of 50 custom rules."
                else:
                    token=signing.dumps(dict(actor=str(request.user.pk),old=rules,new=proposed),salt="rule-preview",compress=True)
                    ctx.update(token=token,rule=rule,removing=removing,count=products.count(),examples=products[:8])
    return render(request,"operations/classification.html",ctx)
