"""An organization-scoped extension of the existing Django audit journal."""
import csv
from datetime import datetime, timedelta, timezone
from uuid import UUID

from auditlog.models import LogEntry
from django.contrib import messages
from django.contrib.contenttypes.models import ContentType
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Q
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.utils.timezone import now

from authorization.permissions import ORG_AUDIT_LOGS_VIEW
from authorization.policies import get_active_membership, get_org_permissions
from dashboards.workspace import private
from organizations.auditlog import (
    build_audit_log_queryset, extend_audit_log_pks_with_deleted, get_organization_audit_log_pks,
)
from organizations.models import Organization

MARK = "operations-v1"
DAYS = (30, 90, 180, 365, 730)
GROUPS = {
    "selection": "Selection", "ai": "AI Manager", "channels": "Channels",
    "rules": "Routing", "review": "Review", "delivery": "Delivery", "exports": "Exports",
    "inventory": "Inventory", "access": "Access", "recovery": "Recovery",
    "audit": "Audit policy", "other": "Organization",
}
# All labels come from code. Never serialize POST, model dictionaries, URLs or provider errors.
EVENTS = {
    "selection": {"save": "Selection policy saved"},
    "ai": {"save":"AI destination updated","prompt":"Prompt version saved","recommended":"Default prompt restored",
        "rollback":"Prompt version restored","start_drafts":"Project enrolled","stop_drafts":"Enrollment paused",
        "enable":"Private generation enabled","pause":"Private generation paused","revoke":"Credential revoked",
        "discard":"Replacement discarded","sample":"Synthetic sample requested","check":"Connection check requested",
        "preview":"Private preview requested","price":"Model price added",
        "profile_approve":"Stable wording approved","profile_reject":"Stable wording rejected",
        "profile_check":"Model check requested","profile_cancel":"Model check canceled","profile_dismiss":"Model check rejected",
        "profile_switch":"Model changed after check","profile_on":"Stable profile activated","profile_off":"Stable profile paused"},
    "channels": {"save_channel":"Connection saved","check":"Connection check requested",
        "pause_channel":"Connection paused","resume_channel":"Connection resumed","revoke":"Connection revoked",
        "save_recipient":"Recipient saved","verify":"Verification message requested","confirm":"Recipient verified",
        "rejected_code":"Verification failed","enable":"Recipient enabled","pause":"Recipient paused",
        "unsubscribe":"Recipient unsubscribed","check_room":"Room check requested",
        "join_room":"Room invitation accepted","approve_room":"Room audience approved",
        "client_test":"Client result recorded"},
    "rules": {"save_rule":"Route saved","save_auto":"Automation revision saved","resume_rule":"Route resumed",
        "pause_rule":"Route paused"},
    "review": {"approve":"Draft approved","reject":"Draft rejected","edit":"Draft edited","regenerate":"Regeneration requested"},
    "delivery": {"retry":"Manual retry queued","resolve":"Receipt reconciled","cancel":"Delivery canceled",
        "automatic_retry":"Provider retry scheduled","uncertain":"Receipt uncertain","failed":"Submission failed",
        "held":"Delivery held for room review"},
    "exports": {"xlsx":"Analytics workbook exported","pdf":"Management PDF exported",
        "audit":"Audit journal exported","errors":"Inventory errors exported","findings":"Findings exported"},
    "inventory": {"apply":"Inventory import applied","undo":"Inventory import undone","triage":"Finding reviewed"},
    "audit": {"retention":"Retention policy changed","pruned":"Expired records removed"},
    "recovery": {"requested":"Job requested","running":"Job started","success":"Job completed",
        "failed":"Job failed","expired":"Request expired","cancel":"Job canceled","goals":"Recovery targets updated"},
}


def allowed(user, org):
    return bool(user and user.is_active and ORG_AUDIT_LOGS_VIEW in get_org_permissions(
        get_active_membership(user,org)))


def log(org, user, group, code, target=None, *, revision=None, project=None, count=None,
        provider=None, mode=None, details=None, source=None, stage=None):
    """Only trusted typed fields and IDs. No arbitrary text fields."""
    label = EVENTS[group][code]
    meta = dict(journal=MARK, category=group, code=code)
    if user:
        meta["actor_ref"]=str(user.pk)
    if source:
        meta["source"]=str(UUID(str(source)))
    if stage in ("preflight","space","configuration","database","feeds","integrity","restore","validation","complete"):
        meta["stage"]=stage
    if target:
        meta["target"] = str(UUID(str(getattr(target,"pk",target))))
    if project:
        meta["project"] = str(UUID(str(getattr(project,"pk",project))))
    for key, value in (("revision",revision),("count",count)):
        if value is not None:
            meta[key]=int(value)
    if provider in ("telegram","bale","smtp","element"):
        meta["provider"]=provider
    if mode in ("all","off","preview","selected","relay","password","smart","review","daily","instant",
                "weekly","accepted","failed","queued","canceled","24h","7d","30d","week","core","full","verify"):
        meta["mode"]=mode
    if details:
        for field in ("minutes","hours","seconds","size","retention","previous","projects","alerts","reviewer","backup","interval"):
            if details.get(field) is not None:
                meta[field]=str(UUID(str(details[field]))) if field in ("reviewer","backup") else int(details[field])
    return LogEntry.objects.create(
        content_type=ContentType.objects.get_for_model(Organization),
        object_pk=str(org.pk),object_repr="Operations",actor=user,
        action=LogEntry.Action.ACCESS if group=="exports" else LogEntry.Action.UPDATE,
        changes={"operation":[None,label]},additional_data=meta)


def journal(org=None):
    qs = LogEntry.objects.filter(content_type=ContentType.objects.get_for_model(Organization),
                                 additional_data__journal=MARK)
    if org:
        qs = qs.filter(object_pk=str(org.pk))
    return qs.order_by("-timestamp","-id")


def retention(org):
    last = journal(org).filter(additional_data__category="audit", additional_data__code="retention").first()
    return last.additional_data["retention"] if last else 365


@transaction.atomic
def prune(org):
    # Older application logs have their own policy. Keep the current policy and recovery targets.
    org = Organization.objects.select_for_update().get(pk=org.pk)
    qs = journal(org)
    days = retention(org)
    pinned = [qs.filter(additional_data__code=code).values_list("pk",flat=True).first()
              for code in ("retention","goals")]
    expired = qs.filter(timestamp__lt=now()-timedelta(days=days)).exclude(pk__in=[i for i in pinned if i])
    ids = list(expired.values_list("pk",flat=True)[:5000])
    if ids:
        qs.filter(pk__in=ids).delete()
        log(org,None,"audit","pruned",count=len(ids))
    return len(ids)


def clean_row(entry):
    meta = entry.additional_data or {}
    fields = []
    if meta.get("journal")==MARK:
        category = meta["category"]
        label = EVENTS[category][meta["code"]]
        ref = meta.get("target","")
        for key in ("provider","mode","revision","project","count","previous","retention","hours","minutes",
                    "seconds","size","reviewer","backup","projects","alerts","interval","stage","source"):
            if key in meta:
                fields.append(f"{key.title()} {meta[key]}")
    else:
        model = entry.content_type.model
        category = "access" if model in ("membership","projectmembership","organizationapitoken") else "other"
        name = entry.content_type.name
        label = f"{name.capitalize()} · {entry.get_action_display()}"
        ref = entry.object_pk
        changes = entry.changes_dict
        if isinstance(changes,dict):
            keys = sorted(set(changes) & {"name","role","permissions","active","date_joined","is_enabled",
                                          "subscriptions","project","organization","user","status","priority"})
            fields.extend(keys)
            value = changes.get("role")
            if isinstance(value,list) and len(value)==2 and all(str(v) in
                    ("None","owner","admin","member","manager","viewer","editor","reader") for v in value):
                fields.append(" → ".join(map(str,value)))
    actor = entry.actor.get_username() if entry.actor_id else ("Removed user" if meta.get("actor_ref") else "System / external")
    return dict(pk=entry.pk,ts=entry.timestamp,category=GROUPS[category],label=label,actor=actor,
                actor_id=entry.actor_id or meta.get("actor_ref"),ref=ref,summary=" · ".join(fields))


def report_queryset(org):
    ids = get_organization_audit_log_pks(org)
    return build_audit_log_queryset(extend_audit_log_pks_with_deleted(org,ids)).select_related(
        "content_type","actor").defer("serialized_data","changes_text").order_by("-timestamp","-pk")


def csv_value(v):
    text = " ".join(str(v or "").split())
    return "'"+text if text.startswith(("=","+","-","@")) else text


@private
def audit_page(request,ctx):
    org, user, params = ctx["org"],request.user,request.GET
    if not allowed(user,org) or params.get("org",str(org.pk))!=str(org.pk):
        raise Http404
    if request.method=="POST":
        if not ctx["admin"] or request.POST.get("confirm")!="yes":
            raise Http404
        value = request.POST.get("days")
        if value not in map(str,DAYS):
            return HttpResponse("Choose a supported retention period.",status=400)
        with transaction.atomic():
            Organization.objects.select_for_update().get(pk=org.pk)
            old = retention(org)
            if int(value)!=old:
                log(org,user,"audit","retention",details=dict(retention=value,previous=old))
        messages.success(request,"Policy saved. The worker applies it to operations records during daily cleanup.")
        return redirect("audit_center")
    qs = report_queryset(org)
    category = params.get("group","")
    if category:
        if category not in GROUPS:
            raise Http404
        native = Q(content_type__model__in=("membership","projectmembership","organizationapitoken"))
        if category=="access":
            qs=qs.filter(native)
        elif category=="other":
            qs=qs.exclude(native).filter(Q(additional_data__isnull=True) | ~Q(additional_data__has_key="journal"))
        else:
            qs=qs.filter(additional_data__journal=MARK, additional_data__category=category)
    term = params.get("search","").strip()[:100]
    if term:
        qs=qs.filter(Q(actor__username__icontains=term) | Q(object_pk__icontains=term) |
                     Q(additional_data__target__icontains=term) | Q(additional_data__project__icontains=term) |
                     Q(additional_data__code__icontains=term))
    try:
        for param in ("start","end"):
            if params.get(param):
                day = datetime.strptime(params[param],"%Y-%m-%d").replace(tzinfo=timezone.utc)
                qs=qs.filter(timestamp__gte=day) if param=="start" else qs.filter(timestamp__lt=day+timedelta(days=1))
    except (ValueError, OverflowError):
        return HttpResponse("Invalid date.",status=400)
    if params.get("download")=="csv":
        if params.get("org")!=str(org.pk):
            raise Http404
        data = HttpResponse(content_type="text/csv; charset=utf-8")
        data["Content-Disposition"]='attachment; filename="operations-audit.csv"'
        data.write("\ufeff")
        writer = csv.writer(data)
        writer.writerow(["Event ID","Time UTC","Actor","User ID","Area","Event","Object ID","Details"])
        total=0
        for row in qs[:10001].iterator(chunk_size=200):
            total+=1
            if total>10000:
                return HttpResponse("Limit reached. Narrow the date range to 10,000 events or fewer.",status=400)
            d = clean_row(row)
            writer.writerow(map(csv_value,[row.pk,row.timestamp.astimezone(timezone.utc).isoformat(),
                d["actor"],d["actor_id"],d["category"],d["label"],d["ref"],d["summary"]]))
        log(org,user,"exports","audit",count=total)
        return data
    page=Paginator(qs,40).get_page(params.get("page"))
    ctx.update(groups=GROUPS,group=category,search=term,days=DAYS,retention=retention(org),
               page=page,rows=[clean_row(row) for row in page])
    return render(request,"operations/audit_center.html",ctx)
