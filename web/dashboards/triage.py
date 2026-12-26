"""One work item per asset and CVE, irrespective of how many projects subscribe."""
from datetime import datetime, timedelta

from django.db import transaction
from django.db.models import Q
from django.utils.timezone import now

from cves.models import Cve
from cves.constants import PRODUCT_SEPARATOR
from dashboards.evidence import evaluate
from dashboards.insights import rating, VERSIONS
from dashboards.operations import Asset, Event, Finding, Policy
from projects.services.subscriptions import project_in_scope_trackers

CLOSED = ("resolved","not_applicable","risk_accepted")
PRIORITIES = {1:"Urgent",2:"High",3:"Routine"}


def priority(data,metrics,certainty):
    def metric(name,key):
        return ((metrics.get(name) or {}).get("data") or {}).get(key)
    grade,score,version = rating(*(metric(k,"score") for k,_ in VERSIONS))
    try:
        epss=float(metric("epss","score"))
        if not 0<=epss<=1:
            epss=None
    except (TypeError,ValueError):
        epss=None
    kev=metric("kev","dateAdded")
    external=data["exposure"]=="internet-facing"
    vital=data["importance"] in ("critical","high")
    reasons=[data["exposure"].capitalize(),data["importance"].capitalize()+" importance",
             f"CVSS {version} · {score}" if version else "CVSS unavailable",
             f"EPSS {epss:.2%}" if epss is not None else "EPSS unavailable"]
    if kev:
        reasons.insert(0,"KEV · "+kev[:10])
    urgent=kev or (external and grade=="critical" and (vital or certainty=="confirmed"))
    high=external or vital or grade in ("critical","high") or (epss or 0)>=.1
    return (1 if urgent else 2 if high else 3),reasons


def log(f,actor,action,detail):
    Event.objects.create(finding=f,actor=actor,action=action,detail=detail,snapshot={
        "status":f.status,"owner":str(f.owner_id or ""),"due":f.due.isoformat(),
        "decision":f.decision,"priority":f.priority,"review_on":str(f.review_on or ""),
        "version":f.evidence["version"],"result":f.evidence["result"]})


def deadline(policy,level):
    return now().date()+timedelta(days=(policy.urgent,policy.high,policy.routine)[level-1])


def reconcile(asset,cve,evidence,policy):
    level,reasons=priority(asset.data,cve.metrics,evidence["result"])
    target=deadline(policy,level)
    f=Finding.objects.select_for_update().filter(asset=asset,cve=cve).first()
    if not f:
        tracker=project_in_scope_trackers(asset.project).filter(cve=cve).first()
        # A project-wide resolution is not evidence of an asset-specific fix.
        f=Finding(asset=asset,cve=cve,due=target,evidence=evidence,priority=level,reasons=reasons)
        if tracker:
            if tracker.assignee_id:
                f.owner_id=tracker.assignee_id
                f.assigned=now()
            if tracker.status and tracker.status not in CLOSED:
                f.status=tracker.status
        f.save()
        return
    if f.active and f.evidence==evidence and f.reasons==reasons and f.priority==level:
        return
    changed = f.evidence!=evidence or not f.active
    old_level=f.priority
    if changed:
        log(f,"System","Evidence archived"," · ".join(f.evidence["lines"]))
        f.decision=f.reviewer=""
        f.reviewed=None
        f.review_on=None
        f.resolved=None
        f.status="pending_review"
        f.escalated=None
    f.active=True
    f.evidence=evidence
    f.priority=level
    f.reasons=reasons
    if level<old_level or changed:
        f.due=min(target,f.due) if not changed else target
    f.save()
    log(f,"System","Evidence changed" if changed else "Priority updated"," · ".join(reasons))


def refresh(asset,limit=40):
    """Read providers outside the write transaction. Discard results if a concurrent import won."""
    cutoff=now()
    key=asset.data["vendor"]+PRODUCT_SEPARATOR+asset.data["product"]
    source=Cve.objects.filter(vendors__has_key=key,updated_at__lt=cutoff)
    cursor=asset.cursor
    if cursor:
        stamp=datetime.fromisoformat(cursor["stamp"])
        source=source.filter(Q(updated_at__gt=stamp)|Q(updated_at=stamp,pk__gt=cursor["pk"]))
    entries=[]
    for cve in source.order_by("updated_at","pk")[:limit]:
        nvd=cve.nvd_json.get("configurations") or []
        cna=cve.mitre_json.get("containers",{}).get("cna",{})
        entries.append((cve,evaluate(asset.data,nvd,cna)))
    with transaction.atomic():
        fresh=Asset.objects.select_for_update().filter(pk=asset.pk,active=True).first()
        if not fresh or fresh.updated_at!=asset.updated_at or fresh.cursor!=cursor:
            return
        policy=Policy.objects.filter(organization_id=fresh.organization_id).first() or Policy()
        for cve,evidence in entries:
            reconcile(fresh,cve,evidence,policy)
        if len(entries)<limit:
            fresh.findings.filter(active=True).exclude(cve__vendors__has_key=key).update(active=False)
            fresh.scanned=cutoff
            # Recheck the last minute to cover concurrent ingestion.
            fresh.cursor={"stamp":(cutoff-timedelta(minutes=1)).isoformat(),"pk":"00000000-0000-0000-0000-000000000000"}
        else:
            cve=entries[-1][0]
            fresh.cursor={"stamp":cve.updated_at.isoformat(),"pk":str(cve.pk)}
        fresh.error=False
        fresh.checked=now()
        fresh.save()


@transaction.atomic
def escalate():
    today=now().date()
    qs=Finding.objects.filter(active=True,asset__active=True,asset__project__active=True)
    expired=Q(status="risk_accepted",review_on__lte=today)
    overdue=(~Q(status__in=CLOSED) & Q(due__lt=today,escalated__isnull=True)
             & (Q(decision__in=["confirmed","unknown","review"])|Q(decision="",evidence__result__in=["confirmed","unknown","review"])))
    for f in qs.select_for_update(skip_locked=True,of=("self",)).filter(expired|overdue)[:200]:
        if f.status=="risk_accepted":
            f.status="pending_review"
            f.resolved=f.review_on=None
            f.due=today
            action="Exception expired"
        else:
            action="Deadline missed"
        f.escalated=now()
        f.save()
        log(f,"System",action,"Escalated in Needs attention.")
