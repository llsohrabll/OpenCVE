"""Only structured requests and evidence cross the host boundary. No shell access from Django."""
import sqlite3
import time
from datetime import timedelta
from uuid import uuid4

from django.conf import settings
from django.contrib import messages
from django.db import transaction
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.utils.timezone import now

from dashboards.ai import transport
from dashboards.ai.jobs import manager
from dashboards.ai.models import AIEndpoint
from dashboards.notify import matrix, providers
from dashboards.notify.models import Channel
from dashboards.notify.views import health_rows, status
from dashboards.workspace import private
from monitoring import store
from organizations.models import Organization
from .audit import journal, log

INTERVALS=(0,6,12,24,168)
WINDOWS=(1,3,6,12,24,48,72,168)
TIMES=(15,30,60,120,240,480,1440)
KINDS={"core":"Core backup","full":"Full backup","verify":"Isolated recovery test"}
STEPS={"requested":"Waiting for host","running":"Running","success":"Completed","failed":"Failed",
       "expired":"Expired","cancel":"Canceled"}


def history(org):
    return journal(org).filter(additional_data__category="recovery")


def goals(org):
    entry = history(org).filter(additional_data__code="goals").first()
    return entry.additional_data if entry else dict(hours=24,minutes=60,interval=0,mode="core")


def last(org, *modes):
    return history(org).filter(additional_data__code="success",additional_data__mode__in=modes).first()


def latest(org):
    return history(org).exclude(additional_data__code="goals").first()


def active(row):
    return bool(row and row.additional_data["code"] in ("requested","running"))


def heartbeat(profile=None):
    try:
        with store.database(create=bool(profile)) as db:
            if profile:
                db.execute("INSERT OR REPLACE INTO evidence VALUES('recovery_host',?)",(int(time.time()),))
                db.execute("INSERT OR REPLACE INTO evidence VALUES('recovery_full',?)",(int(profile=="full"),))
            values = dict(db.execute("SELECT name, ts FROM evidence"))
        return (0<=time.time()-values.get("recovery_host",0)<300,bool(values.get("recovery_full")))
    except (OSError,sqlite3.Error):
        return False,False


def enqueue(org,user,mode):
    if mode not in KINDS or active(latest(org)):
        raise ValueError("A task is already active or the requested type is unavailable.")
    source = None
    if mode=="verify":
        item = last(org,"core","full")
        if not item:
            raise ValueError("Create a backup before requesting an isolated test.")
        source = item.additional_data["target"]
    return log(org,user,"recovery","requested",uuid4(),mode=mode,source=source)


def step(org,row,code,**kw):
    d=row.additional_data
    return log(org,None,"recovery",code,d["target"],mode=d["mode"],source=d.get("source"),**kw)


@transaction.atomic
def claim(full):
    """The host runs one task at a time. Revalidate authority at execution."""
    policies = journal().filter(additional_data__category="recovery").values_list("object_pk",flat=True).distinct().order_by()
    for pk in policies:
        org=Organization.objects.select_for_update().filter(pk=pk).first()
        if not org:
            continue
        row=latest(org)
        if active(row):
            running=row.additional_data["code"]=="running"
            if row.timestamp < now()-timedelta(minutes=720 if running else 30):
                step(org,row,"expired")
                continue
            if running:
                continue
        else:
            policy=history(org).filter(additional_data__code="goals").first()
            interval=policy.additional_data["interval"] if policy else 0
            if not interval or not manager(policy.actor,org):
                continue
            recent=history(org).filter(additional_data__mode__in=("core","full"),
                additional_data__code="requested").first()
            if recent and recent.timestamp>now()-timedelta(hours=interval):
                continue
            row=enqueue(org,policy.actor,policy.additional_data["mode"])
        d=row.additional_data
        if not manager(row.actor,org) or d["mode"]=="full" and not full:
            step(org,row,"cancel")
            continue
        step(org,row,"running")
        return {"job":d["target"],"mode":d["mode"],"source":d.get("source")}
    return {}


@transaction.atomic
def finish(task,success,stage,seconds,size):
    row=journal().filter(additional_data__category="recovery",additional_data__target=task).first()
    if not row:
        raise ValueError("Unknown job")
    org=Organization.objects.select_for_update().get(pk=row.object_pk)
    if row.additional_data["code"]!="running" or latest(org).pk!=row.pk:
        raise ValueError("Invalid job state")
    step(org,row,"success" if success else "failed",stage=stage,
         details=dict(seconds=max(0,seconds),size=max(0,size)))
    if success:
        with store.database(create=True) as db:
            store.evidence(db,"restore" if row.additional_data["mode"]=="verify" else "backup",int(time.time()))


def checks(org):
    results=[]
    def add(name,good,info):
        results.append((name,"Pass" if good else "Review",info))
    add("Public URL",settings.WEB_BASE_URL.startswith("https://"),"The configured site should use HTTPS.")
    add("Application secret",len(settings.SECRET_KEY)>=32,"Checks presence and length only.")
    try:
        with store.database() as db:
            ts,state=store.previous(db)
    except (OSError,sqlite3.Error,ValueError):
        ts,state=0,{}
    fresh=0 <= time.time()-ts < 240
    add("Health collector",fresh,"Last sample must be less than four minutes old.")
    services=state.get("services",{})
    for key,name in (("public","Public HTTPS and DNS"), ("tls","TLS certificate lifetime"),
                     ("redis","Redis"), ("airflow","Airflow API"), ("scheduler","Airflow scheduler"),
                     ("dag_processor","Airflow DAG processor"), ("worker","Airflow worker")):
        record=services.get(key,{})
        add(name,fresh and record.get("level")=="healthy","Latest collector result · "+record.get("level","unknown"))
    sources = state.get("sources",{})
    good=sum(1 for item in sources.values() if item.get("level")=="healthy")
    add("Source checks",fresh and good>=5,f"{good} healthy source observations. See System health for individual feeds.")
    try:
        providers.key()
        for channel in Channel.objects.filter(organization=org).exclude(credential=""):
            providers.unseal(channel)
        ok=True
    except providers.Problem:
        ok=False
    add("Notification key",ok,"Checks saved connections against this installation’s key.")
    try:
        transport.key()
        ep=AIEndpoint.objects.filter(organization=org).first()
        if ep and (ep.credential or ep.pending):
            transport.decrypt(ep)
        ok=True
    except (transport.Failure,ValueError,OSError):
        ok=False
    add("AI key",ok,"Checks local key readability. No model request.")
    mail=Channel.objects.filter(organization=org,provider="smtp")
    add("SMTP sender",any(status(c)=="Available" and c.config.get("sender") and
        c.recipients.filter(verified__isnull=False,enabled=True).exists() for c in mail),
        "Requires a current connection check and one verified, enabled recipient.")
    add("Notification worker",health_rows(org)["notification_worker"],"Worker heartbeat from the last three minutes.")
    rooms=Channel.objects.filter(organization=org,provider=matrix.PROVIDER).exclude(credential="")
    if rooms:
        add("Matrix sender",matrix.sender_online() and all(c.sender.trusted for c in rooms if hasattr(c,"sender")),
            "Needs a running sender and a session confirmed in Element. A restored installation needs a new session.")
    return results


@private
def recovery_page(request,ctx):
    org,user=ctx["org"],request.user
    if not manager(user,org):
        raise Http404
    online,full=heartbeat()
    if request.method=="POST":
        data=request.POST
        if data.get("confirm")!="yes":
            return HttpResponse("Confirm the action.",status=400)
        with transaction.atomic():
            org=Organization.objects.select_for_update().get(pk=org.pk)
            action=data.get("action")
            if action=="goals":
                try:
                    hours,minutes,interval=[int(data[k]) for k in ("hours","minutes","interval")]
                except (KeyError,ValueError):
                    return HttpResponse("Choose the recovery targets.",status=400)
                if hours not in WINDOWS or minutes not in TIMES or interval not in INTERVALS:
                    return HttpResponse("Invalid recovery target.",status=400)
                mode=data.get("mode","core")
                if mode not in ("core","full") or interval and (not online or mode=="full" and not full):
                    return HttpResponse("The host does not support this schedule.",status=409)
                log(org,user,"recovery","goals",mode=mode,details=dict(hours=hours,minutes=minutes,interval=interval))
                messages.success(request,"Recovery targets saved. An enabled schedule starts on the next eligible host poll.")
            elif action=="cancel":
                job=latest(org)
                if not job or job.additional_data["code"]!="requested" or str(job.pk)!=data.get("entry"):
                    return HttpResponse("The queue changed. Reload this page.",status=409)
                log(org,user,"recovery","cancel",job.additional_data["target"],mode=job.additional_data["mode"])
            elif action in KINDS:
                if not online or action=="full" and not full:
                    return HttpResponse("The backup host is unavailable for this request.",status=409)
                try:
                    enqueue(org,user,action)
                except ValueError as exc:
                    return HttpResponse(str(exc),status=409)
                messages.success(request,"Queued. Refresh for the result. Live data stays in place.")
            else:
                raise Http404
        return redirect("recovery_center")
    job=latest(org)
    policy=goals(org)
    backup=last(org,"core","full")
    drill=last(org,"verify")
    tested=bool(backup and drill and backup.additional_data["target"]==drill.additional_data.get("source"))
    rows=[]
    for item in history(org).exclude(additional_data__code="goals").select_related("actor")[:60]:
        d=item.additional_data
        rows.append((item,KINDS.get(d["mode"]),STEPS.get(d["code"])))
    ctx.update(online=online,full=full,policy=policy,windows=WINDOWS,times=TIMES,intervals=INTERVALS,
        backup=backup,drill=drill,tested=tested,within=bool(backup and backup.timestamp>=now()-timedelta(hours=policy["hours"])),
        timely=tested and drill.additional_data["seconds"]<=policy["minutes"]*60,checks=checks(org),
        busy=active(job),job=job,rows=rows)
    return render(request,"operations/recovery_center.html",ctx)
