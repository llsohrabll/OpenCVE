"""Retention and timing observations for notification workers."""
from collections import defaultdict, Counter
from datetime import timedelta
from django.db import transaction, connection, DatabaseError
from django.utils.timezone import now
from .models import DeliveryDay


def refresh_time(event, observed):
    # This is the first local refresh after the source event. It is a proxy,
    # never the remote publication date or the time a user opened the page.
    if not event:
        return None
    try:
        with transaction.atomic(), connection.cursor() as cur:
            cur.execute("SELECT to_regclass('task_instance')")
            if cur.fetchone()[0]:
                cur.execute("""SELECT min(end_date) FROM task_instance
                    WHERE dag_id='opencve' AND task_id='kb_refresh.process_kb'
                    AND working_set IS TRUE AND state='success' AND end_date BETWEEN %s AND %s""", [event, observed])
                return cur.fetchone()[0]
    except DatabaseError:
        return None


def batches(rows):
    groups = defaultdict(list)
    for job in rows:
        if job.message_id and job.submitted:
            groups[job.message_id].append(job)
    result = Counter()
    for group in groups.values():
        states = {j.state for j in group}
        result["attempts"] += max(j.attempts for j in group)
        if states.intersection({"queued", "working", "held"}):
            continue
        result["terminal"] += 1
        if "accepted" in states:
            result["accepted_batches"] += 1
    return result


@transaction.atomic
def archive():
    from dashboards.notify.followups import retained
    from dashboards.notify.models import Dispatch
    old = retained(Dispatch.objects.filter(finished__lt=now()-timedelta(days=30)).exclude(state="uncertain"))
    rows = list(old.select_for_update(of=("self",), skip_locked=True).select_related(
        "route", "channel").order_by("finished")[:2000])
    groups = defaultdict(list)
    for job in rows:
        if job.route_id and job.cve_id:
            groups[job.route.project_id, job.channel.provider, job.finished.date()].append(job)
    for (project, provider, day), records in groups.items():
        row, _ = DeliveryDay.objects.select_for_update().get_or_create(project_id=project, provider=provider, day=day)
        total = Counter(row.totals)
        total.update(j.state for j in records)
        total.update(batches(records))
        row.totals = dict(total)
        row.save()
    old.filter(pk__in=[j.pk for j in rows]).delete()
    DeliveryDay.objects.filter(day__lt=now().date()-timedelta(days=365)).delete()
