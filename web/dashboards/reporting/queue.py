"""Bounded PostgreSQL jobs. No web request performs selection, forecasting or export."""
import base64
from datetime import date, datetime, timedelta
from decimal import Decimal
import hashlib
import json
import logging
from uuid import UUID

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.db import connection, transaction
from django.http import Http404
from django.utils.crypto import salted_hmac
from django.utils.timezone import now, override

from .models import ReportJob

TTL = timedelta(minutes=5)
LEASE = timedelta(minutes=10)
MAX_BYTES = 8 * 1024 * 1024
MAX_PROJECTS = 20
MAX_ROWS = 10000
ACTIVE = ("queued", "running")
log = logging.getLogger(__name__)


class Busy(Exception):
    """Retry after the admission window."""


class TooLarge(Exception):
    """Retry with fewer projects or a shorter period."""


def bounded(rows):
    from itertools import islice
    if hasattr(rows, "iterator"):
        rows = rows[:MAX_ROWS + 1].iterator(chunk_size=200)
    items = list(islice(rows, MAX_ROWS + 1))
    if len(items) > MAX_ROWS:
        raise TooLarge
    return items


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def key_for(user, ctx, params):
    # A new successful import, changed scope, changed privileges or new prices
    # invalidate a snapshot without replaying the catalog on a page request.
    from dashboards.selection_views import sync_time
    endpoint = ctx["endpoint"]
    price = endpoint.modelrate_set.order_by("-created_at").values_list("pk", flat=True).first() if endpoint else None
    scope = [(p.pk, p.name, p.updated_at, getattr(getattr(p, "selection_policy", None), "revision", 0))
             for p in ctx["selected"]]
    scope_hash = digest([user.pk, ctx["org"].pk, ctx["org"].name, ctx["admin"], ctx["full"],
                   params, scope, sync_time(), price, endpoint and (endpoint.pk, endpoint.revision)])
    return salted_hmac("nightwatch-report-v1", scope_hash, algorithm="sha256").hexdigest()


def cipher(key):
    return Fernet(base64.urlsafe_b64encode(
        salted_hmac("nightwatch/private-report/v1", key, algorithm="sha256").digest()
    ))


def encode_value(value):
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (date, Decimal)):
        return {"_value": type(value).__name__, "data": str(value)}
    raise TypeError(type(value).__name__)


def decode_value(value):
    if set(value) == {"_value", "data"}:
        return {"datetime": datetime.fromisoformat, "date": date.fromisoformat,
                "Decimal": Decimal}[value["_value"]](value["data"])
    return value


def snapshot(ctx):
    # Never cache request objects, model instances, secrets, prompts or CSRF tokens.
    fields = ("stamp start end period_label prior_label counts prior missing earlier_missing sync "
              "tables projects_label trend scope quota totals workload legacy changed delivery activity "
              "cost waiting oldest exposure top summary gap meta").split()
    data = {field: ctx[field] for field in fields}
    return json.dumps(data, default=encode_value, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode()


def read(job):
    try:
        payload = cipher(job.cache_key).decrypt(bytes(job.payload))
    except (InvalidToken, ReportJob.DoesNotExist) as exc:
        raise Busy from exc
    if job.kind != "html":
        return payload
    result = json.loads(payload, object_hook=decode_value)
    from collections import Counter
    for key in ("activity", "exposure", "totals"):
        result[key] = Counter(result[key])
    return result


def lookup(user, ctx, params, kind, create=True):
    """Shares a private table snapshot across drill-downs and both file types."""
    base_key = key_for(user, ctx, params)
    key, source = base_key, None
    qs = ReportJob.objects.filter(owner=user, organization=ctx["org"]).defer("payload")
    job = qs.filter(cache_key=base_key, expires_at__gt=now()).first()
    if job and job.state == "ready" and kind != "html":
        source = job
        key = digest([base_key, source.pk, kind])
        job = qs.filter(cache_key=key, expires_at__gt=now()).first()
    if job or not create:
        return job
    with transaction.atomic():
        # Serialize only short admission decisions across all Gunicorn processes.
        with connection.cursor() as cur:
            cur.execute("SELECT pg_try_advisory_xact_lock(%s, %s)", [71601, 101])
            if not cur.fetchone()[0]:
                raise Busy
        stamp = now()
        existing = qs.select_for_update().filter(cache_key=key).first()
        if existing:
            if existing.expires_at > stamp:
                return existing
            existing.delete()
        if source and not qs.select_for_update().filter(pk=source.pk, expires_at__gt=stamp, state="ready").exists():
            raise Busy
        active = ReportJob.objects.filter(expires_at__gt=stamp)
        pending = active.filter(state__in=ACTIVE)
        if (pending.filter(owner=user).count() >= 2 or pending.filter(organization=ctx["org"]).count() >= 8
                or pending.count() >= 24 or active.filter(owner=user).count() >= 12 or active.count() >= 80):
            raise Busy
        return ReportJob.objects.create(
            cache_key=key, owner=user, organization=ctx["org"], params=params, source=source,
            kind=kind if source else "html", expires_at=source.expires_at if source else stamp + LEASE,
        )


def generate(job):
    from . import views, exports
    from dashboards.selection import SelectionLimit
    user = job.owner
    ctx = views.authorized_context(user, job.organization, job.params)
    base_key = key_for(user, ctx, job.params)
    expected = digest([base_key, job.source_id, job.kind]) if job.source_id else base_key
    if expected != job.cache_key:
        raise Http404
    views.set_period(ctx, job.created_at)
    with override(ctx["zone"]):
        if not job.source_id:
            try:
                views.report(ctx)
            except SelectionLimit as exc:
                raise TooLarge from exc
            data = snapshot(ctx)
        else:
            source = ReportJob.objects.get(pk=job.source_id, cache_key=base_key, owner=user,
                organization=job.organization, kind="html", state="ready", expires_at__gt=now())
            ctx.update(read(source))
            data = exports.pdf(ctx) if job.kind == "pdf" else exports.excel(ctx)
    if len(data) > MAX_BYTES:
        raise TooLarge
    return cipher(job.cache_key).encrypt(data), ctx["counts"]["distinct"]


def run_next():
    """Claim a job in a short transaction. Never hold a row lock during rendering."""
    stamp = now()
    ReportJob.objects.filter(expires_at__lte=stamp).only("pk").delete()
    with transaction.atomic():
        job = ReportJob.objects.select_for_update(skip_locked=True).filter(
            state="queued", expires_at__gt=stamp).order_by("created_at", "pk").first()
        if not job:
            return False
        ReportJob.objects.filter(pk=job.pk).update(state="running", updated_at=stamp)
    try:
        data, count = generate(job)
        result = dict(state="ready", payload=data, count=count)
        if not job.source_id:
            result["expires_at"] = now() + TTL
    except TooLarge:
        result = {"state": "limit"}
    except (Http404, ReportJob.DoesNotExist, Busy):
        result = {"state": "expired"}
    except Exception as exc:
        # Keep report contents and organization data out of worker logs.
        log.error("Report task %s failed (%s)", job.pk, type(exc).__name__)
        result = {"state": "failed"}
    if result["state"] != "ready":
        result["expires_at"] = now() + timedelta(seconds=60)
    ReportJob.objects.filter(pk=job.pk, state="running", expires_at__gt=now()).update(updated_at=now(), **result)
    return True
