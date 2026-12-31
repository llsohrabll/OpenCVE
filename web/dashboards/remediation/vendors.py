"""Publisher-only acquisition, validation and atomic publication of normalized claims."""
import hashlib
import json
import re
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import timedelta, timezone as utc_clock
from urllib.parse import urlsplit

import requests
from django.db import transaction
from django.db.models import F
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from cves.models import Cve
from dashboards.inventory import normalize
from . import network
from .vendor_models import OfficialPatch, VendorFeed, VendorRevision

PUBLISHERS = {"msrc": "Microsoft", "debian": "Debian", "redhat": "Red Hat", **network.NAMES}
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,15}")
REDHAT = "https://access.redhat.com/hydra/rest/securitydata/cve"
DEFAULT_DEBIAN = "debian:openssh,openssl,curl,nginx,apache2,php8.2,sudo,git,glibc"
ACTIONS = {"update": "Update available", "workaround": "Workaround only",
           "review": "Needs review", "not_affected": "Not affected", "no_fix": "No published fix"}
HOSTS = {"msrc": {"msrc.microsoft.com", "support.microsoft.com", "www.catalog.update.microsoft.com"},
         "debian": {"security-tracker.debian.org"}, "redhat": {"access.redhat.com"}, **network.HOSTS}
MAXIMUM = {"msrc": 64, "debian": 150, "redhat": 4, **dict.fromkeys(network.NAMES, 4)}
FRESH = timedelta(hours=36)
REFRESH = timedelta(hours=12)


def stale(feed, at=None):
    at = at or timezone.now()
    return (not feed.enabled or bool(feed.error) or not feed.checked
            or not at - FRESH < feed.checked <= at)


def current_rows():
    return OfficialPatch.objects.filter(
        revision__feed__enabled=True, revision_id=F("revision__feed__current_id")
    ).select_related("revision__feed")


def endpoint(key):
    if not isinstance(key, str) or len(key) > 160:
        raise ValueError("Invalid feed key")
    source, _, value = key.partition(":")
    if source == "msrc" and re.fullmatch(r"20[0-9]{2}-[A-Za-z]{3}", value) and value[5:] in MONTHS:
        return source, "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/" + value
    if source in network.CNA and CVE.fullmatch(value):
        return source, network.CVE_API + value
    if source == "cisco" and re.fullmatch(r"20[0-9]{2}/cisco-sa-[a-z0-9][a-z0-9-]{1,119}", value):
        return source, network.CISCO + value + ".json"
    if source == "redhat" and CVE.fullmatch(value):
        return source, f"{REDHAT}/{value}.json"
    if source == "debian" and 1 <= len(value.split(",")) <= 20 and all(
        re.fullmatch(r"[a-z0-9][a-z0-9+.-]{1,63}", name) for name in value.split(",")
    ):
        return source, "https://security-tracker.debian.org/tracker/data/json"
    raise ValueError("Invalid publisher key. See the Patch Management guide for accepted formats.")


_cisco_session = ContextVar("advisory_cisco_session", default=None)


@contextmanager
def publisher_cycle():
    """One TLS session, scoped to Cisco's index and its listed documents."""
    with requests.Session() as client:
        client.trust_env = False
        token = _cisco_session.set((client, {}))
        try:
            yield
        finally:
            _cisco_session.reset(token)


def download(url, mb, etag=""):
    """Caller supplies only a URL built from a fixed endpoint, never inventory or links."""
    if url.startswith(network.CISCO):
        state = _cisco_session.get()
        if state is None:
            with publisher_cycle():
                return download(url, mb, etag)
        client, cache = state
        if "index" not in cache:
            cache["index"] = _get(client, network.INDEX, 2, "")
            cache["paths"] = set(cache["index"][0].decode("ascii").splitlines())
        if url == network.INDEX:
            return cache["index"]
        if url[len(network.CISCO):] not in cache["paths"]:
            raise ValueError("Document missing from Cisco index")
        return _get(client, url, mb, etag)
    with requests.Session() as client:
        client.trust_env = False
        return _get(client, url, mb, etag)


def _get(client, url, mb, etag):
    expected = "text/plain" if url == network.INDEX else "application/json"
    headers = {} if url.startswith(network.CISCO) else {
        "Accept": expected, "User-Agent": "Nightwatch-Advisories/1.2"}
    if etag:
        headers["If-None-Match"] = etag
    start = time.monotonic()
    with client.get(url, headers=headers, stream=True, allow_redirects=False,
                    timeout=(8, 35), verify=True) as response:
        if response.status_code == 304 and etag:
            return None, etag
        mime = response.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if response.status_code != 200 or not (
                mime == expected or expected == "application/json" and mime.endswith("+json")):
            raise ValueError("Unexpected publisher response")
        limit = mb * 1024 * 1024
        if int(response.headers.get("Content-Length", 0)) > limit:
            raise ValueError("Document too large")
        body = bytearray()
        for chunk in response.iter_content(65536):
            if len(body) + len(chunk) > limit or time.monotonic() - start > 165:
                raise ValueError("Document or duration exceeded limit")
            body.extend(chunk)
        marker = response.headers.get("ETag", "")
        return body, marker if re.fullmatch(r'[\x21-\x7e]{1,220}', marker) else ""


def unique_fields(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON field")
    return result


def normalize_document(feed, raw):
    from .distro import parse_debian, parse_redhat, select_debian
    from .msrc import parse_msrc

    value = feed.key.split(":", 1)[1]
    if feed.source == "debian":
        doc = select_debian(raw, set(value.split(",")))
        return parse_debian(doc), None
    doc = json.loads(raw, object_pairs_hook=unique_fields)
    if feed.source in network.NAMES:
        return network.parse(feed.source, value, doc)
    if feed.source == "redhat":
        if doc.get("name") != value:
            raise ValueError("Unexpected Red Hat identifier")
        return parse_redhat(doc), None
    tracking = doc["DocumentTracking"]
    if tracking["Identification"]["ID"]["Value"] != value:
        raise ValueError("Unexpected CVRF month")
    date = parse_datetime(tracking["CurrentReleaseDate"])
    if date is None:
        raise ValueError("Missing publisher time")
    if timezone.is_naive(date):
        # MSRC CVRF drops the offset carried by its Updates index.
        date = date.replace(tzinfo=utc_clock.utc)
    # Re-evaluate the public catalog on every fetch, including vendor-only changes.
    # Preserve prior issue coverage even if local history was subsequently trimmed.
    ids = {v.get("CVE") for v in doc["Vulnerability"] if isinstance(v.get("CVE"), str)}
    if len(ids) > 25000:
        raise ValueError("Too many CVEs")
    wanted = set(Cve.objects.filter(cve_id__in=ids).values_list("cve_id", flat=True))
    if feed.current_id:
        wanted.update(OfficialPatch.objects.filter(revision_id=feed.current_id).values_list("cve", flat=True))
    return parse_msrc(doc, wanted=wanted), date


def normalized_row(source, row):
    data = {}
    for key in ("cve", "vendor", "identity", "product", "branch", "fixed", "kb",
                "advisory", "url", "action", "note"):
        value = row.get(key, "")
        limit = OfficialPatch._meta.get_field(key).max_length or 2000
        if (not isinstance(value, str) or len(value) > limit or "\x00" in value
                or not value.strip() and key not in {"kb", "fixed", "note"}):
            raise ValueError(f"Invalid {key}")
        data[key] = value.strip()
    link = urlsplit(data["url"])
    if (not CVE.fullmatch(data["cve"]) or data["action"] not in ACTIONS
            or link.scheme != "https" or link.netloc not in HOSTS[source]
            or "\\" in data["url"] or not data["url"].isprintable()):
        raise ValueError("Unapproved claim")
    data["restart"] = row.get("restart")
    data["extra"] = row.get("extra") or {}
    if (not isinstance(data["extra"], dict) or len(json.dumps(data["extra"])) > 4096
            or data["restart"] is not None and type(data["restart"]) is not bool):
        raise ValueError("Invalid criteria")
    digest = hashlib.sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest()
    return OfficialPatch(**data, product_key=normalize(data["product"]), fingerprint=digest)


def publish(key, token, raw, marker):
    source, url = endpoint(key)
    feed = VendorFeed.objects.get(key=key, source=source)
    if raw is not None:
        claims, published = normalize_document(feed, raw)
        rows = {}
        for claim in claims:
            item = normalized_row(source, claim)
            rows[item.fingerprint] = item
            if len(rows) > 40000:
                raise ValueError("Claim count limit exceeded")
        if not rows:
            raise ValueError("Empty or unsupported document")
        digest = hashlib.sha256("".join(sorted(rows)).encode("ascii")).hexdigest()
    with transaction.atomic():
        feed = VendorFeed.objects.select_for_update().get(pk=feed.pk)
        now = timezone.now()
        if not feed.enabled or feed.lease != token or not feed.lease_until or feed.lease_until <= now:
            raise ValueError("Superseded refresh")
        current = feed.current
        if raw is None:
            if not current or not feed.etag or marker != feed.etag:
                raise ValueError("No retained document")
        elif current and current.published and (not published or published < current.published):
            raise ValueError("Older publisher revision")
        elif current is None or current.digest != digest or current.published != published:
            if current and len(rows) * 2 < current.total:
                raise ValueError("Suspicious drop in coverage")
            revision = VendorRevision.objects.create(
                feed=feed, digest=digest, payload_sha256=hashlib.sha256(raw).hexdigest(),
                previous=current, published=published, url=url, total=len(rows),
            )
            for item in rows.values():
                item.revision = revision
            OfficialPatch.objects.bulk_create(list(rows.values()), batch_size=350)
            feed.current = revision
        feed.checked, feed.error, feed.etag = now, "", marker
        feed.lease = feed.lease_until = None
        feed.save()
        return feed.current.total


def synchronize(key, force=False, *, candidate=False):
    source, url = endpoint(key)
    prepared = None
    # A catalog vendor label can name a dependency, a different CNA, or an
    # unsupported product. Preflight new discovery candidates before enrollment.
    # Failures on any enrolled feed still hold and invalidate the previous revision.
    if candidate and source in network.NAMES and not VendorFeed.objects.filter(key=key).exists():
        prepared = download(url, MAXIMUM[source])
        try:
            claims, _ = normalize_document(VendorFeed(key=key, source=source), prepared[0])
            if not list(claims):
                return None
        except (ValueError, KeyError, TypeError):
            return None
    token = uuid.uuid4()
    with transaction.atomic():
        feed, _ = VendorFeed.objects.select_for_update().get_or_create(
            key=key, defaults={"source": source})
        now = timezone.now()
        if not feed.enabled or (feed.lease_until and feed.lease_until > now):
            return None
        interval = timedelta(hours=1) if feed.error else REFRESH
        if not force and feed.attempted and feed.attempted > now - interval:
            return None
        feed.lease, feed.lease_until, feed.attempted = token, now + timedelta(minutes=10), now
        feed.save()
    try:
        raw, marker = prepared or download(url, MAXIMUM[source], feed.etag if source != "msrc" else "")
        return publish(key, token, raw, marker)
    except Exception as exc:
        # A failed, partial or late download cannot replace a successful revision.
        VendorFeed.objects.filter(pk=feed.pk, lease=token).update(
            error=type(exc).__name__[:50], lease=None, lease_until=None
        )
        raise
