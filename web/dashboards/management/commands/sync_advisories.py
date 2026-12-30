"""Bounded public publisher worker, intentionally separate from Airflow and HTTP views."""
import json
import time
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.db import close_old_connections
from django.utils import timezone

from dashboards.remediation.vendor_models import VendorFeed
from dashboards.remediation.vendors import (
    CVE, DEFAULT_DEBIAN, MONTHS, download, endpoint, synchronize, unique_fields,
)


def discover():
    # Only public publisher indexes influence targets. No inventory or search query goes out.
    yield DEFAULT_DEBIAN
    data, _ = download("https://api.msrc.microsoft.com/cvrf/v3.0/Updates", 4)
    index = json.loads(data, object_pairs_hook=unique_fields)
    choices = []
    now = timezone.now()
    for record in index["value"]:
        month = record.get("ID", "")
        if len(month) == 8 and month[:4].isdigit() and month[4] == "-" and month[5:] in MONTHS:
            order = int(month[:4]), MONTHS.index(month[5:]) + 1
            if (2020, 1) <= order <= (now.year, now.month):
                choices.append((order, month))
    if not choices:
        raise ValueError("MSRC index empty")
    yield "msrc:" + max(choices)[1]


def redhat_latest():
    # The newest CVE records can predate any published fixes. Start at the
    # issued advisory index and still fetch every product statement by CVE.
    raw, _ = download("https://access.redhat.com/hydra/rest/securitydata/csaf.json?per_page=100", 8)
    records = json.loads(raw, object_pairs_hook=unique_fields)
    if not isinstance(records, list):
        raise ValueError("Invalid Red Hat index")
    seen = set()
    for item in records:
        if not (str(item.get("RHSA", "")).startswith("RHSA-") and
                any(isinstance(s, str) and ".el" in s for s in item.get("released_packages") or [])):
            continue
        for key in item.get("CVEs") or []:
            if isinstance(key, str) and CVE.fullmatch(key) and key not in seen:
                seen.add(key)
                yield "redhat:" + key
                if len(seen) == 5:
                    return


class Command(BaseCommand):
    help = "Refresh official documents. Use --feed repeatedly or --discover to enroll public releases."

    def add_arguments(self, parser):
        parser.add_argument("--feed", action="append", default=[])
        parser.add_argument("--disable", action="append", default=[])
        parser.add_argument("--discover", action="store_true")
        parser.add_argument("--force", action="store_true")
        parser.add_argument("--watch", action="store_true")

    def handle(self, **opts):
        if opts["watch"] and (opts["force"] or opts["disable"] or opts["feed"]):
            raise CommandError("Use --watch alone or with --discover")
        try:
            for key in opts["disable"] + opts["feed"]:
                endpoint(key)
        except ValueError as exc:
            raise CommandError(str(exc)) from exc
        for key in opts["disable"]:
            VendorFeed.objects.filter(key=key).update(enabled=False, lease=None, lease_until=None)
        if opts["disable"] and not opts["feed"] and not opts["discover"]:
            return
        for key in opts["feed"]:
            VendorFeed.objects.filter(key=key).update(enabled=True)
        while True:
            close_old_connections()
            keys = list(opts["feed"])
            fail = False
            if opts["discover"]:
                for source in (discover, redhat_latest):
                    try:
                        keys.extend(source())
                    except Exception as exc:
                        fail = True
                        self.stderr.write(f"Index deferred: {source.__name__} ({type(exc).__name__})")
            if not opts["feed"]:
                keys.extend(VendorFeed.objects.filter(enabled=True).order_by(
                    "attempted", "key").values_list("key", flat=True)[:60])
            for key in dict.fromkeys(keys):
                if opts["watch"]:
                    Path("/tmp/advisory-worker.alive").touch()
                try:
                    count = synchronize(key, force=opts["force"])
                except Exception as exc:
                    self.stderr.write(f"Refresh deferred: {key} ({type(exc).__name__})")
                    fail = True
                else:
                    if count is not None:
                        self.stdout.write(f"{key} · {count} records")
            if not opts["watch"]:
                if fail:
                    raise CommandError("One or more documents were held. Previous revisions were retained.")
                return
            close_old_connections()
            for _ in range(60):
                Path("/tmp/advisory-worker.alive").touch()
                time.sleep(60)
