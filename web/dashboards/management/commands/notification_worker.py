import time
from pathlib import Path

from django.core.management.base import BaseCommand
from django.db import close_old_connections
from django.utils.timezone import now

from dashboards.notify import jobs


class Command(BaseCommand):
    help = "Check notification channels and dispatch verified, authorized messages."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        scheduled = cleanup = 0
        while True:
            close_old_connections()
            try:
                if not options["once"]:
                    Path("/tmp/notification-worker").touch()
                if time.monotonic() >= scheduled:
                    jobs.maintain()
                    scheduled = time.monotonic() + 45
                if time.monotonic() >= cleanup:
                    cleanup = time.monotonic() + 86400
                    from dashboards.governance.audit import prune
                    from organizations.models import Organization
                    for org in Organization.objects.iterator():
                        prune(org)
                worked = jobs.process()
            except Exception:
                self.stderr.write("Notification worker error. Check database connectivity and queue health.")
                if options["once"]:
                    raise
                time.sleep(8)
                continue
            if options["once"]:
                return
            if not worked:
                time.sleep(3)
