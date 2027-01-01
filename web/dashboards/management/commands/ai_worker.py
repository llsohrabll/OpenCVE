"""Interactive previews and explicitly authorized Persian drafts. No delivery."""
import time
from pathlib import Path

from django.core.management.base import BaseCommand
from django.db import close_old_connections

from dashboards.ai import automatic, profile, stable_jobs
from dashboards.ai.jobs import process


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        heartbeat = None if options["once"] else Path("/tmp/ai-worker").touch
        next_scan = 0
        while True:
            if heartbeat:
                close_old_connections()
                heartbeat()
            if time.monotonic() >= next_scan:
                automatic.maintain(heartbeat)
                next_scan = time.monotonic() + 45
            worked = process(heartbeat=heartbeat)
            if not worked and (stable_jobs.queue() or automatic.next_draft()):
                worked = process(heartbeat=heartbeat)
            if not worked:
                worked = profile.step(heartbeat)
            if options["once"]:
                return
            if not worked:
                time.sleep(2)
