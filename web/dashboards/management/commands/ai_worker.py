"""Private AI call runner. No automatic CVE submissions or message delivery."""
import time
from pathlib import Path

from django.core.management.base import BaseCommand
from django.db import close_old_connections

from dashboards.ai.jobs import process


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        while True:
            close_old_connections()
            if not options["once"]:
                Path("/tmp/ai-worker").touch()
            worked = process()
            if options["once"]:
                return
            if not worked:
                time.sleep(2)
