"""One report at a time, outside Gunicorn. No external delivery credentials."""
import signal
import time
from pathlib import Path

from django.core.management.base import BaseCommand
from django.db import close_old_connections, connection
from dashboards.reporting.queue import run_next


class Command(BaseCommand):
    help = "Process queued analytics and export tasks."

    def add_arguments(self, parser):
        parser.add_argument("--watch", action="store_true")

    def handle(self, *args, **options):
        def timeout(*_):
            raise TimeoutError("Report time limit reached")

        watch = options["watch"]
        if watch:
            signal.signal(signal.SIGALRM, timeout)
        while True:
            if watch:
                close_old_connections()
                Path("/tmp/report-worker").touch()
                signal.alarm(300)
            try:
                if watch:
                    with connection.cursor() as cur:
                        cur.execute("SET statement_timeout = '90s'")
                worked = run_next()
            finally:
                if watch:
                    signal.alarm(0)
            if not worked:
                if not watch:
                    return
                time.sleep(2)
