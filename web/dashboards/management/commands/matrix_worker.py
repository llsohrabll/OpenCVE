import signal
import time
from datetime import timedelta
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.db import close_old_connections
from django.utils.timezone import now

from dashboards.notify import jobs, matrix
from dashboards.notify.models import NoticePulse


class Command(BaseCommand):
    help = "Send approved notifications to encrypted Matrix rooms. Optional. Runs one process for each installation."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        reason = matrix.configured()
        if reason:
            raise CommandError(reason)
        try:
            from dashboards.notify import matrix_device
        except ImportError:
            raise CommandError("Use the Matrix sender image. This one has no encryption library.") from None
        running = True

        def stop(*_):
            # Finish the current message first. An interrupted one would have an unknown receipt.
            nonlocal running
            running = False

        if not options["once"]:
            signal.signal(signal.SIGTERM, stop)
        cleanup = 0
        while running:
            close_old_connections()
            try:
                if not options["once"]:
                    Path("/tmp/matrix-worker").touch()
                NoticePulse.objects.update_or_create(pk=2, defaults={"seen": now()})
                if time.monotonic() >= cleanup:
                    cleanup = time.monotonic() + 86400
                    matrix_device.tidy()
                worked = jobs.process(element=True)
            except Exception:
                self.stderr.write("Matrix worker error. Check database connectivity and the sender state volume.")
                if options["once"]:
                    raise
                time.sleep(8)
                continue
            if options["once"]:
                return
            if not worked:
                time.sleep(3)
        # Report the sender as stopped at once instead of after the heartbeat expires.
        NoticePulse.objects.filter(pk=2).update(seen=now()-timedelta(days=1))
