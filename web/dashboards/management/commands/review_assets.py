"""Low-concurrency, incremental catalog reconciliation, independent of HTTP requests."""
import time
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.db import close_old_connections
from django.db.models import F,Q
from django.utils.timezone import now

from dashboards.operations import Asset, ImportBatch
from dashboards.triage import escalate, refresh


class Command(BaseCommand):
    def add_arguments(self,parser):
        parser.add_argument("--watch",action="store_true")

    def handle(self,*args,**options):
        while True:
            close_old_connections()
            escalate()
            ImportBatch.objects.filter(applied=None,created_at__lt=now()-timedelta(days=1)).delete()
            assets=Asset.objects.filter(active=True,project__active=True).filter(
                Q(checked=None)|Q(checked__lt=now()-timedelta(minutes=15))
                |Q(scanned=None,error=False)).order_by(F("checked").asc(nulls_first=True))
            batch=list(assets[:10])
            for asset in batch:
                try:
                    refresh(asset)
                except Exception as exc:
                    self.stderr.write("Inventory check deferred · "+type(exc).__name__)
                    Asset.objects.filter(pk=asset.pk,updated_at=asset.updated_at).update(error=True,checked=now())
            if not options["watch"]:
                return
            time.sleep(10 if batch else 60)
