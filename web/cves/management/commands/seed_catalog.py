"""Complete the first import once. Upserts allow retry after interruption."""
from pathlib import Path
from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from cves.models import Cve, Variable


class Command(BaseCommand):
    def handle(self, *args, **options):
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_try_advisory_lock(7510301)")
            if not cursor.fetchone()[0]:
                raise CommandError("Another catalog import is running")
        try:
            self.load()
        finally:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_unlock(7510301)")

    def load(self):
        marker = "opencve_initial_import"
        # Upgrades must also honor the previous project-specific import marker.
        completed = Variable.objects.filter(name__endswith="_initial_import", value__complete=True)
        if completed.exists() and Cve.objects.exists():
            self.stdout.write("Initial import already complete")
            return
        if not any(Path(settings.KB_REPO_PATH).glob("*/CVE-*.json")):
            raise CommandError("OpenCVE KB is missing or empty")
        call_command("import_cves")
        if not Cve.objects.exists():
            raise CommandError("No CVEs were imported")
        Variable.objects.update_or_create(name=marker, defaults={"value":{"complete": True}})
        self.stdout.write(f"Catalog contains {Cve.objects.count()} CVEs")
