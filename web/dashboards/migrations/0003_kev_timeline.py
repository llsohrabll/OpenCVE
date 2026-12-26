from django.db import migrations


class Migration(migrations.Migration):
    atomic = False
    dependencies = [("dashboards", "0002_inventory_triage")]
    operations = [
        migrations.RunSQL(
            """CREATE INDEX CONCURRENTLY IF NOT EXISTS nw_kev_added
               ON opencve_cves ((left(metrics #>> '{kev,data,dateAdded}', 10)))
               WHERE left(metrics #>> '{kev,data,dateAdded}', 10) IS NOT NULL""",
            "DROP INDEX CONCURRENTLY IF EXISTS nw_kev_added",
        )
    ]
