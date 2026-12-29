"""Verify the bundled Airflow 3.4 health contract without contacting running services."""
from datetime import datetime, timedelta, timezone
import json
import os
from unittest.mock import patch

from django.db import connection
from django.test import SimpleTestCase, TestCase
from psycopg2.extras import RealDictCursor

from cves.models import Variable
from dashboards.reporting.tracking import refresh_time
from dashboards.selection_views import sync_time
from monitoring import pipeline, probes, runner


class AirflowProbeTests(SimpleTestCase):
    @patch.dict(os.environ, PUBLIC_URL="https://example.invalid")
    @patch("monitoring.probes.http.client.HTTPConnection")
    def test_api_checks_component_status_and_discards_instance_details(self, connect):
        response = connect.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps({
            "metadatabase": {"status": "healthy"},
            "scheduler": {"status": "unhealthy"},
            "dag_processor": {"status": "healthy", "detailed_status": "degraded",
                              "instances": [{"hostname": "private-host"}]},
            "triggerer": {"status": "unhealthy"},
        }).encode()
        raw = probes.http_probe("airflow")
        connect.return_value.request.assert_called_once_with("GET", "/api/v2/monitor/health", headers={})
        self.assertTrue(raw["ok"])
        self.assertNotIn("private-host", str(raw))
        self.assertEqual(raw["components"], {"scheduler": "down", "dag_processor": "degraded"})
        state, checks = {"services": {}}, {}
        for ts in (100, 160):
            runner.monitor_airflow(state, ts, checks, raw)
        self.assertEqual(checks["scheduler"]["level"], "warning")
        self.assertEqual(checks["dag_processor"]["detail"], "Partial coverage")
        runner.monitor_airflow(state, 220, checks, {"ok": False})
        self.assertEqual(checks["scheduler"]["level"], "unknown")
        runner.monitor_airflow(state, 280, checks, {"components": {"dag_processor": "healthy"}})
        self.assertEqual(checks["dag_processor"]["level"], "healthy")

    def test_bad_metadata_or_invalid_health_payload_fails_closed(self):
        for body in (b"{}", b"unavailable", b'{"metadatabase":null}'):
            self.assertFalse(probes.airflow_health(body)["ok"])
        self.assertFalse(probes.airflow_health(json.dumps({
            "metadatabase": {"status": "unhealthy"},
            "scheduler": {"status": "healthy"},
            "dag_processor": {"status": "healthy"},
        }))["ok"])


class AirflowMetadataTests(TestCase):
    @patch("monitoring.pipeline.local_head", return_value="")
    def test_archived_attempts_never_drive_live_status_or_report_timestamps(self, _head):
        stamp = datetime(2026, 12, 1, tzinfo=timezone.utc)
        ts = int(stamp.timestamp())
        Variable.objects.create(name="qa_initial_import", value={"complete": True})
        # TestCase rolls back these transaction-local tables. No Airflow
        # service or writable access to real workflow metadata is required.
        with connection.connection.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                CREATE TEMP TABLE dag (dag_id text, is_paused bool, is_draining bool,
                    is_stale bool, has_import_errors bool, next_dagrun_create_after timestamptz);
                CREATE TEMP TABLE dag_run (dag_id text, run_id text, run_type text, state text,
                    data_interval_end timestamptz, end_date timestamptz);
                CREATE TEMP TABLE task_instance (dag_id text, task_id text, run_id text, state text,
                    try_number int, end_date timestamptz, duration float, queued_dttm timestamptz, working_set bool);
                INSERT INTO dag VALUES ('opencve',false,false,false,false,NULL),
                    ('sync_weaknesses',false,false,true,false,NULL);
                INSERT INTO dag_run VALUES ('opencve','1','scheduled','success',%(now)s,%(now)s),
                    ('opencve','2','scheduled','running',%(future)s,NULL);
                INSERT INTO task_instance VALUES
                    ('opencve','kb_refresh.process_kb','1','success',2,%(now)s,5,NULL,true),
                    ('opencve','kb_refresh.process_kb','2','success',1,%(old)s,9,NULL,NULL),
                    ('opencve','kb_refresh.process_kb','2','queued',2,NULL,NULL,%(now)s,true),
                    ('opencve','kb_refresh.fetch_kb','1','queued',1,NULL,NULL,%(old)s,NULL);
            """, {"now": stamp, "future": stamp + timedelta(hours=1), "old": stamp - timedelta(hours=2)})
            self.assertEqual(pipeline.queue_status(cur, ts+1)["level"], "healthy")
            tasks = pipeline.workflow(cur, ts+1)
            self.assertEqual(tasks["cwe"]["level"], "critical")
            self.assertEqual(tasks["process"]["state"], "queued")
            self.assertEqual(tasks["process"]["interval"], ts)
            self.assertEqual(tasks["process"]["duration"], 5)
            self.assertEqual(tasks["process"]["retries"], 1)
            cur.execute("UPDATE dag SET is_draining=true WHERE dag_id='opencve'")
            self.assertEqual(pipeline.workflow(cur, ts+1)["process"]["level"], "warning")
        self.assertEqual(sync_time(), stamp)
        self.assertEqual(refresh_time(stamp - timedelta(hours=3), stamp), stamp)
