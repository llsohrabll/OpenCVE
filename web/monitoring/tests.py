"""Regression checks for collector startup and configuration changes."""
import os
import tempfile
from unittest.mock import patch

from django.test import SimpleTestCase

from monitoring import pipeline, runner, store


class CollectorTests(SimpleTestCase):
    def test_workflow_not_yet_registered(self):
        for key in ("kb", "process", "cwe"):
            with self.subTest(key=key):
                item = pipeline.task_status(key, {}, None, 1000000, False)
                self.assertEqual(item["level"], "critical")
                self.assertEqual(item["detail"], "Workflow unavailable")
                self.assertIsNone(item["due"])

    def test_disabled_public_checks_retire_open_incidents(self):
        ts = 1800000000
        with tempfile.TemporaryDirectory() as history, patch.dict(
            os.environ, HEALTH_DIR=history, HEALTH_PROBES="false"
        ):
            with store.database(create=True) as db:
                for key in ("public", "tls"):
                    store.incident(db, ts, key, store.check(key, "critical", "Old failure", ""))
            with (
                patch.object(runner, "CORE", ("public",)),
                patch.object(runner, "probe") as probe,
                patch.object(runner, "host", return_value={}),
                patch.object(runner, "disks", return_value={}),
                patch.object(runner, "monitor_database"),
                patch.object(runner.alerts, "notify", return_value={}),
            ):
                runner.cycle(ts + 60)
                runner.cycle(ts + 120)
            probe.assert_not_called()
            with store.database() as db:
                _, state = store.previous(db)
                self.assertEqual(state["services"]["public"]["level"], "disabled")
                self.assertNotIn("tls", state["services"])
                rows = db.execute("SELECT recovered FROM incidents WHERE code IN ('public','tls')")
                self.assertEqual([r[0] for r in rows], [ts + 60, ts + 60])
                self.assertEqual(db.execute("SELECT COUNT(*) FROM audit WHERE event='Disabled'").fetchone()[0], 2)
