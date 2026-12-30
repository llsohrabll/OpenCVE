"""Health collector checks. No sockets, Docker access or real alert destinations."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"web"))
from monitoring import alerts, probes, resources, runner, store


class MonitorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        env = patch.object(os, "environ", {"HEALTH_DIR": directory.name})
        env.start()
        self.addCleanup(env.stop)
        self.now = 1800000000

    def test_incident_lifecycle(self):
        ts = self.now
        problem = store.check("Feed", "warning", "Unreachable", "Check DNS")
        with store.database(create=True) as db:
            def observe(age, level):
                return store.incident(db, ts+age, "feed", dict(problem, level=level))
            self.assertIn("Opened", observe(0, "warning"))
            self.assertIsNone(observe(60, "warning"))
            self.assertIn("Escalated", observe(120, "critical"))
            self.assertTrue(store.update_incident(db, ts+130, 1, "operator", "ack"))
            self.assertTrue(store.update_incident(db, ts+140, 1, "operator", "mute"))
            self.assertFalse(store.update_incident(db, ts+150, 1, "operator", "delete"))
            self.assertIn("Reminder", observe(22000, "critical"))
            for i, status in enumerate(["healthy", "unknown", "healthy", "healthy"]):
                self.assertIsNone(observe(22100+i, status))
            self.assertIn("Recovered", observe(22200, "healthy"))
            self.assertIsNone(observe(22300, "healthy"))
            self.assertFalse(store.update_incident(db, ts+22400, 1, "operator", "ack"))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 6)

    def test_maintenance(self):
        with store.database(create=True) as db:
            item = store.check("Worker", "warning", "Offline", "Check queue")
            store.incident(db, self.now, "worker", item)
            store.update_incident(db, self.now, 1, "admin", "mute")
            self.assertIsNone(store.incident(db, self.now+600, "worker", dict(item, level="critical")))
            self.assertEqual(db.execute("SELECT level FROM incidents").fetchone()[0], "critical")

    def test_stalled_collector_and_recovery(self):
        from monitoring import watchdog
        with store.database(create=True) as db:
            store.save(db, self.now, {}, {}, {})
        with patch.object(watchdog,"cgroup",return_value={"cpu":42}), \
                patch.object(watchdog, "signin_snapshot", return_value={"ready": True}):
            watchdog.heartbeat(self.now+150)
            watchdog.heartbeat(self.now+310)
        with store.database() as db:
            row = db.execute("SELECT * FROM incidents").fetchone()
            self.assertEqual((row["code"], row["level"]), ("collector", "critical"))
            for _ in range(3):
                store.incident(db, self.now+370, "collector", runner.collector_status(self.now+360,self.now+370))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM incidents WHERE recovered IS NULL").fetchone()[0],0)

    def test_private_signin_incident_lifecycle(self):
        from monitoring import watchdog
        with store.database(create=True) as db:
            store.save(db, self.now, {}, {}, {})
        samples = [{"ready": False}] + [{"ready": True}] * 3
        with patch.object(watchdog, "cgroup", side_effect=lambda: {"cpu": 42}), \
                patch.object(watchdog, "signin_snapshot", side_effect=samples):
            for i in range(1, 5):
                watchdog.heartbeat(self.now + i * 20)
                with store.database() as db:
                    row = db.execute("SELECT * FROM incidents WHERE code='signin'").fetchone()
                    self.assertEqual(row["level"], "critical")
                    self.assertEqual(row["recovered"] is not None, i == 4)

    def test_history(self):
        import json
        with store.database(create=True) as db:
            for n in range(16):
                store.save(db, self.now+n*60, {}, {"cpu": n}, {})
            row = db.execute("SELECT data FROM rollup").fetchone()
            self.assertEqual(json.loads(row[0])["cpu"], [0,14,7,15])
            store.rollup(db, self.now+32*store.DAY)
            for table in ("rollup", "history"):
                self.assertFalse(db.execute(f"SELECT ts FROM {table}").fetchall())

    def test_host_pressure(self):
        sample = dict(cpu=[10, 0, 0, 40, 0, 0, 0, 0], cores=2, load="1", available=4, total=100,
                      swap=0, free=0, oom_kill=0)
        state, metrics = {}, {}
        with patch.object(resources, "counters", return_value=sample):
            one = resources.host(state, self.now, metrics)
            self.assertEqual(one["cpu"]["level"], "unknown")
            self.assertEqual(one["swap"]["level"], "disabled")
            for n in range(1, 8):
                sample = dict(sample, cpu=[10+n*10, 0, 0, 40, 0, 0, 0, 0])
                with patch.object(resources, "counters", return_value=sample):
                    current = resources.host(state, self.now+n*60, metrics)
            self.assertEqual(current["cpu"]["level"], "critical")
            self.assertEqual(current["ram"]["level"], "critical")
            self.assertEqual(metrics["cpu"], 100)
            self.assertEqual(resources.host(state, self.now+900, metrics)["ram"]["level"], "healthy")

    def test_disks_share_capacity(self):
        from types import SimpleNamespace
        stat = SimpleNamespace(f_bavail=3, f_frsize=resources.GIB, f_blocks=40, f_bfree=4,
                               f_files=1000, f_favail=650)
        with patch.object(os,"stat",return_value=SimpleNamespace(st_dev=10)), \
                patch.object(os,"statvfs",create=True,return_value=stat):
            results=resources.disks(self.now, {}, [("OS","a"),("Feeds","b")])
        self.assertEqual(len(results),1)
        self.assertEqual(results["disk_10"]["level"],"critical")
        self.assertEqual(results["disk_10"]["labels"],["OS","Feeds"])

    def test_probe_deadline_and_environment(self):
        import subprocess
        os.environ.update({"PUBLIC_URL":"https://example.invalid", "DATABASE_URL":"private",
                           "SMTP_PASSWORD":"private", "SYSTEMROOT":"windows"})
        with patch("monitoring.probes.subprocess.run", side_effect=subprocess.TimeoutExpired("probe",10)) as run:
            self.assertEqual(probes.probe("public")["detail"], "Timeout")
            kwargs = run.call_args.kwargs
            self.assertEqual(kwargs["timeout"],10)
            self.assertNotIn("DATABASE_URL", kwargs["env"])
            self.assertNotIn("SMTP_PASSWORD", kwargs["env"])
            self.assertEqual(kwargs["env"]["SYSTEMROOT"], "windows")

    def test_no_external_destination_and_safe_error(self):
        with patch.object(alerts, "email") as mail, patch.object(alerts, "post") as post:
            self.assertEqual(alerts.notify(["test"]), {})
            mail.assert_not_called()
            post.assert_not_called()
        self.assertRaises(ValueError, alerts.post, "http://example.invalid", "test", False)
        result={"ok":False,"ts":self.now,"detail":"Timeout","ms":10000}
        first=probes.evaluate("kb",result,{})
        second=probes.evaluate("kb",result,first)
        self.assertEqual((first["level"],second["level"]),("unknown","warning"))
        self.assertEqual(runner.collector_status(self.now,self.now+301)["level"],"critical")
