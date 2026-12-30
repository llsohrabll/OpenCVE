"""Run with python3 -m unittest discover -s tests -v. No network or Docker daemon required."""
import ast
import base64
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

import deploy


class PackageTests(unittest.TestCase):
    def generate(self, directory, url="https://cve.example.org"):
        env = Path(directory) / "runtime.env"
        deploy.initialize(url, 8000, 8080, env)
        return dict(line.split("=", 1) for line in env.read_text().splitlines())

    def test_secrets_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            a = self.generate(first)
            b = self.generate(second)
            for key in ("DJANGO_SECRET_KEY", "POSTGRES_PASSWORD", "FERNET_KEY",
                        "AIRFLOW_SECRET_KEY", "AIRFLOW_ADMIN_PASSWORD", "AIRFLOW_JWT_SECRET", "LOGIN_PROTECTION_KEY"):
                self.assertNotEqual(a[key], b[key])
            self.assertEqual(len(base64.urlsafe_b64decode(a["FERNET_KEY"])), 32)
            with self.assertRaises(FileExistsError):
                self.generate(first)

    def test_airflow_upgrade_key(self):
        with tempfile.TemporaryDirectory() as folder:
            env = Path(folder) / "runtime.env"
            env.write_bytes(b"EXISTING=ok")
            deploy.initialize_airflow(env)
            first = env.read_bytes()
            self.assertRegex(first, rb"^EXISTING=ok\nAIRFLOW_JWT_SECRET=[a-f0-9]{64}\n$")
            deploy.initialize_airflow(env)
            self.assertEqual(env.read_bytes(), first)
            for bad in (b"AIRFLOW_JWT_SECRET=\n", first + first, b"AIRFLOW_JWT_SECRET=short\n"):
                env.write_bytes(bad)
                with self.assertRaises(ValueError):
                    deploy.initialize_airflow(env)
                self.assertEqual(env.read_bytes(), bad)

    def test_login_upgrade_and_rotation_boundary(self):
        with tempfile.TemporaryDirectory() as folder:
            env = Path(folder) / "runtime.env"
            env.write_bytes(b"PUBLIC_URL=http://localhost:8000")
            deploy.initialize_login(env)
            first = env.read_bytes()
            self.assertRegex(first, rb"^PUBLIC_URL=http://localhost:8000\nLOGIN_PROTECTION_KEY=[a-f0-9]{64}\n$")
            deploy.initialize_login(env)
            self.assertEqual(env.read_bytes(), first)
            for original in (first + first, b"LOGIN_PROTECTION_KEY=\n", b"LOGIN_PROTECTION_KEY=bad"):
                env.write_bytes(original)
                with self.assertRaises(ValueError):
                    deploy.initialize_login(env)
                self.assertEqual(env.read_bytes(), original)

    def test_notification_key(self):
        with tempfile.TemporaryDirectory() as folder:
            env = Path(folder) / "runtime.env"
            env.write_bytes(b"EXISTING=ok")
            deploy.initialize_notifications(env)
            first = env.read_bytes()
            deploy.initialize_notifications(env)
            self.assertEqual(first, env.read_bytes())
            self.assertIn(b"EXISTING=ok", first)
            self.assertEqual(len(base64.urlsafe_b64decode(first.split(b"NOTIFY_SECRET_KEY=")[1].strip())), 32)

    def test_ai_upgrade_key(self):
        with tempfile.TemporaryDirectory() as folder:
            env = Path(folder) / "runtime.env"
            env.write_text("OTHER=test")
            deploy.initialize_ai(env)
            first = env.read_bytes()
            deploy.initialize_ai(env)
            self.assertEqual(first, env.read_bytes())
            self.assertIn(b"OTHER=test", first)
            self.assertIn(b"AI_SECRET_KEY=", first)

    def test_invalid_urls_and_ports(self):
        for url in ("http://corp.example", "https://x/path", "https://a@b", "https://x/",
                    "https://*.example", "https://x\nOTHER=1", "localhost:8000", "https://x:70000"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                deploy.origin(url)
        with self.assertRaises(ValueError):
            deploy.initialize("http://localhost:8000", 8000, 8000, Path("/unused"))

    def test_compose(self):
        with tempfile.TemporaryDirectory() as folder:
            self.generate(folder)
            env = Path(folder) / "runtime.env"
            with patch.object(deploy, "ENV", env):
                url, port = deploy.validate()
                self.assertEqual((url.hostname,port), ("cve.example.org",8000))
                services = deploy.json.loads(deploy.compose("config","--format","json",capture=True))["services"]
                self.assertEqual(len(services), 15)
                self.assertNotIn("advisory-worker", services)
                opt_in = deploy.json.loads(deploy.compose(
                    "--profile", "advisories", "config", "--format", "json", capture=True))
                worker = opt_in["services"]["advisory-worker"]
                self.assertEqual(worker["command"][-3:], ["sync_advisories", "--watch", "--discover"])
                self.assertEqual(set(worker["environment"]), {
                    "OPENCVE_WEB_BASE_URL", "OPENCVE_DATABASE_URL", "OPENCVE_SECRET_KEY"})
                self.assertTrue(worker["healthcheck"])
                self.assertTrue(worker["read_only"])
                self.assertFalse(worker.get("ports") or worker.get("volumes"))
                for name, service in services.items():
                    self.assertEqual("OPENCVE_LOGIN_PROTECTION_KEY" in service.get("environment", {}), name == "webserver")
                    self.assertEqual("AI_SECRET_KEY" in service.get("environment", {}), name in ("webserver", "ai-worker"))
                    self.assertEqual("NOTIFY_SECRET_KEY" in service.get("environment", {}), name in ("webserver", "notification-worker"))
                self.assertNotIn("SMTP_PASSWORD", services["notification-worker"]["environment"])
                self.assertFalse(services["notification-worker"].get("ports"))
                self.assertFalse(services["ai-worker"].get("ports"))
                self.assertNotIn("SMTP_PASSWORD", services["ai-worker"]["environment"])
                self.assertEqual(services["inventory-worker"]["command"][-2:], ["review_assets","--watch"])
                report = services["report-worker"]
                self.assertEqual(report["command"][-2:], ["run_reports", "--watch"])
                self.assertFalse(report.get("ports"))
                self.assertFalse(report["environment"]["SMTP_PASSWORD"])
                self.assertIn("web-init", report["depends_on"])
                self.assertTrue(report["healthcheck"])
                for service in ("web-init", "webserver", "ai-worker", "notification-worker", "inventory-worker", "report-worker", "airflow-init",
                                "airflow-webserver", "airflow-worker", "airflow-scheduler", "airflow-dag-processor"):
                    app = services[service]
                    self.assertTrue(app["read_only"])
                    self.assertIn("ALL", app["cap_drop"])
                    self.assertIn("no-new-privileges:true", app["security_opt"])
                    self.assertTrue(app["tmpfs"])
                    self.assertTrue(app["mem_limit"])
                monitor = services["health-monitor"]
                self.assertTrue(monitor["read_only"])
                self.assertFalse(monitor.get("ports"))
                self.assertIn("ALL", monitor["cap_drop"])
                self.assertNotIn("docker.sock", str(monitor["volumes"]))
                self.assertEqual(monitor["environment"]["HEALTH_EMAIL"], "")
                for name, service in services.items():
                    if name in ("nginx", "redis", "postgres"):
                        self.assertRegex(service["image"], r"@sha256:[0-9a-f]{64}$")
                    else:
                        self.assertTrue(service["image"].startswith("nightwatch-opencve/"))
                self.assertEqual(services["airflow-webserver"]["command"], ["api-server"])
                self.assertEqual(services["airflow-dag-processor"]["command"], ["dag-processor"])
                self.assertIn("AIRFLOW_ADMIN_PASSWORD", services["airflow-init"]["environment"])
                for name in ("airflow-worker","airflow-scheduler","airflow-webserver","airflow-dag-processor"):
                    data = services[name]["environment"]
                    self.assertEqual(data["AIRFLOW__OPENCVE__WEB_BASE_URL"],url.geturl())
                    self.assertNotIn("AIRFLOW_ADMIN_PASSWORD", data)
                    self.assertRegex(data["AIRFLOW__API_AUTH__JWT_SECRET"], r"^[a-f0-9]{64}$")
                    self.assertNotEqual(data["AIRFLOW__API_AUTH__JWT_SECRET"], data["AIRFLOW__API__SECRET_KEY"])
                    self.assertEqual(data["AIRFLOW__CORE__EXECUTION_API_SERVER_URL"], "http://airflow-webserver:8080/execution/")
                env.write_text(env.read_text().replace("FEED_STORAGE=full","FEED_STORAGE=packed"))
                services = deploy.json.loads(deploy.compose("config","--format","json",capture=True))["services"]
                for name in ("webserver","airflow-scheduler","airflow-worker"):
                    self.assertEqual(services[name]["environment"]["FEED_STORAGE"], "packed")
                env.write_text(env.read_text().replace("SMTP_IMPLICIT_TLS=false","SMTP_IMPLICIT_TLS=true"))
                with self.assertRaises(ValueError):
                    deploy.validate()

    def test_locks_and_sources(self):
        for name in ("web","scheduler"):
            root = deploy.ROOT / name
            for src in root.rglob("*.py"):
                ast.parse(src.read_text(encoding="utf-8"), filename=str(src))
            content = (root / "requirements.lock").read_text()
            lines = content.replace("\\\n"," ").splitlines()
            self.assertGreater(len(lines), 40)
            for line in lines:
                self.assertRegex(line, r"^[\w.-]+==\S+\s+--hash=sha256:[a-f0-9]{64}")
            dockerfile = (root / "Dockerfile").read_text()
            self.assertRegex(dockerfile,r"^FROM \S+@sha256:[0-9a-f]{64}")
            self.assertIn("--require-hashes", dockerfile)
            self.assertNotIn("git clone",dockerfile)
        for src in (deploy.ROOT / "web").rglob("*.html"):
            for name in re.findall(r"{% (?:include|extends) ['\"](nightwatch/[^'\"]+)['\"]",src.read_text(encoding="utf-8")):
                self.assertTrue((deploy.ROOT / "web/templates" / name).is_file(),name)
