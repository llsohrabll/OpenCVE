"""Validate the rendered Compose policy and recovery service without a live daemon."""
from configparser import ConfigParser
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import deploy


class InfrastructureTests(unittest.TestCase):
    def test_isolation_and_writable_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            env = Path(directory) / "runtime.env"
            deploy.initialize("https://cve.example.org", 8000, 8080, env)
            with patch.object(deploy, "ENV", env):
                services = json.loads(deploy.compose("config", "--format", "json", capture=True))["services"]

        capabilities = {
            "postgres": {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"},
            "redis": set(),
            "nginx": {"CHOWN", "SETGID", "SETUID", "NET_BIND_SERVICE", "KILL"},
        }
        writable = {
            "postgres": {"/var/lib/postgresql/data": "postgres-db"},
            "redis": {"/data": "redis-data"},
            "nginx": {},
        }
        temporary = {
            "postgres": {"/tmp", "/var/run/postgresql"},
            "redis": {"/tmp"},
            "nginx": {"/tmp", "/run", "/etc/nginx/conf.d", "/var/cache/nginx"},
        }
        for name, allowed in capabilities.items():
            with self.subTest(service=name):
                service = services[name]
                self.assertTrue(service["read_only"])
                self.assertFalse(service.get("privileged"))
                self.assertIn("ALL", service["cap_drop"])
                self.assertEqual(set(service.get("cap_add", ())), allowed)
                self.assertIn("no-new-privileges:true", service["security_opt"])
                self.assertRegex(service["image"], r"@sha256:[0-9a-f]{64}$")
                for limit in ("cpus", "mem_limit", "pids_limit"):
                    self.assertGreater(float(service[limit]), 0)
                mounts = {v["target"]: v["source"] for v in service["volumes"] if not v.get("read_only")}
                self.assertEqual(mounts, writable[name])
                dirs = {value.split(":")[0] for value in service["tmpfs"]}
                self.assertEqual(dirs, temporary[name])
                for mount in service["tmpfs"]:
                    self.assertTrue({"noexec", "nosuid", "nodev"} <= set(mount.split(":")[1].split(",")))
                    self.assertIn("size=", mount)
                if name == "nginx":
                    self.assertEqual([port["host_ip"] for port in service["ports"]], ["127.0.0.1"])
                else:
                    self.assertFalse(service.get("ports"))
                    self.assertTrue(service["healthcheck"]["test"])

    def test_local_recovery_agent_restrictions(self):
        unit = ConfigParser(interpolation=None)
        unit.read(deploy.ROOT / "docker/opencve-recovery.service", encoding="utf-8")
        service = unit["Service"]
        self.assertEqual(service["User"], "root")
        self.assertEqual(service["Group"], "root")
        self.assertEqual(service["UMask"], "0077")
        self.assertEqual(service["ProtectSystem"], "strict")
        self.assertEqual(service["ReadWritePaths"], "/var/lib/opencve-recovery")
        self.assertEqual(service["RestrictAddressFamilies"], "AF_UNIX")
        self.assertEqual(service["Environment"], "DOCKER_HOST=unix:///var/run/docker.sock")
        self.assertEqual(service["UnsetEnvironment"], "DOCKER_CONTEXT")
        for key in ("PrivateTmp", "NoNewPrivileges", "PrivateDevices", "ProtectHome",
                    "ProtectControlGroups", "ProtectKernelModules", "ProtectKernelTunables",
                    "RestrictNamespaces", "RestrictSUIDSGID"):
            self.assertTrue(service.getboolean(key), key)
        self.assertTrue(service["SystemCallFilter"].startswith("~"))
        self.assertIn("@mount", service["SystemCallFilter"])
