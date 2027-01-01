"""Exercise archive checks without Docker, provider credentials or real deployments."""
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import recovery


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        replacement = patch.object(recovery, "ROOT", self.root)
        replacement.start()
        self.addCleanup(replacement.stop)
        self.addCleanup(setattr, recovery, "STAGE", recovery.STAGE)

    def test_only_required_config_files_and_public_ca(self):
        (self.root / "compose.yaml").write_text("services: {}")
        (self.root / "VERSION").write_text("test")
        (self.root / "ignore-me").write_text("unrelated")
        fields = ("DJANGO_SECRET_KEY", "POSTGRES_PASSWORD", "AI_SECRET_KEY",
                  "NOTIFY_SECRET_KEY", "FERNET_KEY", "AIRFLOW_SECRET_KEY", "PUBLIC_URL")
        env = self.root / ".env"
        env.write_text("".join(f"{key}=unit-test\n" for key in fields))
        with tarfile.open(fileobj=io.BytesIO(recovery.config())) as archive:
            self.assertEqual(set(archive.getnames()), {".env", "VERSION", "compose.yaml"})
        ca = self.root / "docker/ai-trust/ca.crt"
        ca.parent.mkdir(parents=True)
        ca.write_text("unit-test-ca")
        keys, trust = recovery.validate_config(recovery.config())
        self.assertEqual(set(keys), {"AI_SECRET_KEY", "NOTIFY_SECRET_KEY", "FERNET_KEY"})
        self.assertEqual(trust, ca.read_text())
        plain = env.read_text()
        env.write_text(plain + "MATRIX_SECRET_KEY=unit-test\n")
        other = self.root / "docker/matrix-trust/ca.crt"
        other.parent.mkdir(parents=True)
        other.write_text("second-ca")
        keys, trust = recovery.validate_config(recovery.config())
        self.assertIn("MATRIX_SECRET_KEY", keys)
        self.assertEqual(trust.split(), ["unit-test-ca", "second-ca"])
        # The sender session itself is never part of an archive.
        self.assertNotIn("matrix-state", Path(recovery.__file__).read_text())
        env.write_text(plain + "MATRIX_SECRET_KEY=one\nMATRIX_SECRET_KEY=two\n")
        with self.assertRaises(ValueError):
            recovery.validate_config(recovery.config())
        env.write_text(plain)
        env.write_text(env.read_text() + "AI_SECRET_KEY=duplicate\n")
        with self.assertRaises(ValueError):
            recovery.validate_config(recovery.config())
        env.write_text("PUBLIC_URL=missing-keys\n")
        with self.assertRaises(ValueError):
            recovery.validate_config(recovery.config())

    def test_airflow_signing_key_is_required_for_new_backups_only(self):
        (self.root / "VERSION").write_text("test")
        compose = self.root / "compose.yaml"
        env = self.root / ".env"
        fields = ("DJANGO_SECRET_KEY", "POSTGRES_PASSWORD", "AI_SECRET_KEY",
                  "NOTIFY_SECRET_KEY", "FERNET_KEY", "AIRFLOW_SECRET_KEY", "PUBLIC_URL")
        previous = "".join(f"{key}=unit-test\n" for key in fields)
        env.write_text(previous)
        compose.write_text("services: {}")
        recovery.validate_config(recovery.config())
        compose.write_text("AIRFLOW__API_AUTH__JWT_SECRET: ${AIRFLOW_JWT_SECRET:?}")
        for value in ("", "AIRFLOW_JWT_SECRET=\n", "AIRFLOW_JWT_SECRET=one\nAIRFLOW_JWT_SECRET=two\n"):
            env.write_text(previous + value)
            with self.assertRaises(ValueError):
                recovery.validate_config(recovery.config())
        env.write_text(previous + "AIRFLOW_JWT_SECRET=generated\n")
        keys, _ = recovery.validate_config(recovery.config())
        self.assertNotIn("AIRFLOW_JWT_SECRET", keys)

    def test_damaged_or_incomplete_archives_never_start_restore(self):
        folder = self.root / str(uuid4())
        folder.mkdir()
        manifest = dict(backup=folder.name, mode="core", heads=dict.fromkeys(recovery.FEEDS, "a"*40), files={})
        for name in ("database.gpg", "health.gpg", "config.gpg"):
            (folder / name).write_bytes(b"fixture")
            manifest["files"][name] = recovery.digest(folder / name)
        with patch.object(recovery, "local") as command:
            manifest["mode"] = "full"
            with patch.object(recovery, "decrypt", return_value=json.dumps(manifest)):
                with self.assertRaises(ValueError):
                    recovery.verify(folder)
            manifest["mode"] = "core"
            (folder / "database.gpg").write_bytes(b"changed")
            with patch.object(recovery, "decrypt", return_value=json.dumps(manifest)):
                with self.assertRaises(ValueError):
                    recovery.verify(folder)
            command.assert_not_called()

    def test_space_preflight_keeps_reserve(self):
        with patch.object(recovery.shutil, "disk_usage") as usage:
            usage.return_value.free = recovery.GIB + 100
            with self.assertRaises(ValueError):
                recovery.available(100)
            recovery.available(99)

    def test_scratch_services_are_offline_and_removed(self):
        args = recovery.isolated("local-image")
        self.assertIn("--rm", args)
        self.assertEqual(args[args.index("--network") + 1], "none")
        self.assertEqual(args[args.index("--pull") + 1], "never")
        self.assertNotIn("--mount", args)
        self.assertNotIn("-v", args)
