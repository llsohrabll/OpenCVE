"""Exercise both seed modes with a tiny local Git origin. Never contacts GitHub."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scheduler import seed


class FeedStorageTests(unittest.TestCase):
    @patch("scheduler.seed.shutil.disk_usage")
    def test_packed_refresh_and_full_checkout(self, disk_usage):
        disk_usage.return_value.free = 20 * 1024**3
        def git(cwd, *args):
            return subprocess.check_output(["git", "-C", str(cwd), *args], text=True).strip()

        with tempfile.TemporaryDirectory() as space:
            base = Path(space)
            source = base / "source"
            source.mkdir()
            git(source, "init", "-q", "-b", "main")
            git(source, "config", "user.name", "Fixture")
            git(source, "config", "user.email", "test@example.invalid")
            data = source / "2024" / "CVE-2024-11111.json"
            data.parent.mkdir()
            data.write_text('{"value":1}', encoding="utf-8")
            git(source, "add", ".")
            git(source, "commit", "-qm", "First snapshot")
            env = {"FEED_STORAGE":"packed", "GIT_CONFIG_COUNT":"2",
                   "GIT_CONFIG_KEY_0":"url." + source.as_uri() + ".insteadOf",
                   "GIT_CONFIG_VALUE_0":"https://github.com/test/provider.git",
                   "GIT_CONFIG_KEY_1":"url." + source.as_uri() + ".insteadOf",
                   "GIT_CONFIG_VALUE_1":"https://github.com/test/opencve-kb.git",
                   "GIT_ALLOW_PROTOCOL":"file"}
            with patch.object(seed, "ROOT", base), patch.object(seed, "REPOS", ("test/provider","test/opencve-kb")), patch.dict(os.environ,env):
                seed.seed()
                seed.seed()
                provider = base / "provider"
                relative = data.relative_to(source)
                self.assertFalse((provider / relative).exists())
                marker = provider / ".git/opencve-packed"
                self.assertTrue(marker.is_file())
                marker.rename(marker.with_name("legacy-packed"))
                seed.seed()
                self.assertTrue((base / "opencve-kb" / relative).is_file())
                ref = "HEAD:" + relative.as_posix()
                self.assertEqual(git(provider, "cat-file", "blob", ref), '{"value":1}')
                data.write_text('{"value":2}', encoding="utf-8")
                git(source, "commit", "-qam", "Next update")
                git(provider, "fetch", "-q", "origin")
                git(provider, "reset", "--soft", "@{upstream}")
                self.assertEqual(git(provider, "cat-file", "blob", ref), '{"value":2}')
                self.assertFalse((provider / relative).exists())
                with patch.dict(os.environ, {"FEED_STORAGE": "full"}):
                    with self.assertRaises(SystemExit):
                        seed.seed()
                    full = base / "full"
                    full.mkdir()
                    with patch.object(seed, "ROOT", full):
                        seed.seed()
                        for name in ("provider", "opencve-kb"):
                            repo = full / name
                            self.assertEqual((repo / relative).read_bytes(), data.read_bytes())
                            self.assertFalse((repo / ".git/opencve-packed").exists())
                            self.assertEqual(git(repo, "rev-list", "--count", "HEAD"), "2")
