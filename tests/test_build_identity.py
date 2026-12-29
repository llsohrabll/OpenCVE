"""Exercise web build identity offline with no local database or Docker daemon."""
from pathlib import Path
import tempfile
import unittest

from web.monitoring import build_identity


class BuildIdentityTests(unittest.TestCase):
    def test_hash_depends_on_runtime_paths_and_content(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            left, right = Path(a), Path(b)
            files = ("views.py", "templates/base.html", "static/logo.svg", "requirements.lock")
            for root, ordered in ((left, files), (right, reversed(files))):
                for name in ordered:
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b"sample")
            expected = build_identity.fingerprint(left)
            self.assertRegex(expected, r"^[a-f0-9]{64}$")
            for name in (".env", ".git/config", "__pycache__/cache.pyc", "private.key", "test.log"):
                path = right / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"excluded")
            self.assertEqual(expected, build_identity.fingerprint(right))
            for name in files:
                with self.subTest(name=name):
                    (right / name).write_bytes(b"changed")
                    self.assertNotEqual(expected, build_identity.fingerprint(right))
                    (right / name).write_bytes(b"sample")
            (right / "static/logo.svg").rename(right / "static/other.svg")
            self.assertNotEqual(expected, build_identity.fingerprint(right))

    def test_stamp_is_strict_and_optional(self):
        with tempfile.TemporaryDirectory() as folder:
            stamp = Path(folder) / "stamp"
            self.assertIsNone(build_identity.installed_fingerprint(stamp))
            for invalid in (b"", b"x" * 64, b"a" * 63, b"a" * 64 + b"\nextra", b"\xff"):
                stamp.write_bytes(invalid)
                self.assertIsNone(build_identity.installed_fingerprint(stamp))
            stamp.write_bytes(b"f" * 64 + b"\n")
            self.assertEqual(build_identity.installed_fingerprint(stamp), "f" * 64)

    def test_image_version_and_build_order(self):
        recipe = (build_identity.WEB_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn(f'LABEL org.opencontainers.image.version="{build_identity.RELEASE}"', recipe)
        step = f"RUN python -I monitoring/build_identity.py > /app/opencve/{build_identity.STAMP.name}"
        self.assertLess(recipe.index("COPY . ."), recipe.index(step))
        self.assertLess(recipe.index(step), recipe.index("USER www-data"))
