"""Keep the cached viewer URL aligned with the file exercised by json_viewer.html."""
from hashlib import sha256
from pathlib import Path
import unittest


class ViewerTests(unittest.TestCase):
    def test_viewer_version_and_external_listeners(self):
        web = Path(__file__).resolve().parents[1] / "web"
        viewer = (web / "static/js/jquery.rainbowJSON.js").read_bytes().replace(b"\r\n", b"\n")
        version = sha256(viewer).hexdigest()[:8]
        template = (web / "templates/scripts.html").read_text(encoding="utf-8")
        self.assertIn("jquery.rainbowJSON.js' %}?v=" + version + '"', template)
        self.assertIn(b"addEventListener", viewer)
        self.assertNotIn(b"onclick=", viewer)
        self.assertNotIn(b"javascript:", viewer)
