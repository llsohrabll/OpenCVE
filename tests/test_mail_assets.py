"""The isolated Airflow and web build contexts must publish the same versioned email fonts."""
import hashlib
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
FONTS = ROOT / "web/static/mailfonts/v16.1.0"
SOURCE_HASHES = {
    "Vazir.woff2": "c224eb4ef83b3ab7c58d589066aaa2211ab41aef00e28fb5152799be74575590",
    "Vazir.woff": "77161a0566e7d50080e71611258118eda6bc314df0309cf3b2213bd03d33ef08",
    "Vazir-Bold.woff2": "7f73db15373287afbec7259b871ec3e9164c95f67043d61701c26bc05fa4d999",
    "Vazir-Bold.woff": "4b0f0e67cd258f1c30a3813b164d075433ae27e7395902fc6772caec876ecdbc",
}


class MailAssetTests(unittest.TestCase):
    def test_original_font_files_and_licensing(self):
        for name, digest in SOURCE_HASHES.items():
            self.assertEqual(hashlib.sha256((FONTS / name).read_bytes()).hexdigest(), digest)
        for license_name in ("LICENSE.txt", "Apache-2.0.txt"):
            self.assertTrue((FONTS / license_name).is_file())

    def test_shared_font_markup_and_scheduler_templates(self):
        scheduler = ROOT / "scheduler/dags/templates"
        shared = (ROOT / "web/templates/operations/mail_fonts.html").read_text(encoding="utf-8")
        self.assertEqual(shared, (scheduler / "mail_fonts.html").read_text(encoding="utf-8"))
        for name in SOURCE_HASHES:
            self.assertIn("{{ web_url }}/static/mailfonts/v16.1.0/" + name, shared)
        for name in ("email_notification", "email_test", "email_report"):
            source = (scheduler / (name + ".html")).read_text(encoding="utf-8")
            self.assertIn('{% include "mail_fonts.html" %}', source)
            self.assertIn("font-family:Vazir,Tahoma,Arial,sans-serif", source)
            self.assertNotIn("font-family:Roboto", source)
