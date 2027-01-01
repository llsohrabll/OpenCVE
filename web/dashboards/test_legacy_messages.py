"""Messages that existed before Stable Persian v1 keep their exact bytes.

The expected digests were recorded from the code before that profile was added. Do not
refresh them to make a change pass. Review the printed message first.
"""
import json
from hashlib import sha256
from pathlib import Path

from django.test import SimpleTestCase, override_settings

from dashboards.ai import contract
from dashboards.notify import render
from dashboards.notify.models import Channel, Recipient
from dashboards.test_intelligence import detailed

EXPECTED = Path(__file__).with_name("ai") / "fixtures" / "legacy_messages.json"


def samples():
    base = dict(contract.SAMPLE, record_status="published")
    yield "critical", dict(base, cvss={"version": "3.1", "score": "9.8"})
    yield "high", dict(base, epss={"percent": 44.0, "date": "2099-01-02"})
    yield "kev", dict(base, cvss={"version": "4.0", "score": "9.1"}, kev={"dateAdded": "2099-01-02"})
    yield "medium", dict(base, cvss={"version": "3.0", "score": "5.0"}, affected=None)
    yield "withdrawn", dict(base, record_status="withdrawn")


def messages():
    draft = detailed()
    for name, data in samples():
        for label, item in (("facts", (data, None)), ("fallback", (dict(data, notice="fallback"), None)),
                            ("reviewed", (data, draft)), ("automatic", (dict(data, notice="auto_email"), draft))):
            for provider in ("smtp", "telegram", "bale"):
                channel = Channel(provider=provider, config={"sender": "alerts@example.org", "display": "SOC"})
                body = render.build(Recipient(channel=channel, canonical="soc@example.org"), [item], preview=True)
                if provider == "smtp":
                    body = "\n".join([str(body["Subject"]), body.get_body(("plain",)).get_content(),
                                      body.get_body(("html",)).get_content()])
                yield f"{name}/{label}/{provider}", body


@override_settings(WEB_BASE_URL="https://cve.example.org")
class LegacyMessages(SimpleTestCase):
    maxDiff = None

    def test_existing_messages_are_unchanged(self):
        expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        found = dict(messages())
        self.assertEqual(sorted(found), sorted(expected))
        for name, body in found.items():
            with self.subTest(name):
                self.assertEqual(sha256(body.encode()).hexdigest(), expected[name], body)
