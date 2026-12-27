from django.template.loader import render_to_string
from django.test import SimpleTestCase, override_settings

from dashboards.ai import analysis, contract
from dashboards.notify import render
from dashboards.notify.models import Channel, Recipient
from dashboards.test_intelligence import detailed


def target(provider):
    channel = Channel(provider=provider, config={"sender": "alerts@example.org"})
    return Recipient(channel=channel, canonical="soc@example.org", address="soc@example.org")


def sample(score):
    return dict(contract.SAMPLE, cvss={"score": score, "version": "3.1"} if score is not None else None)


@override_settings(WEB_BASE_URL="https://cve.example.org")
class NotificationColorTests(SimpleTestCase):
    def test_cvss_boundaries_match_across_channels(self):
        for scores, color, marker, label in [
            (["9.0", 10], "#b91c32", "\U0001f534", "بحرانی"),
            (["7.0", 8.9], "#facc15", "\U0001f7e1", "زیاد"),
            (["4.0", 6.9], "#1856b5", "\U0001f535", "متوسط"),
            (["0.1", 3.9], "#14734b", "\U0001f7e2", "کم"),
            (["0.0", 0], "#475569", "\u26aa", "بدون شدت"),
            ([None, "invalid", "NaN", 11, -1], "#475569", "\u26aa", "نامشخص"),
        ]:
            for score in scores:
                with self.subTest(score=score):
                    data = sample(score)
                    items = [(data, detailed())]
                    msg = render.build(target("smtp"), items, preview=True)
                    self.assertTrue(str(msg["Subject"]).startswith(marker + " " + label))
                    html = msg.get_body().get_content()
                    self.assertIn('bgcolor="' + color + '"', html)
                    for body in [msg.get_body(("plain",)).get_content(),
                                 render.build(target("telegram"), items), render.build(target("bale"), items)]:
                        self.assertTrue(body.startswith(marker))
                        self.assertIn(label, body.splitlines()[0])
                        self.assertIn(data["cve_id"], body.splitlines()[0])
                        self.assertNotIn(detailed()["analysis_fa"], body)

    def test_preview_uses_the_mime_template_and_escapes_text(self):
        data = sample("7.5")
        draft = dict(detailed(), summary_fa="بررسی Gateway 4.2.3 <script>alert(1)</script>")
        ctx = analysis.context(data, draft)
        preview = render_to_string("operations/notice_previews.html", dict(ctx, provider="smtp"))
        email = render.build(target("smtp"), [(data, draft)], preview=True).get_body().get_content()
        for html in (email, preview):
            self.assertIn(render_to_string("operations/notice_email.html", ctx).strip(), html)
            self.assertIn('bgcolor="#facc15"', html)
            self.assertIn('color:#362900', html)
            self.assertIn('<bdi dir="ltr">4.2.3</bdi>', html)
            self.assertNotIn("<script>", html)
            self.assertNotIn(draft["analysis_fa"], html)
        self.assertIn("&lt;", email)

    def test_kev_correction_and_mixed_digest(self):
        urgent = dict(sample(4), kev={"dateAdded": "2099-01-03"})
        withdrawn = dict(sample(10), record_status="withdrawn")
        items = [(sample(9), detailed()), (urgent, None), (withdrawn, None)]
        msg = render.build(target("smtp"), items, preview=True)
        for color in ("#b91c32", "#1856b5", "#475569"):
            self.assertIn('bgcolor="' + color + '"', msg.get_body().get_content())
        for provider in ("telegram", "bale"):
            chat = render.build(target(provider), items)
            self.assertLessEqual(len(chat), 900)
            self.assertIn("\U0001f535 شدت متوسط", chat)
            self.assertIn("CISA KEV", chat)
            self.assertIn("\u26aa اصلاحیه", chat)
            self.assertEqual(chat.count("\U0001f534"), 1)

    def test_verification_is_neutral(self):
        t = target("smtp")
        msg = render.challenge(t.channel, t, "123456")
        self.assertNotIn("#b91c32", msg.get_body().get_content())
        self.assertNotIn("CVSS", msg.get_body().get_content())
