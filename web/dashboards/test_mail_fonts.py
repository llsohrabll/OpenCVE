from email import policy
from email.parser import BytesParser
import os
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.staticfiles import finders
from django.core import mail
from django.template.loader import render_to_string
from django.test import RequestFactory, SimpleTestCase, override_settings

from dashboards.notify import render
from dashboards.test_severity import detailed, sample, target
from mail_styles import FAMILY, text_html
from monitoring import alerts
from organizations.utils import send_organization_invitation_email
from projects.utils import send_notification_confirmation_email
from users.adapters import AccountAdapter


ORIGIN = "https://cve.example.org"


@override_settings(WEB_BASE_URL=ORIGIN, ALLOWED_HOSTS=["cve.example.org"],
                   EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class MailFontTests(SimpleTestCase):
    def assert_fonts(self, html, origin=ORIGIN):
        self.assertIn("font-family:" + FAMILY, html)
        self.assertEqual(html.count("@font-face"), 2)
        for stem in ("Vazir", "Vazir-Bold"):
            for ext in ("woff2", "woff"):
                path = f"mailfonts/v16.1.0/{stem}.{ext}"
                self.assertIn(f'{origin}/static/{path}"', html)
                self.assertTrue(finders.find(path))
        self.assertNotIn("fonts.googleapis", html)
        self.assertNotIn("font-family:Roboto", html)

    def test_wire_format_and_preview(self):
        t = target("smtp")
        data = sample(9.8)
        draft = detailed()
        for message in (
            render.challenge(t.channel, t, "123456"),
            render.build(t, [(data, draft)], preview=True),
            render.build(t, [(data, None), (sample(7.5), None)], cadence="weekly"),
        ):
            wire = BytesParser(policy=policy.default).parsebytes(message.as_bytes())
            self.assertEqual(wire.get_content_type(), "multipart/alternative")
            self.assertTrue(wire.get_body(("plain",)).get_content().strip())
            self.assert_fonts(wire.get_body(("html",)).get_content())
            self.assertFalse(list(wire.iter_attachments()))
        preview = render_to_string("operations/notice_previews.html", dict(
            render.analysis.context(data, draft), provider="smtp"))
        self.assert_fonts(preview, "")

    def test_project_and_account_mail(self):
        self.assert_fonts(render_to_string("projects/emails/notification_try.html",
                                           {"web_url": ORIGIN, "vulnerabilities": {}}))
        org = SimpleNamespace(name="Organization")
        user = SimpleNamespace(username="reader", email="reader@example.org")
        request = RequestFactory().get("/", secure=True, HTTP_HOST="cve.example.org")
        send_organization_invitation_email(SimpleNamespace(organization=org, user=user), request)
        send_notification_confirmation_email(SimpleNamespace(
            configuration={"extras":{"email":user.email, "confirmation_token":"unit"}},
            project=SimpleNamespace(name="project", organization=org)), request)
        self.assertEqual(len(mail.outbox), 2)
        for msg in mail.outbox:
            self.assertTrue(msg.body)
            self.assert_fonts(msg.alternatives[0][0])
            self.assertIn('href="' + ORIGIN + '/', msg.alternatives[0][0])
        msg = AccountAdapter().render_mail("account/email/email_confirmation", user.email,
            dict(user=user, current_site=SimpleNamespace(name="Demo", domain="cve.example.org"),
                 activate_url=ORIGIN + "/confirm/"))
        self.assert_fonts(msg.alternatives[0][0])
        self.assertIn('href="' + ORIGIN + '/confirm/"', msg.alternatives[0][0])

    def test_health_and_untrusted_text(self):
        with patch.dict(os.environ, PUBLIC_URL=ORIGIN, HEALTH_EMAIL="ops@example.org",
                        SMTP_HOST="smtp.example.org", SMTP_USER="", SMTP_IMPLICIT_TLS="false",
                        SMTP_FROM="robot@example.org"), patch.object(alerts.smtplib, "SMTP") as smtp:
            alerts.email("test\n<unsafe>")
            msg = smtp.return_value.__enter__.return_value.send_message.call_args.args[0]
            self.assert_fonts(msg.get_body().get_content())
            self.assertIn("&lt;unsafe&gt;", msg.get_body().get_content())
            self.assertIn("<unsafe>", msg.get_body(("plain",)).get_content())
        html = text_html('test https://elsewhere.example.org/ <a href="x">', ORIGIN)
        self.assertNotIn('<a ', html)
        self.assertIn('&lt;a ', html)
