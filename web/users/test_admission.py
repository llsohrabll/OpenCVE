"""Local-only fixture tests for browser sign-in, MFA, staff and Basic clients."""
import base64
from ipaddress import ip_address
from unittest.mock import patch

from allauth.account.models import EmailAddress
from allauth.mfa.totp.internal import auth as totp
from django.contrib.auth import SESSION_KEY, get_user_model
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import resolve, reverse
from django.utils import timezone

from users.admission import BrowserCheck, staff_entry
from users.login_protection import policy
from users.models import LoginChallenge


@override_settings(
    LOGIN_PROTECTION_KEY="test-only-fixture-key-never-a-runtime-secret",
    PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"],
    ENABLE_ONBOARDING=False,
)
class LocalSignInTests(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.user = get_user_model().objects.create_user(
            username="fixture-staff", email="staff@example.invalid",
            password="local-fixture", is_staff=True, is_superuser=True,
        )
        EmailAddress.objects.create(
            user=self.user, email=self.user.email, verified=True, primary=True
        )
        self.client = Client(enforce_csrf_checks=True)
        self.url = "/login/"
        self.client.get(self.url)

    def send(self, data, path=None):
        token = self.client.cookies["csrftoken"].value
        return self.client.post(path or self.url, data, HTTP_X_CSRFTOKEN=token)

    def issue(self, path=None, mode="image", form_id=""):
        # Capture a single test answer entirely inside the disposable process.
        with patch("users.admission.render_challenge") as renderer:
            renderer.return_value = {"mode": mode}
            response = self.send({
                "security_action": "issue", "challenge_mode": mode, "challenge_form": form_id,
            }, path)
        self.assertEqual(response.status_code, 200)
        item = response.context["challenge"]
        fields = {"challenge_form": item.form_id, "challenge_handle": item.handle}
        answer = renderer.call_args.args[0]
        if mode == "objects":
            fields.update({f"challenge_object_{i}": digit for i, digit in enumerate(answer)})
        else:
            fields["challenge_answer"] = answer
        return fields

    def sign_in(self, fields, path=None, **extra):
        data = {"login": self.user.username, "password": "local-fixture", **fields, **extra}
        return self.send(data, path)

    def test_inventory_and_csrf(self):
        for url in ("/login/", "/settings/login/", "/settings/reauthenticate/"):
            self.assertTrue(issubclass(resolve(url).func.view_class, BrowserCheck))
        self.assertEqual(resolve("/admin/login/").func, staff_entry)
        self.assertEqual(self.client.post(self.url, {"security_action": "issue"}).status_code, 403)
        self.assertFalse(LoginChallenge.objects.exists())
        fields = self.issue()
        self.assertEqual(self.client.post(self.url, fields).status_code, 403)
        self.assertEqual(LoginChallenge.objects.count(), 1)
        self.assertNotIn(SESSION_KEY, self.client.session)

    def test_login_username_and_session_rotation(self):
        fields = self.issue()
        self.issue()
        before = self.client.session.session_key
        response = self.sign_in(fields, next="/admin/")
        self.assertRedirects(response, "/admin/", fetch_redirect_response=False)
        self.assertNotEqual(before, self.client.session.session_key)
        self.assertEqual(self.client.session[SESSION_KEY], str(self.user.pk))
        self.assertFalse(LoginChallenge.objects.exists())
        self.assertEqual(self.client.get("/admin/").status_code, 200)

    def test_verified_email_alias_and_object_mode(self):
        path = "/settings/login/"
        response = self.sign_in(self.issue(path, "objects"), path, login=self.user.email)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.session[SESSION_KEY], str(self.user.pk))

    def test_before_admission_never_binds_credentials(self):
        with patch("users.forms.LoginForm.is_valid") as evaluate:
            for path in ("/login/", "/settings/login/"):
                self.assertEqual(self.sign_in({}, path).status_code, 400)
                fields = self.issue(path)
                self.assertEqual(self.sign_in(fields, path, challenge_answer="").status_code, 400)
            self.assertEqual(self.send({}, "/admin/login/").status_code, 405)
            evaluate.assert_not_called()
        self.assertNotIn(SESSION_KEY, self.client.session)

    def test_interrupted_backend_burns_grant(self):
        fields = self.issue()
        with patch("users.forms.LoginForm.is_valid", side_effect=RuntimeError) as evaluate:
            self.assertEqual(self.sign_in(fields).status_code, 503)
            self.assertEqual(self.sign_in(fields).status_code, 400)
            evaluate.assert_called_once()
        self.assertNotIn(SESSION_KEY, self.client.session)

    def test_wrong_password_is_generic_and_replaced(self):
        fields = self.issue()
        for login in (self.user.username, "unknown-fixture"):
            with patch("users.admission.render_challenge", return_value={"mode": "image"}):
                result = self.sign_in(fields, login=login, password="synthetic-wrong")
                self.assertContains(result, "Sign-in was unsuccessful", status_code=400)
                self.assertNotIn(b"synthetic-wrong", result.content)
                self.assertNotIn(fields["challenge_handle"].encode(), result.content)
            fields = self.issue()
        self.assertNotIn(SESSION_KEY, self.client.session)

    def test_mfa_required_and_offline_completion(self):
        secret = totp.generate_totp_secret()
        totp.TOTP.activate(self.user, secret)
        path = reverse("mfa_authenticate")
        with patch("socket.getaddrinfo", side_effect=AssertionError("unexpected external lookup")):
            response = self.sign_in(self.issue())
            self.assertIn(path, response.url)
            self.assertNotIn(SESSION_KEY, self.client.session)
            self.assertEqual(self.client.get(path).status_code, 200)
            counter = int(timezone.now().timestamp()) // 30
            code = totp.format_hotp_value(totp.hotp_value(secret, counter))
            response = self.send({"code": code}, path)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.session[SESSION_KEY], str(self.user.pk))

    def test_staff_health_redirection_and_nonstaff_denied(self):
        url = reverse("system_health")
        self.assertIn("/admin/login/", self.client.get(url).url)
        self.assertIn("/login/", self.client.get("/admin/login/", {"next": url}).url)
        self.assertEqual(self.sign_in(self.issue(), next=url).url, url)
        self.assertEqual(self.client.get(url).status_code, 200)
        self.user.is_staff = False
        self.user.is_superuser = False
        self.user.save()
        self.assertEqual(self.client.get("/admin/login/").status_code, 403)
        self.assertNotEqual(self.client.get(url).status_code, 200)

    def test_password_confirmation_requires_fresh_session_bound_check(self):
        self.client.force_login(self.user)
        path = reverse("account_reauthenticate")
        self.assertEqual(self.client.get(path).status_code, 200)
        with patch("users.adapters.AccountAdapter.reauthenticate") as evaluate:
            self.assertEqual(self.send({"password": "local-fixture"}, path).status_code, 400)
            evaluate.assert_not_called()
        result = self.send({**self.issue(path), "password": "local-fixture"}, path)
        self.assertEqual(result.status_code, 302)
        self.assertEqual(self.client.session[SESSION_KEY], str(self.user.pk))

    def test_safe_degradation_and_private_headers(self):
        for path in (self.url, "/settings/login/"):
            response = self.client.get(path)
            self.assertContains(response, "nw-login")
            self.assertIn("no-store", response["Cache-Control"])
            self.assertIn("media-src 'self' data:", response["Content-Security-Policy"])
            self.assertFalse(LoginChallenge.objects.exists())
        with self.settings(LOGIN_PROTECTION_KEY=""):
            result = self.send({"security_action": "issue"})
            self.assertEqual(result.status_code, 503)
            self.assertIn("Retry-After", result)
        with patch("users.admission.render_challenge", side_effect=OSError("private-sentinel")):
            result = self.send({"security_action": "issue"})
            self.assertEqual(result.status_code, 503)
            self.assertNotIn(b"private-sentinel", result.content)
        self.assertFalse(LoginChallenge.objects.exists())

    @override_settings(LOGIN_COMPOSE_PROXY=True)
    def test_only_verified_nginx_peer_controls_address(self):
        with patch("users.admission._gateway_peers", return_value={ip_address("192.0.2.1")}):
            for source, expected in (("192.0.2.1", "192.0.2.5"), ("192.0.2.9", "192.0.2.9")):
                response = self.client.get(
                    self.url, REMOTE_ADDR=source, HTTP_X_REAL_IP="192.0.2.5",
                    HTTP_X_FORWARDED_FOR="192.0.2.6",
                )
                self.assertEqual(response.wsgi_request.nw_client_ip, expected)

    def test_one_password_decision_for_known_user_and_alias(self):
        User = get_user_model()
        original = User.check_password
        for identifier in (self.user.username, self.user.email):
            fields = self.issue()
            with patch.object(User, "check_password", autospec=True, side_effect=original) as check:
                response = self.sign_in(fields, login=identifier, password="synthetic-wrong")
                self.assertEqual(response.status_code, 400)
                check.assert_called_once()

    def test_inactive_account_uses_same_message(self):
        self.user.is_active = False
        self.user.save()
        response = self.sign_in(self.issue())
        self.assertContains(response, "Sign-in was unsuccessful", status_code=400)
        self.assertNotIn(SESSION_KEY, self.client.session)

    def test_machine_client_uses_account_budget_without_browser_session(self):
        raw = base64.b64encode(b"fixture-staff:local-fixture").decode()
        with patch.object(policy, "reserve", wraps=policy.reserve) as reserve:
            result = self.client.get("/api/cve", HTTP_AUTHORIZATION="Basic " + raw)
            self.assertEqual(result.status_code, 200)
            reserve.assert_called_once()
        self.assertNotIn(SESSION_KEY, self.client.session)
