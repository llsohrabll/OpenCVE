"""Isolated policy fixtures. No credential backend or external service is used."""

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from unittest.mock import patch

from allauth.account.models import EmailAddress
from django.contrib.auth import SESSION_KEY
from django.contrib.sessions.backends.db import SessionStore
from django.db import connections, transaction
from django.test import RequestFactory, TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from organizations.models import Membership, Organization, OrganizationAPIToken
from users.login_protection import policy
from users.login_protection.models import LoginChallenge, LoginWindow
from users.models import User


def browser(session_key=None, ip="192.0.2.1"):
    request = RequestFactory().post("/", REMOTE_ADDR=ip)
    request.session = SessionStore(session_key)
    return request


def verify(request, item, answer=None, purpose="login", mode="image"):
    policy.consume(
        request, purpose, item.form_id, item.handle,
        item.media if answer is None else answer, mode=mode,
    )


def issue(request, purpose="login", **kwargs):
    # The fixture captures the answer in memory instead of rendering real media.
    return policy.issue(request, purpose, lambda digits: digits, **kwargs)


@override_settings(LOGIN_PROTECTION_KEY="fixture" * 8, LOGIN_PROTECTION_EPOCH="fixture")
class LoginPolicyTests(TestCase):
    def setUp(self):
        self.request = browser()
        self.now = timezone.now()
        clock = patch.object(policy, "_now", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.user = User.objects.create(username="sample", email="sample@example.invalid")

    def denied(self, code, function, *args, **kwargs):
        with self.assertRaises(policy.Denied) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)

    def test_expiry_and_exact_boundary(self):
        item = issue(self.request)
        self.assertEqual(item.expires_at, self.now + timedelta(seconds=120))
        self.advance(119.99)
        verify(self.request, item)
        for seconds in (120, 121):
            item = issue(self.request)
            self.advance(seconds)
            with patch.object(policy, "prune"):
                self.denied("expired", verify, self.request, item)
        self.assertFalse(LoginChallenge.objects.exists())
        item = issue(self.request, extended=True)
        self.assertEqual(item.expires_at, self.now + timedelta(minutes=20))

    def test_one_use_even_for_incorrect_or_incomplete_answers(self):
        for answer in ("", "١۲3", "1234.5", "０１２３４５", "wrong"):
            item = issue(self.request)
            self.denied("invalid", verify, self.request, item, answer)
            self.assertFalse(LoginChallenge.objects.exists())
        self.denied("limited", issue, self.request, mode="objects")
        self.advance(59)
        self.denied("limited", issue, self.request)
        self.advance(1)
        verify(self.request, issue(self.request, mode="objects"), mode="objects")

    def test_leading_zero_persian_arabic_indic_and_single_use(self):
        with patch.object(policy.secrets, "randbelow", return_value=12345):
            item = issue(self.request)
        self.assertEqual(item.media, "012345")
        record = LoginChallenge.objects.get()
        self.assertNotEqual(record.handle_hash, item.handle)
        self.assertNotEqual(record.verifier, item.media)
        verify(self.request, item, "۰١۲3٤5")
        self.denied("invalid", verify, self.request, item)

    def test_form_refresh_and_session_scope(self):
        a, b = issue(self.request), issue(self.request)
        replacement = issue(self.request, form_id=a.form_id, mode="audio")
        self.denied("invalid", verify, self.request, a)
        self.denied("invalid", verify, browser(), b)
        self.denied("invalid", verify, self.request, b, purpose="reauthenticate")
        self.denied(
            "invalid", policy.consume, self.request, "login", b.form_id,
            replacement.handle, replacement.media,
        )
        verify(self.request, b)
        verify(self.request, replacement, mode="audio")

    def test_variant_mismatch_consumes_only_this_handle(self):
        item = issue(self.request, mode="objects")
        self.denied("invalid", verify, self.request, item, mode="image")
        self.denied("invalid", verify, self.request, item, mode="objects")
        self.assertFalse(LoginChallenge.objects.exists())

    def test_generation_rotation_and_session_retirement(self):
        item = issue(self.request)
        with override_settings(LOGIN_PROTECTION_EPOCH="new deployment"):
            self.denied("invalid", verify, self.request, item)
        item = issue(self.request)
        self.request.session.cycle_key()
        self.denied("invalid", verify, self.request, item)
        policy.complete(self.user, self.request)
        self.assertFalse(LoginChallenge.objects.exists())
        item = issue(self.request)
        policy.revoke(self.request)
        self.denied("invalid", verify, self.request, item)

    def test_form_capacity_and_rolling_issuance(self):
        item = issue(self.request)
        issue(self.request)
        issue(self.request)
        self.denied("limited", issue, self.request)
        for _ in range(3):
            item = issue(self.request, form_id=item.form_id)
        self.denied("limited", issue, self.request, form_id=item.form_id)
        self.advance(60)
        issue(self.request, form_id=item.form_id)
        self.assertEqual(LoginChallenge.objects.count(), 3)

    def test_missing_key_unavailable_renderer_and_clock_regression(self):
        with override_settings(LOGIN_PROTECTION_KEY=""):
            self.denied("unavailable", issue, self.request)
            with self.assertLogs(policy.log, level="ERROR"):
                self.assertFalse(policy.readiness()["configured"])
        item = issue(self.request)
        self.denied(
            "unavailable", policy.issue, self.request, "login", lambda _: None,
            form_id=item.form_id,
        )
        verify(self.request, item)
        item = issue(self.request)
        self.advance(-10)
        self.denied("unavailable", verify, self.request, item)

    def test_health_checks_never_mint_or_consume(self):
        self.assertTrue(policy.readiness()["ready"])
        self.assertFalse(LoginChallenge.objects.exists())
        self.assertFalse(LoginWindow.objects.exists())
        item = issue(self.request)
        self.assertEqual(policy.readiness()["challenges"], 1)
        verify(self.request, item)
        issue(self.request)
        self.advance(1800)
        self.assertEqual(policy.readiness()["stale"], 1)
        self.assertFalse(LoginChallenge.objects.exists())
        self.assertFalse(LoginWindow.objects.exists())

    def test_five_failures_hold_alias_and_existing_cooldown_does_not_extend(self):
        EmailAddress.objects.create(
            user=self.user, email="alias@example.invalid", verified=True
        )
        for name in ("sample", "Sample", "sample@example.invalid", "alias@example.invalid", "sample"):
            policy.failure(policy.reserve(self.request, name))
        other = browser(ip="192.0.2.2")
        verify(other, issue(other))
        self.assertEqual(
            self.denied("limited", policy.reserve, other, "alias@example.invalid").retry_after,
            60,
        )
        self.advance(59)
        self.assertEqual(self.denied("limited", policy.reserve, other, "sample").retry_after, 1)
        self.advance(1)
        policy.failure(policy.reserve(other, "sample"))
        self.assertEqual(self.denied("limited", policy.reserve, other, "sample").retry_after, 120)
        policy.release(policy.reserve(other, "another-user"))

    def test_hold_upper_boundary_and_rolling_window(self):
        for count in range(5, 11):
            with self.subTest(count=count):
                name = f"synthetic-{count}"
                ticket = policy.reserve(self.request, name)
                LoginWindow.objects.filter(key=ticket.key).update(
                    events=[self.now.timestamp()] * (count - 1)
                )
                policy.failure(ticket)
                wait = min(900, 60 * 2 ** (count - 5))
                self.advance(wait - 1)
                self.denied("limited", policy.reserve, self.request, name)
                self.advance(1)
                policy.release(policy.reserve(self.request, name))

    def test_password_acceptance_does_not_clear_prior_failures_until_login(self):
        for _ in range(4):
            policy.failure(policy.reserve(self.request, "sample"))
        policy.release(policy.reserve(self.request, "sample"))
        policy.failure(policy.reserve(self.request, "sample"))
        self.denied("limited", policy.reserve, self.request, "sample")
        policy.complete(self.user, self.request)
        policy.release(policy.reserve(self.request, "sample", user=self.user))

    def test_expired_evaluation_counts_once_and_late_resolution_fails_closed(self):
        ticket = policy.reserve(self.request, "sample")
        self.denied("limited", policy.reserve, self.request, "sample")
        self.advance(91)
        self.assertEqual(policy.readiness()["abandoned"], 1)
        current = policy.reserve(self.request, "sample")
        self.denied("unavailable", policy.failure, ticket)
        policy.release(current)
        self.assertEqual(len(LoginWindow.objects.get(key=ticket.key).events), 1)
        self.denied("unavailable", policy.release, current)

    def test_prevalidated_client_address_only(self):
        with patch.dict(policy._BUDGETS, {"issue": (1, 5)}):
            self.request.META["HTTP_X_FORWARDED_FOR"] = "192.0.2.31"
            issue(self.request)
            other = browser()
            other.META["HTTP_X_REAL_IP"] = "192.0.2.32"
            self.denied("limited", issue, other)
            other.nw_client_ip = "192.0.2.32"
            issue(other)

    def test_inconsistent_reservation_and_corrupt_history_fail_closed(self):
        ticket = policy.reserve(self.request, "sample")
        window = LoginWindow.objects.filter(key=ticket.key)
        window.update(reservation_hash="")
        self.denied("unavailable", policy.reserve, self.request, "sample")
        with self.assertLogs(policy.log, level="ERROR"):
            self.assertFalse(policy.readiness()["ready"])
        window.update(reserved_until=None, events={})
        self.denied("unavailable", policy.reserve, self.request, "sample")

    def test_full_window_holds_even_after_shorter_pause_ended(self):
        ticket = policy.reserve(self.request, "sample")
        policy.release(ticket)
        recent = [self.now.timestamp()] * 10
        LoginWindow.objects.filter(key=ticket.key).update(
            events=recent, paused_until=self.now - timedelta(seconds=1),
        )
        self.advance(899)
        self.denied("limited", policy.reserve, self.request, "sample")
        self.advance(1)
        policy.release(policy.reserve(self.request, "sample"))

    def test_clock_outage_rejects_new_work_without_exposing_diagnostics(self):
        with patch.object(policy, "_now", side_effect=RuntimeError("test-sentinel")):
            with self.assertLogs(policy.log, level="ERROR") as messages:
                self.denied("unavailable", issue, self.request)
                self.assertFalse(policy.readiness()["ready"])
            self.assertNotIn("test-sentinel", str(messages.output))
        self.assertFalse(LoginChallenge.objects.exists())

    def test_canonical_principal_matches_login_and_reauthentication(self):
        EmailAddress.objects.create(
            user=self.user, email="alias@example.invalid", verified=True
        )
        keys = set()
        for login in ("Sample", "SAMPLE@example.invalid", "alias@example.invalid"):
            ticket = policy.reserve(browser(), login)
            self.assertEqual(ticket.user, self.user)
            self.assertNotIn(login, repr(ticket))
            keys.add(ticket.key)
            policy.release(ticket)
        reauth = policy.reserve(browser(), "", user=self.user)
        self.assertEqual(keys, {reauth.key})
        self.assertEqual(reauth.user, self.user)
        policy.release(reauth)
        unknown = policy.reserve(browser(), "unrecognized")
        self.assertIsNone(unknown.user)
        self.assertNotIn(unknown.key, keys)
        policy.release(unknown)
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        inactive = policy.reserve(browser(), self.user.username)
        self.assertEqual(inactive.user.pk, self.user.pk)
        self.assertFalse(inactive.user.is_active)
        policy.release(inactive)

    def test_ambiguous_username_and_email_cannot_charge_either_account(self):
        User.objects.create(username=self.user.email)
        self.denied("invalid", policy.reserve, self.request, self.user.email)
        self.assertFalse(LoginWindow.objects.filter(reserved_until__isnull=False).exists())

    def test_account_shared_across_independent_network_budgets(self):
        with patch.dict(policy._BUDGETS, {"password": (1, 10)}):
            for i in range(5):
                source = browser(ip=f"192.0.2.{i+1}")
                name = self.user.username if i % 2 else self.user.email
                ticket = policy.reserve(source, name)
                policy.failure(ticket)
                self.denied("limited", policy.reserve, source, "other")
            outside = browser(ip="192.0.2.99")
            self.denied("limited", policy.reserve, outside, "", user=self.user)
            result = LoginWindow.objects.get(key=ticket.key)
            self.assertEqual(len(result.events), 5)
            self.assertEqual(result.paused_until, self.now + timedelta(seconds=60))

    def test_two_employees_share_source_limit_only(self):
        other = User.objects.create(username="second", email="second@example.invalid")
        for _ in range(4):
            policy.failure(policy.reserve(self.request, "sample"))
        self.advance(61)
        with patch.dict(policy._BUDGETS, {"password": (2, 8)}):
            policy.failure(policy.reserve(browser(), "sample"))
            second = policy.reserve(browser(), other.username)
            policy.failure(second)
            self.denied("limited", policy.reserve, browser(), other.username)
            independent = browser(ip="192.0.2.2")
            policy.release(policy.reserve(independent, other.email))
            self.denied("limited", policy.reserve, independent, "sample")
            self.assertEqual(len(LoginWindow.objects.get(key=second.key).events), 1)

    def test_final_success_preserves_independent_network_and_user_limits(self):
        other = User.objects.create(username="colleague")
        with patch.dict(policy._BUDGETS, {"password": (3, 5)}):
            a = policy.reserve(self.request, self.user.username)
            policy.failure(a)
            b = policy.reserve(browser(), other.username)
            policy.failure(b)
            policy.release(policy.reserve(self.request, self.user.username))
            self.assertEqual(len(LoginWindow.objects.get(key=a.key).events), 1)
            policy.complete(self.user, self.request)
            self.assertEqual(LoginWindow.objects.get(key=a.key).events, [])
            self.assertEqual(len(LoginWindow.objects.get(key=b.key).events), 1)
            self.denied("limited", policy.reserve, browser(), other.username)

    def test_challenge_errors_never_spend_a_password_attempt(self):
        account = policy.reserve(self.request, self.user.username)
        policy.failure(account)
        before = LoginWindow.objects.get(key=account.key)
        for mode in ("image", "objects", "image", "objects", "image"):
            item = issue(self.request, mode=mode)
            self.denied("invalid", verify, self.request, item, "!", mode=mode)
        self.denied("limited", issue, self.request, mode="audio")
        after = LoginWindow.objects.get(key=account.key)
        self.assertEqual(after.events, before.events)
        self.assertEqual(after.paused_until, before.paused_until)

    @override_settings(SECURE_SSL_REDIRECT=False)
    def test_browser_cooldown_blocks_basic_but_scoped_token_is_independent(self):
        org = Organization.objects.create(name="OfflineLab")
        Membership.objects.create(
            user=self.user, organization=org, role=Membership.OWNER, date_joined=self.now
        )
        token = OrganizationAPIToken.create_token(
            org, "catalog-test", None, self.user, access_mode="read", scopes=["catalog:read"]
        )
        for _ in range(5):
            ticket = policy.reserve(browser(), self.user.email)
            policy.failure(ticket)
        prior = LoginWindow.objects.get(key=ticket.key)
        header = "Basic " + base64.b64encode(b"sample:fixture").decode()
        with patch("rest_framework.authentication.BasicAuthentication.authenticate_credentials") as backend:
            response = self.client.get("/api/cve", HTTP_AUTHORIZATION=header)
            self.assertEqual(response.status_code, 429)
            backend.assert_not_called()
        bearer = {"HTTP_AUTHORIZATION": "Bearer " + token}
        with patch.object(policy, "reserve", side_effect=AssertionError("password evaluation")):
            self.assertEqual(self.client.get("/api/v2/cves", **bearer).status_code, 200)
            self.assertEqual(self.client.get("/api/v2/docs/", **bearer).status_code, 403)
        after = LoginWindow.objects.get(key=ticket.key)
        self.assertEqual(after.events, prior.events)
        self.assertEqual(after.paused_until, prior.paused_until)
        self.assertNotIn(SESSION_KEY, self.client.session)

    def test_secret_rotation_keeps_throttle_history(self):
        for _ in range(5):
            policy.failure(policy.reserve(self.request, "sample"))
        item = issue(self.request)
        with override_settings(LOGIN_PROTECTION_KEY="rotated" * 8):
            self.denied("invalid", verify, self.request, item)
            self.denied("limited", policy.reserve, self.request, "sample")


@override_settings(LOGIN_PROTECTION_KEY="concurrency" * 5)
class LoginConcurrencyTests(TransactionTestCase):
    def race(self, operation):
        barrier = Barrier(2)

        def worker():
            try:
                barrier.wait(timeout=10)
                operation()
                return "accepted"
            except policy.Denied as exc:
                return exc.code
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=2) as pool:
            return sorted(pool.map(lambda _: worker(), range(2)))

    def test_concurrent_claim_and_durable_consumption(self):
        request = browser()
        item = issue(request)
        request.session.save()
        key = request.session.session_key
        self.assertEqual(
            self.race(lambda: verify(browser(key), item)), ["accepted", "invalid"]
        )
        self.assertFalse(LoginChallenge.objects.exists())

    def test_only_one_pending_evaluation(self):
        for _ in range(4):
            policy.failure(policy.reserve(browser(), "fixture"))
        self.assertEqual(
            self.race(lambda: policy.reserve(browser(), "fixture")),
            ["accepted", "limited"],
        )
        self.assertEqual(policy.readiness()["pending"], 1)

    def test_pending_decision_does_not_hold_a_database_lock(self):
        ticket = policy.reserve(browser(), "fixture")

        def inspect():
            try:
                with transaction.atomic():
                    return LoginWindow.objects.select_for_update(nowait=True).get(
                        key=ticket.key
                    ).reserved_until
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=1) as pool:
            self.assertIsNotNone(pool.submit(inspect).result(timeout=10))
        policy.release(ticket)
