"""Report requests admit work. Only the private worker may build or export it."""
from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse
from django.utils.timezone import now

from dashboards import test_notify as fixtures
from dashboards.reporting import queue, views
from dashboards.reporting.models import ReportJob
from organizations.models import Membership
from users.models import User


class ReportQueueTests(TestCase):
    setUp = fixtures.Notifications.setUp

    def request_report(self, **params):
        return self.client.get(reverse("reporting"), {
            "org": self.org.pk, "project": self.project.pk, **params,
        })

    def ready_report(self):
        self.assertEqual(self.request_report().status_code, 202)
        self.assertTrue(queue.run_next())
        return ReportJob.objects.get(kind="html", state="ready")

    def test_head_poll_and_invalid_requests_never_schedule_work(self):
        self.assertEqual(self.client.head(reverse("reporting")).status_code, 200)
        self.assertEqual(self.request_report(poll=uuid4()).status_code, 409)
        self.assertEqual(self.request_report(mode="unknown").status_code, 404)
        oversized = [self.project.pk] * (queue.MAX_PROJECTS + 1)
        self.assertEqual(self.request_report(project=oversized).status_code, 400)
        self.assertFalse(ReportJob.objects.exists())

    def test_drill_down_and_refresh_share_one_private_snapshot(self):
        with patch.object(views, "report", side_effect=AssertionError):
            response = self.request_report()
            self.assertEqual(response.status_code, 202)
            self.assertIn("no-store", response["Cache-Control"])
            job = ReportJob.objects.get()
            self.assertEqual(self.request_report(poll=job.pk).status_code, 202)
            self.assertEqual(self.request_report(detail="routes", page=2).status_code, 202)
        call_command("run_reports")
        job.refresh_from_db()
        self.assertEqual(job.state, "ready")
        self.assertNotIn(self.cve.cve_id.encode(), bytes(job.payload))
        with patch.object(views, "report", side_effect=AssertionError):
            self.assertEqual(self.request_report(poll=job.pk).status_code, 204)
            response = self.request_report(find=self.cve.cve_id)
            self.assertContains(response, self.cve.cve_id)
            self.assertEqual(self.request_report(detail="coverage").status_code, 200)
        self.assertEqual(ReportJob.objects.count(), 1)

    def test_ready_export_uses_same_snapshot_and_rechecks_project_access(self):
        source = self.ready_report()
        with patch.object(views, "report", side_effect=AssertionError), patch.object(views, "journal") as audit:
            self.assertEqual(self.request_report(format="xlsx").status_code, 202)
            export = ReportJob.objects.get(source=source, kind="xlsx")
            self.assertTrue(queue.run_next())
            self.assertEqual(self.request_report(format="xlsx", poll=export.pk).status_code, 204)
            audit.assert_not_called()
            response = self.request_report(format="xlsx")
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.content.startswith(b"PK"))
            self.assertIn("no-store", response["Cache-Control"])
            self.project.active = False
            self.project.save()
            self.assertEqual(self.request_report(format="xlsx").status_code, 404)
            self.assertEqual(self.request_report(poll=export.pk, format="xlsx").status_code, 404)
            self.assertEqual(self.request_report().status_code, 404)
            audit.assert_called_once()

    def test_membership_revoked_before_worker_claim(self):
        self.assertEqual(self.request_report().status_code, 202)
        self.member.delete()
        with patch.object(views, "report") as build:
            self.assertTrue(queue.run_next())
            build.assert_not_called()
        job = ReportJob.objects.get()
        self.assertEqual(job.state, "expired")
        self.assertFalse(job.payload)

    def test_another_owner_of_same_project_cannot_reuse_snapshot_or_poll(self):
        source = self.ready_report()
        other = User.objects.create(username="another-owner")
        Membership.objects.create(user=other, organization=self.org, role=Membership.OWNER, date_joined=now())
        self.client.force_login(other)
        self.assertEqual(self.request_report(poll=source.pk).status_code, 409)
        self.assertEqual(ReportJob.objects.count(), 1)
        self.assertEqual(self.request_report().status_code, 202)
        self.assertTrue(ReportJob.objects.filter(owner=other, state="queued").exists())

    def test_changed_selection_policy_and_expiry_require_new_snapshots(self):
        old = self.ready_report()
        self.policy.revision += 1
        self.policy.save()
        self.assertEqual(self.request_report(poll=old.pk).status_code, 409)
        self.assertEqual(self.request_report().status_code, 202)
        self.assertTrue(queue.run_next())
        current = ReportJob.objects.exclude(pk=old.pk).get(state="ready")
        ReportJob.objects.update(expires_at=now() - timedelta(seconds=1))
        self.assertEqual(self.request_report(poll=current.pk).status_code, 409)
        self.assertEqual(self.request_report().status_code, 202)
        self.assertTrue(queue.run_next())
        self.assertNotEqual(ReportJob.objects.get(state="ready").pk, current.pk)

    def test_pending_quota_rejects_new_work_but_allows_existing_status(self):
        for period in ("7d", "30d"):
            self.assertEqual(self.request_report(period=period).status_code, 202)
        busy = self.request_report(period="24h")
        self.assertEqual(busy.status_code, 429)
        self.assertIn("Retry-After", busy)
        self.assertEqual(self.request_report(period="7d").status_code, 202)
        self.assertEqual(ReportJob.objects.count(), 2)

    def test_size_limits_discard_partial_output_and_do_not_requeue(self):
        with patch.object(queue, "MAX_ROWS", 2):
            self.assertEqual(queue.bounded(range(2)), [0, 1])
            with self.assertRaises(queue.TooLarge):
                queue.bounded(range(3))
        self.assertEqual(self.request_report().status_code, 202)
        with patch.object(queue, "MAX_BYTES", 1):
            self.assertTrue(queue.run_next())
        self.assertEqual(self.request_report().status_code, 422)
        self.assertFalse(ReportJob.objects.get().payload)
        self.assertFalse(queue.run_next())

    def test_worker_failure_returns_retry_response_without_exception_details(self):
        self.assertEqual(self.request_report().status_code, 202)
        with patch.object(views, "report", side_effect=TimeoutError("private detail")):
            with self.assertLogs(queue.log, level="ERROR") as logs:
                self.assertTrue(queue.run_next())
        self.assertNotIn("private detail", "".join(logs.output))
        response = self.request_report()
        self.assertNotContains(response, "private detail", status_code=503)
        self.assertIn("Retry-After", response)
        self.assertFalse(ReportJob.objects.get().payload)
