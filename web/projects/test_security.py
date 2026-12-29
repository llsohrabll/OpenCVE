"""Regression tests use an isolated PostgreSQL test database and synthetic data."""
import ast
import json
from importlib import import_module
from pathlib import Path
import re
from uuid import uuid4

from django.core.exceptions import ValidationError
from django.db import connection
from django.template import Context, Template
from django.test import TestCase, override_settings
from django.urls import Resolver404, resolve
from django.utils.timezone import now

from cves.models import Cve
from dashboards import public_overview
from opencve.api.v2.serializers import ReportDetailSerializer
from organizations.models import Membership, Organization, OrganizationAPIToken
from projects.models import Automation, CveComment, CveTracker, Notification, Project
from projects.services.automations import (
    validate_and_normalize_automation_write,
    validate_automation_configuration,
)
from projects.services.projects import validate_project_name
from projects.services.subscriptions import project_in_scope_trackers
from users.models import User


@override_settings(SECURE_SSL_REDIRECT=False, PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class SecurityTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Example")
        self.user = User.objects.create(username="analyst")
        self.owner = Membership.objects.create(
            user=self.user, organization=self.org, role="owner", date_joined=now()
        )
        self.project = Project.objects.create(
            organization=self.org, name="Main",
            subscriptions={"vendors": ["sample"], "products": []},
        )
        self.cve = Cve.objects.create(cve_id="CVE-2025-1111", vendors=["sample"], created_at=now())
        self.base = "/api/v2/organizations/Example"

    def auth(self, *scopes):
        token = OrganizationAPIToken.create_token(
            self.org, str(uuid4()), None, self.user, access_mode="write", scopes=list(scopes)
        )
        return {"HTTP_AUTHORIZATION": "Bearer " + token}

    def test_audit_configuration_never_falls_back_to_raw_data(self):
        from organizations.auditlog import _format_notification_configuration_value as summary
        self.assertNotIn("sensitive-example", summary("sensitive-example"))
        text = summary(json.dumps({"extras": {"headers": {"Test": "sensitive-example"},
                                              "url": "https://example.org/sensitive-example"}}))
        self.assertNotIn("sensitive-example", text)

    def test_release_checks_match_console(self):
        from django.core.management import call_command
        from io import StringIO

        public_overview._recent = None
        self.addCleanup(setattr, public_overview, "_recent", None)
        call_command("verify_stack", stdout=StringIO())

    def test_api_and_template_only_keep_strong(self):
        summary = "<strong>Summary</strong> <em>sample</em> & notes"
        expected = "<strong>Summary</strong> &lt;em&gt;sample&lt;/em&gt; &amp; notes"
        template = Template("{% load opencve_extras %}{{ summary|sanitize_ai_summary|linebreaksbr }}")
        self.assertEqual(template.render(Context({"summary": summary})), expected)
        report = type("Report", (), {"ai_summary": summary})
        self.assertEqual(ReportDetailSerializer.get_ai_summary(report), {"html": expected})

    def test_project_validator_and_template_data(self):
        validate_project_name("Example-123")
        for value in ("some.name", "two words", "name\n", "a_b"):
            with self.assertRaises(ValidationError):
                validate_project_name(value)
        sample = json.dumps({"name": "a<b & c>d"})
        out = Template('JSON.parse("{{ data|escapejs }}")').render(Context({"data": sample}))
        self.assertNotIn("<", out)
        self.assertNotIn("&", out)
        self.assertEqual(json.loads(out[11:-1]), sample)

    def test_member_token_scope_and_privileged_roles(self):
        url = self.base + "/members"
        self.assertEqual(self.client.get(url, **self.auth("catalog:read")).status_code, 403)
        self.assertEqual(self.client.get("/api/organizations", **self.auth("catalog:read")).status_code, 403)
        self.assertEqual(self.client.get("/api/organizations", **self.auth("org:read")).status_code, 200)
        auth = self.auth("members:write")
        self.assertEqual(self.client.get(url, **auth).status_code, 200)
        for role in ("admin", "owner"):
            response = self.client.post(url, {"role": role, "email": "analyst@example.org"},
                                        content_type="application/json", **auth)
            self.assertEqual(response.status_code, 400)
        target = url + "/" + str(self.owner.pk)
        self.assertEqual(self.client.patch(target, {"role": "member"},
                                           content_type="application/json", **auth).status_code, 400)
        self.assertEqual(self.client.delete(target, **auth).status_code, 400)
        self.owner.refresh_from_db()
        self.assertEqual(self.owner.role, "owner")
        self.assertEqual(Membership.objects.count(), 1)

    def test_api_writes_validate_names_and_email(self):
        url = self.base + "/projects"
        response = self.client.post(url, {"name": "two words"}, content_type="application/json",
                                    **self.auth("projects:write"))
        self.assertEqual(response.status_code, 400)
        url += "/Main/notifications"
        auth = self.auth("notifications:write")
        response = self.client.post(url, {"name": "notice", "type": "email",
                                    "configuration": {"email": "invalid"}},
                                    content_type="application/json", **auth)
        self.assertEqual(response.status_code, 400)
        item = Notification.objects.create(project=self.project, name="pending", type="email",
            is_enabled=False, configuration={"extras": {"email": "a@example.org", "confirmation_token": "pending"}})
        response = self.client.patch(url + "/pending", {"is_enabled": True},
                                     content_type="application/json", **auth)
        self.assertEqual(response.status_code, 400)
        item.refresh_from_db()
        self.assertFalse(item.is_enabled)

    def test_automation_shape_references_and_partial_writes(self):
        root = {"operator": "OR", "children": []}
        config = {"triggers": ["cve_enters_project"], "conditions": root,
                  "actions": [{"type": "change_status", "value": "resolved"}]}
        def validate(data):
            return validate_automation_configuration(data, trigger_type="alert", project=self.project)
        self.assertEqual(validate(config), config)
        invalid = {"type": "cvss_gte", "value": None}
        for data in (
            dict(config, conditions={"operator": "AND", "children": []}),
            dict(config, conditions={"operator": "OR", "children": [
                {"operator": "AND", "children": [invalid]}]}),
            dict(config, actions=[{"type": "send_notification", "value": str(uuid4())}]),
            dict(config, actions=[{"type": "assign_user", "value": uuid4().hex}]),
            dict(config, triggers=["unknown"]), dict(config, unexpected=True),
        ):
            with self.assertRaises(ValidationError):
                validate(data)
        rule = Automation.objects.create(project=self.project, name="alerts", configuration=config)
        with self.assertRaises(ValidationError) as raised:
            validate_and_normalize_automation_write({"trigger_type": "report"}, project=self.project,
                                                    instance=rule, partial=True)
        self.assertIn("trigger_type", raised.exception.message_dict)
        rule.configuration = dict(config, actions=[])
        with self.assertRaises(ValidationError):
            validate_and_normalize_automation_write({"is_enabled": True}, project=self.project,
                                                    instance=rule, partial=True)

    def test_migration_idempotence(self):
        normalize = import_module("projects.migrations.0013_normalize_automation_conditions").normalize_conditions
        leaf = {"type": "cvss_gte", "value": 7}
        data = normalize(leaf)
        self.assertEqual(data, {"operator": "OR", "children": [{"operator": "AND", "children": [leaf]}]})
        self.assertIsNone(normalize(data))

    def test_active_subscriptions_bound_tracker_updates(self):
        self.client.force_login(self.user)
        url = "/org/Example/projects/Main/"
        data = {"cve_id": self.cve.cve_id, "status": "resolved", "body": "Review"}
        def post(action):
            return self.client.post(url + action, data, content_type="application/json")
        self.assertEqual(post("update-cve-status").status_code, 200)
        self.assertEqual(project_in_scope_trackers(self.project).count(), 1)
        self.project.subscriptions = {"vendors": [], "products": []}
        self.project.save()
        self.assertFalse(project_in_scope_trackers(self.project).exists())
        for action in ("assign-cve-user", "update-cve-status", "create-cve-comment"):
            self.assertEqual(post(action).status_code, 404)
        self.assertFalse(CveComment.objects.exists())
        self.project.active = False
        self.project.subscriptions = {"vendors": ["sample"], "products": []}
        self.project.save()
        self.assertFalse(project_in_scope_trackers(self.project).exists())
        data["status"] = "to_evaluate"
        self.assertNotEqual(post("update-cve-status").status_code, 200)
        self.assertEqual(CveTracker.objects.get().status, "resolved")

    def test_nonblocking_overview_refresh(self):
        with public_overview._refresh_lock:
            response = self.client.get("/overview/")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response["Retry-After"], "5")

    @override_settings(SECURE_SSL_REDIRECT=True, SECURE_HSTS_SECONDS=31536000)
    def test_headers_routes_and_local_docs(self):
        for name in ("/metrics", "/__debug__/", "/hijack/"):
            with self.assertRaises(Resolver404):
                resolve(name)
        self.assertEqual(self.client.get("/login/").status_code, 301)
        response = self.client.get("/login/", secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("max-age=31536000", response["Strict-Transport-Security"])
        self.assertIn("script-src 'self' 'nonce-", response["Content-Security-Policy"])
        self.assertNotEqual(response["Content-Security-Policy"],
                            self.client.get("/login/", secure=True)["Content-Security-Policy"])
        self.client.force_login(self.user)
        docs = self.client.get("/api/v2/docs/", secure=True)
        self.assertContains(docs, "/static/drf_spectacular_sidecar/")
        self.assertNotContains(docs, "jsdelivr")
        self.assertNotContains(docs, "<script>")
        self.assertEqual(self.client.get("/api/v2/docs/?script=", secure=True).status_code, 200)

    def test_overview_has_nonce_on_each_inline_script(self):
        response = self.client.get("/overview/")
        nonce = response.wsgi_request.csp_nonce
        self.assertIn(nonce, response["Content-Security-Policy"])
        for attrs in re.findall(r"<script\b([^>]*)>", response.content.decode()):
            if "src=" not in attrs and "application/json" not in attrs:
                self.assertIn('nonce="' + nonce + '"', attrs)

    def test_scheduler_queries_against_real_tables(self):
        source = Path(__file__).resolve().parents[2] / "scheduler/dags/includes/constants.py"
        if not source.exists():
            self.skipTest("Run in the source checkout to include scheduler SQL")
        sql = {n.targets[0].id: n.value.value for n in ast.parse(source.read_text()).body
               if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant)
               and isinstance(n.targets[0], ast.Name)}
        item = Notification.objects.create(name="test", type="email", project=self.project,
                                           configuration={"extras": {"email": "a@example.org"}})
        params = dict(project_id=str(self.project.pk), notification_id=str(item.pk),
                      notification_ids=(str(item.pk),), id=str(uuid4()), cve_id=str(self.cve.pk),
                      assignee_id=None, status="resolved")
        with connection.cursor() as cursor:
            cursor.execute(sql["SQL_NOTIFICATION_BY_ID"], params)
            self.assertTrue(cursor.fetchone())
            cursor.execute(sql["SQL_NOTIFICATION_BY_ID"], dict(params, project_id=str(uuid4())))
            self.assertIsNone(cursor.fetchone())
            item.configuration["extras"]["confirmation_token"] = "pending"
            item.save()
            for query in ("SQL_NOTIFICATION_BY_IDS", "SQL_NOTIFICATION_BY_ID"):
                cursor.execute(sql[query], params)
                self.assertIsNone(cursor.fetchone())
            cursor.execute(sql["SQL_UPSERT_CVE_TRACKER"], params)
            self.assertEqual(cursor.rowcount, 1)
            cursor.execute(sql["SQL_UPSERT_CVE_TRACKER"], dict(params, assignee_id=str(self.user.pk)))
            self.assertEqual(cursor.rowcount, 0)
            self.project.subscriptions = {"vendors": [], "products": []}
            self.project.save()
            cursor.execute(sql["SQL_UPSERT_CVE_TRACKER"], params)
            self.assertEqual(cursor.rowcount, 0)
