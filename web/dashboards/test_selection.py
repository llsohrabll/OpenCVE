from datetime import timedelta
from unittest.mock import PropertyMock, patch

from django.test import Client, TestCase
from django.urls import reverse
from django.utils.timezone import now

from changes.models import Change
from cves.models import Cve
from dashboards.models import SelectionPolicy
from dashboards.selection import DEFAULTS, catalog_signals, preview, select
from organizations.models import Membership, Organization
from projects.models import Project, ProjectMembership
from users.models import User

PAIR = "demo$PRODUCT$server"


class SmartSelectionTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Primary")
        self.user = User.objects.create(username="operator")
        Membership.objects.create(user=self.user, organization=self.org, role="owner", date_joined=now())
        self.client.force_login(self.user)
        self.vendor = Project.objects.create(organization=self.org, name="Vendors",
            subscriptions={"vendors": ["demo", "other"], "products": []})
        self.product = Project.objects.create(organization=self.org, name="Products",
            subscriptions={"vendors": [], "products": [PAIR]})
        self.cve = Cve.objects.create(cve_id="CVE-2025-9999", vendors=["demo", PAIR],
            created_at=now() - timedelta(hours=2), title="<script>alert(1)</script>",
            metrics={"cvssV3_1": {"data": {"score": 8.7}}, "epss": {"data": {"score": "0.025"}}})
        self.url = reverse("selection")
        self.rule = reverse("selection_rule", args=[self.product.pk])

    def projects(self):
        return Project.objects.filter(organization=self.org).select_related("selection_policy")

    def live(self):
        # Use a distinct upper bound even when the OS clock has not ticked.
        t = now() + timedelta(seconds=1)
        return select(self.projects(), t - timedelta(days=7), t)

    def simulate(self, **filters):
        return preview([self.product], "7d", {self.product.pk: {**DEFAULTS, **filters}})

    def data(self, **options):
        return dict({"org": self.org.pk, "stamp": self.client.get(self.rule).context["stamp"],
                     "period": "7d", "mode": "selected", "kev": "any", "cvss": "8.7", "epss": "2.5",
                     "scope": [PAIR], "events": ["published"]}, **options)

    def confirm(self, response):
        return self.client.post(self.url, {"org": self.org.pk, "confirm": response.context["confirm"],
                                "project": [p.pk for p in response.context["reviewing"]]})

    def test_preview_budget_does_not_silently_truncate_or_change_rules(self):
        with patch("dashboards.selection.PREVIEW_LIMIT", 1):
            response = self.client.get(self.url, {"project": [self.product.pk, self.vendor.pk]})
            self.assertContains(response, "Preview too large", status_code=422)
            self.assertEqual(self.client.get(self.url, {"project": self.vendor.pk}).status_code, 200)
        self.assertFalse(SelectionPolicy.objects.exists())

    def test_comparison_has_no_side_effects_and_escapes_catalog(self):
        Project.objects.create(organization=self.org, name="Empty")
        Project.objects.create(organization=self.org, name="Paused", active=False)
        response = self.client.get(self.url)
        self.assertContains(response, "No subscriptions")
        self.assertContains(response, "Project disabled")
        self.assertContains(response, "&lt;script&gt;")
        report = response.context["report"]
        self.assertEqual((report.before, report.matched, report.overlaps, len(report.rows)), (2, 2, 1, 1))
        self.assertEqual([m["keys"] for m in report.rows[0].matches], [["demo / server"], ["demo"]])
        self.assertFalse(SelectionPolicy.objects.exists())
        self.assertFalse(self.live().rows)
        self.assertEqual(self.client.get(self.url, {"period": "90d"}).status_code, 400)
        self.assertEqual(self.client.get(self.url, {"project": "unknown"}).status_code, 404)
        self.assertContains(self.client.get(self.url, {"pick": "1"}), "No projects selected")

    def test_review_required_and_forward_only(self):
        response = self.client.post(self.rule, self.data())
        self.assertContains(response, "Save selection")
        self.assertEqual(response.context["report"].matched, 1)
        self.assertFalse(SelectionPolicy.objects.exists())
        self.assertEqual(self.confirm(response).status_code, 302)
        self.assertEqual(self.confirm(response).status_code, 409)
        self.assertFalse(self.live().rows)
        policy = SelectionPolicy.objects.get()
        self.assertEqual(policy.rules["scope"], [PAIR])
        self.assertEqual(policy.updated_by, self.user)
        self.assertContains(self.client.get(reverse("list_projects", kwargs={"org_name": self.org.name})),
                            "Selected matches")
        self.product.name = "Renamed"
        self.product.save()
        self.cve.created_at = now()
        self.cve.save()
        self.assertEqual(self.live().matched, 1)
        self.assertEqual(self.live().rows[0].key, self.live().rows[0].key)
        self.product.subscriptions = {"vendors": [], "products": ["demo$PRODUCT$another"]}
        self.product.save()
        self.assertFalse(self.live().rows)
        res = self.client.post(self.rule, self.data(scope=[]))
        self.assertContains(res, "confirm use of all current subscriptions")

    def test_validation_csrf_and_stale_review(self):
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.user)
        self.assertEqual(strict.post(self.rule, self.data()).status_code, 403)
        for args in ({"scope": ["demo"]}, {"events": []}, {"epss": "101"}, {"cvss": "-1"},
                     {"cvss": "NaN"}, {"kev": "maybe"}, {"events": ["unrelated"]}):
            response = self.client.post(self.rule, self.data(**args))
            self.assertTrue(response.context["form"].errors)
        self.assertEqual(self.client.post(self.rule, self.data(org="wrong")).status_code, 409)
        self.assertEqual(self.client.post(self.url, {"org": self.org.pk, "confirm": "tampered"}).status_code, 409)
        review = self.client.post(self.rule, self.data())
        self.product.active = False
        self.product.save()
        self.assertEqual(self.confirm(review).status_code, 409)
        self.assertFalse(SelectionPolicy.objects.exists())

    def test_permissions_even_for_staff_and_organization_boundary(self):
        other = Organization.objects.create(name="Other")
        foreign = Project.objects.create(organization=other, name="Hidden")
        self.assertEqual(self.client.get(reverse("selection_rule", args=[foreign.pk])).status_code, 404)
        with self.assertRaises(ValueError):
            preview([self.vendor, foreign], "7d")
        data = self.data()
        user = User.objects.create(username="reader", is_staff=True)
        member = Membership.objects.create(user=user, organization=self.org, date_joined=now())
        ProjectMembership.objects.create(project=self.product, membership=member, role="viewer")
        self.client.force_login(user)
        response = self.client.get(self.url)
        self.assertEqual(response.context["report"].matched, 1)
        self.assertNotContains(response, str(self.vendor.pk))
        self.assertContains(self.client.get(self.rule), "Read only")
        self.assertEqual(self.client.post(self.rule, data).status_code, 404)
        self.assertEqual(self.client.get(self.url, {"project": self.vendor.pk}).status_code, 404)
        self.client.logout()
        self.assertEqual(self.client.get(self.url).status_code, 302)

    def test_bulk_review_and_deduplication(self):
        ids = [self.product.pk, self.vendor.pk]
        for mode, expected in (("preview", 0), ("selected", 2), ("off", 0)):
            response = self.client.post(self.url, {"project": ids, "org": self.org.pk, "bulk": mode,
                                                 "stamp": self.client.get(self.url).context["stamp"]})
            self.assertEqual(response.context["report"].overlaps, 1)
            self.assertEqual(self.confirm(response).status_code, 302)
            self.cve.created_at = now()
            self.cve.save()
            report = self.live()
            self.assertEqual(report.matched, expected)
            self.assertEqual(len(report.rows), int(bool(expected)))

    def test_scores_scope_and_kev(self):
        self.assertEqual(self.simulate(cvss="8.7", epss="2.5000", kev="no").matched, 1)
        for args in ({"cvss": "8.8"}, {"epss": "2.51"}, {"kev": "yes"}, {"scope": ["demo"]}):
            self.assertEqual(self.simulate(**args).skipped.total(), 1)
        self.cve.metrics = {}
        self.cve.save()
        self.assertEqual(self.simulate(cvss="9").matched, 1)
        self.assertFalse(self.simulate(unscored=False).rows)
        self.assertFalse(self.simulate(epss="0").rows)
        self.cve.created_at = now() - timedelta(days=90)
        self.cve.metrics = {"kev": {"data": {"dateAdded": now().date().isoformat()}}}
        self.cve.save()
        self.assertEqual(self.simulate(events=["kev"], kev="yes").matched, 1)
        self.assertFalse(self.simulate(events=["published"]).rows)

    def test_periods_and_constant_query_count(self):
        self.cve.created_at = now() - timedelta(days=8)
        self.cve.save()
        for period, expected in (("24h", 0), ("7d", 0), ("30d", 2)):
            with self.assertNumQueries(4 if expected else 3):
                self.assertEqual(preview(self.projects(), period).matched, expected)

    def test_skipped_summary_and_pagination(self):
        self.cve.created_at = now() - timedelta(days=90)
        self.cve.save()
        Change.objects.create(cve=self.cve, path="unused", commit="", types=["title"])
        response = self.client.get(self.url)
        self.assertContains(response, "No selected event · 2")
        self.assertContains(response, "2 project matches were skipped")
        Cve.objects.bulk_create([Cve(cve_id=f"CVE-2025-{num}", vendors=["demo"])
                                 for num in range(5000, 5025)])
        page = self.client.get(self.url, {"period": "7d", "page": "2"})
        self.assertContains(page, "Page 2 of 2")
        self.assertEqual(len(page.context["results"]), 5)

    def test_significant_events_only(self):
        self.cve.created_at = now() - timedelta(days=50)
        self.cve.save()
        change = Change.objects.create(cve=self.cve, path="unused", commit="", types=["metrics", "first_time"])
        def simulate(kind, details, **filters):
            catalog_signals.cache_clear()
            data = {"id": str(change.pk), "data": [{"type": kind, "details": details}]}
            kb = {"opencve": {"changes": [data]}}
            with patch.object(Cve, "kb_json", new_callable=PropertyMock, return_value=kb):
                return self.simulate(**filters).matched
        self.assertEqual(simulate("metrics", {"updated": {"epss": {"new": {"score": 0.1}}}}), 0)
        delta = {"updated": {"cvssV3_1": {"old": {"score": 6.9}, "new": {"score": 8.7}}}}
        self.assertEqual(simulate("metrics", delta, cvss="7"), 1)
        self.assertEqual(simulate("metrics", delta, cvss="5"), 0)
        self.assertEqual(simulate("first_time", ["demo"]), 0)
        self.assertEqual(simulate("first_time", [PAIR]), 1)
        self.assertEqual(simulate("cpes", {"added": ["cpe:2.3:a:demo:server:1"]}), 1)
        self.assertEqual(simulate("references", {"added": ["https://example.org/news"]}), 0)
        self.assertEqual(simulate("references", {"added": ["https://example.org/patch/1"]}), 1)
        self.assertEqual(simulate("description", {"new": " ** REJECT ** Duplicate"}), 1)
        self.assertEqual(simulate("description", {"new": "  Reworded text "}), 0)
        catalog_signals.cache_clear()
        with patch.object(Cve, "kb_json", new_callable=PropertyMock, return_value={}):
            self.assertEqual(self.simulate().incomplete, 1)
