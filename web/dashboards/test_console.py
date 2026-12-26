from datetime import timedelta

from django.test import TestCase
from django.utils.timezone import now

from cves.models import Cve
from dashboards import public_overview


class ConsoleFeedTests(TestCase):
    def setUp(self):
        public_overview._recent = None
        self.addCleanup(setattr, public_overview, "_recent", None)
        for i, score in enumerate([9.8, 7.2, 4.1, None]):
            Cve.objects.create(
                cve_id=f"CVE-2025-700{i}",
                vendors=["example", "example$PRODUCT$test_server"],
                created_at=now() - timedelta(hours=1),
                title="<script>alert(1)</script>",
                metrics={"cvssV3_1": {"data": {"score": score}}} if score else {},
            )

    def test_public_feed_stacks_and_links(self):
        response = self.client.get("/overview/?period=7d")
        self.assertContains(response, 'class="cs-grid cs-row"', count=4)
        self.assertContains(response, "Test Server")
        self.assertNotContains(response, "<script>alert(1)</script>")
        self.assertContains(response, "&lt;script&gt;")
        ticks = response.context["ticks"]
        self.assertEqual(len(ticks), 84)
        self.assertEqual([sum(t[k] for t in ticks) for k in ("critical", "high", "other")], [1, 1, 2])
        for tick in ticks:
            self.assertEqual(tick["critical"] + tick["high"] + tick["other"], int(tick["count"]))
        self.assertContains(self.client.get(ticks[-1]["url"]), "CVE-2025-7003")
        high = self.client.get(response.context["cards"][2]["url"])
        self.assertEqual([r["row"].cid for r in high.context["records"]], ["CVE-2025-7001"])
        sorted_rows = self.client.get(response.context["orders"][1][2]).context["records"]
        self.assertEqual(sorted_rows[0]["cvss_pct"], 98)
        self.assertEqual(sorted_rows[-1]["cvss_pct"], 0)

    def test_unassigned_product_uses_escaped_summary(self):
        Cve.objects.filter(cve_id="CVE-2025-7000").update(vendors=[])
        response = self.client.get("/overview/?term=CVE-2025-7000")
        self.assertContains(response, 'class="cs-summary"')
        self.assertContains(response, "&lt;script&gt;")
        self.assertNotContains(response, "<script>alert(1)</script>")
        self.assertContains(response, 'No EPSS estimate in the catalog')

    def test_empty_and_invalid_input(self):
        self.assertContains(self.client.get("/overview/?term=absent"), "No records match")
        self.assertEqual(self.client.get("/overview/?term=one&term=two").status_code, 400)
        self.assertEqual(self.client.get("/overview/?term=%3Cscript%3E").status_code, 400)
