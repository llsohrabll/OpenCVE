"""Run with python manage.py test dashboards.tests in the web container."""
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import urlsplit

from django.conf import settings
from django.test import TestCase
from django.utils.timezone import now

from cves.models import Cve, Weakness
from dashboards import public_overview as overview
from dashboards.ecosystems import ECOSYSTEMS, classify


class OverviewTests(TestCase):
    def setUp(self):
        self.client.defaults["HTTP_HOST"] = urlsplit(settings.WEB_BASE_URL).netloc
        self.stamp = now().replace(minute=35, second=0, microsecond=0)
        clock = patch.object(overview, "now", return_value=self.stamp)
        clock.start()
        self.addCleanup(clock.stop)
        self.clear_snapshot()
        self.addCleanup(self.clear_snapshot)

    def clear_snapshot(self):
        overview._recent = None
        overview._older.clear()

    def add(self, num, products, title="", cvss=None, epss=None, codes=(), kev=False):
        Cve.objects.create(
            cve_id=f"CVE-2099-{num:05}", title=title,
            created_at=self.stamp-timedelta(minutes=num),
            vendors=[f"{vendor}$PRODUCT${p}" for vendor, p in products],
            weaknesses=list(codes),
            metrics={"cvssV3_1": {"data": {"score": cvss}}, "epss": {"data": {"score": epss}},
                     "kev": {"data": {"dateAdded": "2025-01-01" if kev else None}}},
        )

    def get(self, url="/overview/"):
        response = self.client.get(url.split("#")[0], secure=True)
        self.assertEqual(response.status_code, 200)
        return response.context

    def test_product_and_text(self):
        cases = {
            "windows": ("microsoft", "windows_server_2025", "Windows"),
            "linux": ("canonical", "ubuntu_linux", "Debian"),
            "web": ("facebook", "react", "PHP"),
            "services": ("postgresql", "postgresql", "OpenSSH"),
            "network": ("fortinet", "fortios", "OpenVPN"),
            "cloud": ("kubernetes", "kubernetes", "Docker"),
        }
        for key, (vendor, product, word) in cases.items():
            eco = ECOSYSTEMS[key]
            self.assertIn(eco.mention, classify([], None, word))
            hits = classify([(vendor, product)], word, None)
            self.assertIn(eco.product, hits)
            self.assertNotIn(eco.mention, hits)
        self.assertFalse(classify([], "A network service uses a webbing tool", "Users react quickly"))
        self.assertIn("win11", classify([("microsoft", "windows_11")], None, None))

    def test_groups_and_interval_links(self):
        self.add(1, [("microsoft", "iis"), ("microsoft", "internet_information_services")],
                 "Windows and Linux", 9.8, .2, ["CWE-79", "CWE-79", "NVD-CWE-noinfo"], True)
        self.add(2, [], "Windows support", 3.2)
        self.add(3, [("linux", "linux_kernel")], "Local issue", 5.2)
        self.add(121, [], "Windows outside this range")
        result = self.get("/overview/?period=custom&unit=hours&amount=2")
        self.assertEqual(result["period_count"], "3")
        charts = {item["key"]: item for item in result["ecosystems"]}
        win = charts["windows"]
        self.assertEqual((win["total"], win["products"], win["mentions"]), ("2", "1", "1"))
        self.assertEqual(charts["web"]["products"], "1")
        self.assertEqual(charts["linux"]["total"], "2")
        self.assertEqual(result["weaknesses"][0]["count"], "1")
        self.assertIn("Cross-site scripting", result["weaknesses"][0]["label"])
        for key in ("product_url", "mention_url", "urgent_url", "kev_url"):
            self.assertEqual(self.get(win[key])["record_count"], "1")
        for chart in charts.values():
            for bar in chart["bars"]:
                if bar["count"] != "0":
                    self.assertEqual(self.get(bar["url"])["record_count"], bar["count"])
        self.assertTrue(self.get(win["mention_url"])["records"][0]["mention"])
        self.assertEqual(self.get("/overview/?term=Linux")["record_count"], "2")
        self.assertEqual(self.get("/overview/?scope=v.linux")["record_count"], "1")
        self.assertEqual(self.client.get("/overview/?scope=web&scope=linux", secure=True).status_code, 400)
        self.assertEqual(self.client.get("/overview/?scope=invalid", secure=True).status_code, 400)

    def test_public_entry_points_and_navigation(self):
        for hours in (1, 24, 25):
            self.add(hours * 60, [], "Linux")
        for url in ("/", "/overview/", "/cve/"):
            with self.subTest(url=url):
                response = self.client.get(url, secure=True)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.context["period"], "24h")
                self.assertEqual(len(response.context["ticks"]), 24)
                self.assertEqual(response.context["period_count"], "2")
                self.assertEqual(response.context["stats"]["previous"], 1)
                html = response.content.decode()
                rail = html.split('<aside id="cs-rail"', 1)[1].split("</aside>", 1)[0]
                self.assertIn("Version 1.2.0-rc.3", rail)
                self.assertIn("Ecosystems", rail)
                self.assertIn("KEV watch", rail)
                for label in ("Analysis", "Reference", "Ecosystem charts", "Period changes",
                              "Vendors &amp; risk", "Vendors &amp; products", "Weaknesses",
                              "Statistics", "Updated "):
                    self.assertNotIn(label, rail)
                for chart in ("ecosystems", "changes", "insights", "vendors"):
                    self.assertIn(f'id="{chart}"', html)

    def test_custom_range_reset_keeps_filter(self):
        custom = self.client.get(
            "/overview/?period=custom&unit=hours&amount=36&scope=windows&av=N", secure=True
        )
        self.assertContains(custom, "Reset to 24 hours")
        reset = self.get(custom.context["default_period_url"])
        self.assertEqual((reset["period"], reset["scope"], reset["av"]), ("24h", "windows", "N"))
        self.assertFalse(reset["custom"])
        self.assertEqual(len(self.get("/overview/?period=30d")["ticks"]), 30)

    def test_snapshot_boundaries(self):
        for days in (0, 7, 14, 30, 90, 91):
            self.add(60*24*days if days else 1, [], "Linux")
        # Each chart compares two adjacent half-open windows. The 7-day page
        # needs 14 days of history, with day 7 counted exactly once.
        week = self.get("/overview/?period=7d")
        self.assertEqual(week["period_count"], "2")
        self.assertEqual(week["stats"]["previous"], 1)
        self.assertEqual(set(overview._older), {14})
        self.assertEqual(self.get("/overview/?period=30d")["period_count"], "4")
        quarter = self.get("/overview/?period=custom&unit=days&amount=90")
        self.assertEqual(quarter["period_count"], "5")
        self.assertEqual(quarter["stats"]["previous"], 1)
        self.assertEqual(self.get("/overview/?period=7d")["period_count"], "2")

    def test_scores_weaknesses_and_pagination(self):
        Weakness.objects.create(cwe_id="CWE-89", name="SQL injection")
        for i, score in enumerate([None, 0, .009, .01, .1, .5, 1, -1, 2, "NaN", "bad", .08], 1):
            self.add(i, [("php", "php")], "Web issue", i/2, score, ["CWE-89", "CWE-79"])
        context = self.get("/overview/?scope=web&order=epss")
        self.assertEqual([x["count"] for x in context["epss_bands"]], ["2", "1", "2", "2", "5"])
        for item in context["epss_bands"] + context["weaknesses"]:
            self.assertEqual(self.get(item["url"])["record_count"], item["count"])
        self.assertEqual(context["records"][0]["row"].epss, 1)
        self.assertEqual(self.get(context["next"])["order"], "epss")
        self.assertEqual(self.get("/overview/?order=cvss")["records"][0]["row"].score, "6.0")
        empty = self.get("/overview/?scope=network")
        self.assertFalse(empty["records"])
        self.assertEqual(empty["selected_count"], "0")
        self.assertEqual(empty["weaknesses"], [])
