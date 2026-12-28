from django.test import TestCase
from django.urls import reverse

from cves.models import Variable


class StatisticsBootstrapTests(TestCase):
    def test_first_import_and_complete_snapshot(self):
        url = reverse("statistics")
        self.assertContains(self.client.get(url), "Statistics are being prepared")
        windows = {key: {"last": 2, "prev": 1, "ratio": 100}
                   for key in ("24_hours", "7_days", "30_days", "90_days")}
        Variable.objects.create(name="statistics_cves_count_last_days", value=windows)
        self.assertNotContains(self.client.get(url), "STATISTICS_CVES_YEARLY_COUNTS")
        for key in ("yearly_counts", "cumulative_counts", "top_vendors", "top_products"):
            Variable.objects.create(name="statistics_cves_" + key, value={})
        for key in ("rounded_scores", "categorized_scores"):
            Variable.objects.create(name="statistics_cvss_" + key, value={"cvssV3_1": {}})
        self.assertContains(self.client.get(url), "Statistics are being prepared")
        Variable.objects.filter(name__startswith="statistics_cvss_").update(
            value={name: {} for name in ("cvssV2_0", "cvssV3_0", "cvssV3_1", "cvssV4_0")}
        )
        response = self.client.get(url)
        self.assertContains(response, "STATISTICS_CVES_YEARLY_COUNTS")
        self.assertNotContains(response, "Statistics are being prepared")
