"""End-to-end publisher ingestion and workspace access without external requests."""
import json
from datetime import timedelta
from unittest.mock import patch

from django.template.loader import render_to_string
from django.test import TestCase
from django.utils import timezone

from cves.models import Cve
from dashboards.operations import Asset
from dashboards.remediation.library import public_fixes
from dashboards.remediation.vendor_models import VendorFeed, VendorRevision
from dashboards.remediation.vendors import current_rows, endpoint, stale, synchronize
from dashboards.test_msrc import CVE, bulletin, fix
from dashboards.test_remediation_baseline import tenant


class VendorIntegration(TestCase):
    key = "msrc:2099-Jan"

    def setUp(self):
        self.cve = Cve.objects.create(cve_id=CVE)
        response = patch("dashboards.remediation.vendors.download")
        self.get = response.start()
        self.addCleanup(response.stop)

    def sync(self, kb="7000001", date="2099-01-01T12:00:00"):
        doc = bulletin(fix(kb=kb), ids=("90001",))
        doc["DocumentTracking"]["CurrentReleaseDate"] = date
        self.get.return_value = json.dumps(doc).encode(), ""
        return synchronize(self.key, force=True)

    def test_revision_history_and_failure_preserve_last_good(self):
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.sync(), 1)
        self.assertEqual(VendorRevision.objects.count(), 1)
        self.assertIsNone(synchronize(self.key))
        first = current_rows().get()
        self.sync("7000002", "2099-01-02T12:00:00Z")
        second = current_rows().get()
        self.assertEqual(second.revision.previous_id, first.revision_id)
        self.assertEqual(second.kb, "KB7000002")
        with self.assertRaises(ValueError):
            self.sync()
        displayed = public_fixes(self.cve)["official_patches"]
        self.assertEqual([r["kb"] for r in displayed], ["KB7000002"])
        self.assertTrue(displayed[0]["stale"])
        self.get.return_value = b'{"invalid":1,"invalid":2}', ""
        with self.assertRaises(ValueError):
            synchronize(self.key, force=True)
        self.assertEqual(current_rows().get(), second)
        self.assertEqual(VendorRevision.objects.count(), 2)
        self.sync("7000002", "2099-01-02T12:00:00Z")
        self.assertFalse(stale(VendorFeed.objects.get()))
        self.assertTrue(stale(VendorFeed.objects.get(), timezone.now() + timedelta(hours=37)))

    def test_conditional_refresh_and_publisher_scope(self):
        for bad in ("msrc:2099-Xxx", "debian:../", "redhat:https://example.org", "debian:"):
            with self.assertRaises(ValueError):
                endpoint(bad)
        doc = {"openssh": {CVE: {"releases": {"bookworm": {
            "status": "resolved", "fixed_version": "1:9.2p1-2+deb12u3"}}}}}
        self.get.return_value = json.dumps(doc).encode(), '"v1"'
        self.assertEqual(synchronize("debian:openssh"), 1)
        self.get.return_value = None, '"v1"'
        self.assertEqual(synchronize("debian:openssh", force=True), 1)
        self.assertEqual(self.get.call_args.args[-1], '"v1"')
        self.assertEqual(VendorRevision.objects.count(), 1)
        VendorFeed.objects.update(enabled=False)
        self.assertEqual(public_fixes(self.cve)["official_count"], 0)
        self.assertIsNone(synchronize("debian:openssh", force=True))

    @patch("dashboards.management.commands.sync_advisories.download")
    def test_discovery_uses_issued_advisories_and_pinned_urls(self, get):
        from dashboards.management.commands.sync_advisories import redhat_latest
        records = [{"RHSA": "RHSA-2099:1000", "CVEs": [CVE, CVE, "invalid"],
                    "released_packages": ["example-0:1.2-1.el9.src"],
                    "resource_url": "https://example.org/ignored"},
                   {"RHSA": "RHSA-2099:1001", "CVEs": ["CVE-2099-22222"],
                    "released_packages": ["container/image"]}]
        get.return_value = json.dumps(records).encode(), ""
        self.assertEqual(list(redhat_latest()), ["redhat:" + CVE])
        get.assert_called_once_with(
            "https://access.redhat.com/hydra/rest/securitydata/csaf.json?per_page=100", 8)

    def test_anonymous_detail_and_tenant_installations(self):
        self.sync()
        owner, north, _ = tenant("North")
        _, south, _ = tenant("South")
        for project, code in ((north, "win-private"), (south, "other-secret")):
            Asset.objects.create(
                project=project, organization=project.organization, code=code,
                data={"vendor": "microsoft", "product": "windows_11",
                      "platform": "msrc:90001", "build": "10.0.26100.22"})
        public = render_to_string("cves/includes/remediation.html",
                                  dict(cve=self.cve, **public_fixes(self.cve)))
        self.assertIn("https://support.microsoft.com/help/7000001", public)
        self.assertIn("Microsoft Update Catalog", public)
        self.assertNotIn("win-private", public)
        self.assertNotIn("other-secret", public)
        self.assertEqual(self.client.get("/patches/").status_code, 302)
        self.client.force_login(owner)
        library = self.client.get("/patches/", {"q": "KB7000001", "source": "msrc"})
        self.assertContains(library, "KB7000001")
        self.assertContains(library, "Microsoft Update Catalog")
        response = self.client.get("/patches/", {"tab": "installations", "project": north.pk})
        self.assertContains(response, "win-private")
        self.assertContains(response, "Update needed")
        self.assertNotContains(response, "other-secret")
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertEqual(self.client.get("/patches/", {
            "tab": "installations", "project": south.pk}).status_code, 404)
        self.assertEqual(self.client.get("/patches/?source=unknown").status_code, 404)
        self.get.assert_called_once()
