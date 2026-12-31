"""Public vendor ingestion through private inventory decisions. No external requests."""
import json
from types import SimpleNamespace
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from cves.models import Cve
from dashboards.management.commands.sync_advisories import catalog_keys
from dashboards.operations import Asset
from dashboards.remediation import network
from dashboards.remediation.library import installations, public_fixes
from dashboards.remediation.vendor_models import VendorFeed
from dashboards.remediation.vendors import current_rows, download, endpoint, publisher_cycle, synchronize
from dashboards.remediation.verification import assess
from dashboards.test_cisco import bulletin
from dashboards.test_edge_vendors import forti, pan
from dashboards.test_remediation_baseline import tenant
from dashboards.test_vmware import record


def junos():
    issuer = network.CNA["juniper"]
    return dict(cveMetadata=dict(cveId="CVE-2099-99999", assignerOrgId=issuer, state="PUBLISHED"),
                containers=dict(cna=dict(providerMetadata=dict(orgId=issuer),
                    affected=[dict(vendor="Juniper Networks", product="Junos OS Evolved",
                                   versions=[dict(version="24.2", lessThan="24.2R2-S2-EVO", status="affected")])],
                    references=[dict(url="https://supportportal.juniper.net/JSA999999")],
                    solutions=[dict(lang="en", value="The following software releases have been updated "
                                    "to resolve this specific issue: Junos OS Evolved: 24.2R2-S2-EVO, "
                                    "and all subsequent releases.")])))


class NetworkEvidence(TestCase):
    def load(self, source, doc, candidate=False):
        timestamp = "2099-02-01T00:00:00Z"
        if source == "cisco":
            doc["document"]["tracking"]["current_release_date"] = timestamp
            key = "cisco:2099/cisco-sa-example-test"
        else:
            doc.update(dataType="CVE_RECORD", dataVersion="5.1")
            doc["cveMetadata"]["dateUpdated"] = timestamp
            key = f'{source}:{doc["cveMetadata"]["cveId"]}'
        with patch("dashboards.remediation.vendors.download", return_value=(json.dumps(doc).encode(), "")):
            return synchronize(key, force=True, candidate=candidate)

    def test_issuer_scope_and_last_good_version(self):
        self.assertIsNone(self.load("juniper", forti(), candidate=True))
        self.assertFalse(VendorFeed.objects.exists())
        self.assertEqual(self.load("juniper", junos()), 1)
        cve = Cve.objects.create(cve_id="CVE-2099-99999", vendors=["juniper"])
        self.assertEqual(list(catalog_keys()), ["juniper:CVE-2099-99999"])
        self.assertEqual(public_fixes(cve)["official_patches"][0]["fixed"], "24.2R2-S2-EVO")
        doc = junos()
        doc["containers"]["cna"]["providerMetadata"]["orgId"] = network.CNA["vmware"]
        with self.assertRaises(ValueError):
            self.load("juniper", doc)
        self.assertTrue(public_fixes(cve)["official_patches"][0]["stale"])
        doc = junos()
        doc["containers"]["cna"]["solutions"] = []
        self.load("juniper", doc)
        self.assertEqual(current_rows().get().action, "review")

    def test_url_constraints_and_index_membership(self):
        for key in ("cisco:../x", "cisco:2026/cisco-sa-abc?x", "paloalto:https://example.org",
                    "juniper:CVE-2026-1234/abc", "vmware:CVE-2026-1234#abc"):
            with self.assertRaises(ValueError):
                endpoint(key)
        uri = endpoint("cisco:2099/cisco-sa-example-test")[1]
        with patch("dashboards.remediation.vendors._get") as get, publisher_cycle():
            get.return_value = b"2099/cisco-sa-example-test.json\n", ""
            download(network.INDEX, 2)
            download(uri, 4)
            with self.assertRaises(ValueError):
                download(network.CISCO + "2099/cisco-sa-other.json", 4)
            self.assertEqual([c.args[1] for c in get.call_args_list], [network.INDEX, uri])

    def test_cisco_hardware_scope_and_product_only_labels(self):
        doc = bulletin()
        tree = doc["product_tree"]
        tree["relationships"] = [{
            "category": "installed_on", "product_reference": "item1",
            "relates_to_product_reference": "hw",
            "full_product_name": {"product_id": "item1:hw", "name":
                "Cisco Catalyst SD-WAN Manager 20.12.8 when installed on Router X"}}]
        tree["branches"][0]["branches"].append({
            "category": "product_family", "name": "Appliance",
            "product": {"product_id": "item3", "name": "Appliance"}})
        doc["vulnerabilities"][0]["product_status"]["known_affected"] = ["item1:hw", "item3"]
        self.assertEqual(self.load("cisco", doc), 2)
        self.assertEqual(set(current_rows().values_list("branch", flat=True)),
                         {"Unspecified release", "20.12 on Router X"})
        self.assertFalse(current_rows().filter(action="update").exists())

    def test_all_five_end_to_end_and_exact_signed_state(self):
        owner, project, _ = tenant("North")
        inputs = (("cisco", bulletin(), "20.12.8", "update"),
                  ("fortinet", forti(), "7.4.2", "update"),
                  ("paloalto", pan(), "11.1.10-h6", "review"),
                  ("vmware", record(), "ESXi80U2d-24585300", "review"),
                  ("juniper", junos(), "24.2R1-EVO", "review"))
        for name, doc, version, status in inputs:
            self.assertEqual(self.load(name, doc), 1)
            patch_row = current_rows().get(revision__feed__source=name)
            data = dict(vendor=name, product=patch_row.product_key, platform=patch_row.branch,
                        version=version)
            asset = Asset.objects.create(code="device-" + name, organization=project.organization,
                                         project=project, data=data)
            result, = installations([asset], current_rows())
            row, = result["matches"]
            self.assertEqual(row["status"], status, name)
            proof = SimpleNamespace(installed=row["fixed"], active=row["fixed"], collected=timezone.now())
            self.assertEqual(assess(asset, row, proof)["status"], "verified")
            self.assertEqual(assess(asset, {**row, "stale": True}, proof)["status"], "stale")
            proof.active = version
            self.assertNotEqual(assess(asset, row, proof)["status"], "verified")
            for field in ("platform", "product", "vendor", "package"):
                self.assertFalse(network.matches(row, {**data, field: "other"}))
        self.client.force_login(owner)
        library = self.client.get("/patches/", {"source": "fortinet"})
        self.assertContains(library, "FortiOS")
        self.assertContains(library, network.CVE_API + "CVE-2099-10000")
        self.assertNotContains(library, "ESXi80U3d-24585383")
        self.assertContains(self.client.get("/patches/?tab=installations"), "Update needed")
