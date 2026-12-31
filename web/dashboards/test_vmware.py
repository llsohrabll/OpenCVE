"""Offline VMware authority, advisory identity and release-scoping checks."""
from unittest import TestCase

from dashboards.remediation.vmware import ORG_ID, parse

BASE = "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/"


def record(cve="CVE-2025-22224", doc="25390", product="ESXi", version="8.0", fix="ESXi80U3d-24585383"):
    return {
        "cveMetadata": {"cveId": cve, "assignerOrgId": ORG_ID, "state": "PUBLISHED"},
        "containers": {"cna": {
            "providerMetadata": {"orgId": ORG_ID},
            "references": [{"url": BASE + doc}],
            "affected": [{"vendor": "VMware", "product": product, "defaultStatus": "unaffected",
                          "versions": [{"status": "affected", "version": version, "lessThan": fix}]}],
        }},
    }


class VMwareAdvisories(TestCase):
    def test_exact_matrix_and_maintenance_lines(self):
        doc = record()
        doc["containers"]["cna"]["affected"][0]["versions"].append(
            {"status": "affected", "version": "8.0", "lessThan": "ESXi80U2d-24585300"})
        rows = list(parse(doc))
        self.assertEqual([(r["branch"], r["extra"]["build"]) for r in rows],
                         [("8.0 U3", "24585383"), ("8.0 U2", "24585300")])
        for row in rows:
            self.assertEqual(row["action"], "update")
            self.assertEqual(row["url"], BASE + "25390")
            self.assertEqual(row["advisory"], "VMSA-2025-0004")

    def test_unconfirmed_boundary_or_unknown_scope_requires_review(self):
        changed = record()
        changed["containers"]["cna"]["affected"][0]["versions"][0]["changes"] = [
            {"at": "8.0", "status": "unaffected"}]
        for doc in (record(cve="CVE-2099-22224"), record(doc="99999"), record(product="Cloud Foundation"),
                    record(version="7.0"), record(fix="ESXi80U3d-24585384"), changed):
            with self.subTest(doc=doc):
                row, = parse(doc)
                self.assertEqual((row["action"], row["fixed"]), ("review", ""))
                self.assertFalse(row["extra"]["matrix_confirmed"])

    def test_authority_and_safe_advisory_links(self):
        for change in ("issuer", "state", "different issuer", "host", "conflict", "unpublished"):
            doc = record()
            cna = doc["containers"]["cna"]
            if change == "issuer":
                cna["providerMetadata"]["orgId"] = "other"
            elif change == "state":
                doc["cveMetadata"]["state"] = "REJECTED"
            elif change == "different issuer":
                doc["cveMetadata"]["assignerOrgId"] = "other"
            elif change == "host":
                cna["references"][0]["url"] = (BASE + "25390").replace(".com/", ".com.example.org/")
            elif change == "conflict":
                cna["references"].append({"url": BASE + "11111"})
            else:
                cna["affected"][0]["versions"][0]["status"] = "unaffected"
            with self.subTest(change=change), self.assertRaises(ValueError):
                list(parse(doc))

    def test_platform_condition_and_vcenter_scope(self):
        doc = record("CVE-2024-22268", "24280", "VMware Workstation", "17.x", "17.5.2")
        doc["containers"]["cna"]["affected"][0]["platforms"] = ["Windows", "Linux"]
        self.assertEqual([(r["branch"], r["action"]) for r in parse(doc)],
                         [("17.x (Windows)", "update"), ("17.x (Linux)", "review")])
        vcenter = record("CVE-2025-41225", "25717", "vCenter Server", "8.0", "8.0 U3e")
        row, = parse(vcenter)
        self.assertEqual((row["branch"], row["fixed"]), ("8.0 U3", "8.0 U3e"))

    def test_nsx_requires_exact_reviewed_scope_and_revision(self):
        doc = record("CVE-2025-22245", "25738", "VMware NSX",
                     "VMware NSX 4.0.x, VMware NSX 4.1.x, VMware NSX 4.2.x")
        cna = doc["containers"]["cna"]
        del cna["affected"][0]["versions"][0]["lessThan"]
        cna["providerMetadata"]["dateUpdated"] = "2025-06-04T19:32:42.328Z"
        self.assertEqual({r["branch"]: r["fixed"] for r in parse(doc)},
                         {"4.2.x": "4.2.2.1", "4.2.1.x": "4.2.1.4", "4.1.x": "4.1.2.6", "4.0.x": "4.1.2.6"})
        cna["providerMetadata"]["dateUpdated"] = "2026-06-04T19:32:42.328Z"
        self.assertEqual({r["action"] for r in parse(doc)}, {"review"})
        cna["providerMetadata"]["dateUpdated"] = "2025-06-04T19:32:42.328Z"
        cna["affected"][0]["versions"][0]["version"] = "4.2.x"
        self.assertEqual({r["action"] for r in parse(doc)}, {"review"})
