"""Cisco CSAF fixtures constructed locally, without publisher or network access."""
from unittest import TestCase

from dashboards.remediation.cisco import latest, parse


def bulletin(table="Cisco Catalyst SD-WAN Software Release  First Fixed Release          "
                   "20.9  Migrate to a fixed release.      20.12  20.12.8.2"):
    train = {"name": "20.12", "category": "product_version", "branches": [
        {"name": "20.12.8", "category": "service_pack",
         "product": {"name": "20.12.8", "product_id": "item1"}},
        {"name": "20.12.8.1", "category": "service_pack",
         "product": {"name": "20.12.8.1", "product_id": "item2"}},
    ]}
    return {
        "document": {
            "category": "csaf_security_advisory", "csaf_version": "2.0",
            "publisher": {"name": "Cisco", "namespace": "https://cisco.com", "category": "vendor"},
            "tracking": {"id": "cisco-sa-example-TesT", "status": "final"},
            "notes": [{"title": "Fixed Software", "text": "Fixed releases\n    " + table + "\n"}],
        },
        "product_tree": {"branches": [{"name": "Cisco", "category": "vendor", "branches": [
            {"name": "Cisco Catalyst SD-WAN Manager", "category": "product_family", "branches": [train]},
            {"name": "Other appliance", "category": "product_name"},
        ]}]},
        "vulnerabilities": [{"cve": "CVE-2099-10001", "product_status": {"known_affected": ["item1"]},
                             "remediations": [{"category": "vendor_fix", "url": "https://example.org/"}]}],
    }


class CiscoStatements(TestCase):
    def test_index_bounds_and_path_validation(self):
        raw = b"../2026/cisco-sa-skip.json\nhttps://example.org\n2026/cisco-sa-test.json\n" * 2
        self.assertEqual(list(latest(raw)), ["cisco:2026/cisco-sa-test"])
        self.assertEqual(list(latest(raw + b"2026/cisco-sa-more.json", 1)), ["cisco:2026/cisco-sa-test"])
        with self.assertRaises(ValueError):
            list(latest(b"2026/cisco-sa-example.json?spoof"))

    def test_exact_release_and_case_sensitive_link(self):
        row, = parse(bulletin())
        self.assertEqual((row["branch"], row["fixed"], row["action"]), ("20.12", "20.12.8.2", "update"))
        self.assertEqual(row["extra"]["affected_versions"], ["20.12.8"])
        self.assertEqual(row["identity"], "cisco_catalyst_sd-wan_manager")
        self.assertEqual(row["url"], "https://sec.cloudapps.cisco.com/security/center/content/"
                                     "CiscoSecurityAdvisory/cisco-sa-example-TesT")

    def test_only_a_bound_two_column_table_establishes_a_fix(self):
        header = "Cisco Catalyst SD-WAN Software Release  First Fixed Release          "
        for table in ("See Cisco Software Checker", header + "20.12  20.14.3",
                      header + "20.12*  20.12.9", header + "20.12  20.12.8.2      20.12  20.12.8.3",
                      "Other Software  First Fixed Release          20.12  20.12.8.2",
                      header + "20.12  20.12.8.2  20.12.9"):
            row, = parse(bulletin(table))
            self.assertEqual((row["fixed"], row["action"]), ("", "review"))

    def test_disputed_first_fixed_release_requires_review(self):
        doc = bulletin()
        doc["document"]["notes"][0]["text"] = doc["document"]["notes"][0]["text"].replace("20.12.8.2", "20.12.8")
        row, = parse(doc)
        self.assertEqual((row["fixed"], row["action"]), ("", "review"))
        self.assertIn("Conflicting", row["note"])

    def test_unknown_publisher_and_status_conflict_rejected(self):
        doc = bulletin()
        doc["document"]["publisher"]["namespace"] = "https://example.org"
        with self.assertRaises(ValueError):
            list(parse(doc))
        doc = bulletin()
        doc["vulnerabilities"][0]["product_status"]["fixed"] = ["item1"]
        with self.assertRaises(ValueError):
            list(parse(doc))
        doc = bulletin()
        doc["document"]["tracking"]["id"] = "cisco-sa-test/../../"
        with self.assertRaises(ValueError):
            list(parse(doc))
