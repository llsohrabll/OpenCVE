"""Local MSRC format and applicability controls using synthetic CVRF snapshots."""
from unittest import TestCase

from dashboards.remediation.msrc import compare, matches, parse_msrc

CVE = "CVE-2099-10001"
X64 = "Windows 11 Version 24H2 for x64-based Systems"
ARM = "Windows 11 Version 24H2 for ARM64-based Systems"


def fix(pid="90001", kb="7000001", **options):
    return {
        "Type": 2,
        "ProductID": [pid],
        "Description": {"Value": kb},
        "FixedBuild": "10.0.26100.100",
        "SubType": "Security Update",
        "RestartRequired": {"Value": "Yes"},
        "Supercedence": "7000000",
        "URL": "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB" + kb,
        **options,
    }


def bulletin(*remedies, ids=("90001", "90002")):
    return {
        "DocumentTracking": {"Identification": {"ID": {"Value": "2099-Jan"}}},
        "ProductTree": {"FullProductName": [
            {"ProductID": "90001", "Value": X64},
            {"ProductID": "90002", "Value": ARM},
            {"ProductID": "90003-90001", "Value": "Example Runtime on " + X64},
        ]},
        "Vulnerability": [{
            "CVE": CVE,
            "ProductStatuses": [{"Type": 3, "ProductID": list(ids)}],
            "Remediations": list(remedies),
        }],
    }


class MicrosoftAdvisories(TestCase):
    def test_adv_01_snapshot_scope_and_filter(self):
        doc = bulletin(fix(), fix("90002", "7000002"))
        v = doc["Vulnerability"][0]
        doc["Vulnerability"].extend([{**v, "CVE": "CVE-2099-10002"},
                                    {**v, "CVE": "CVE-2099-10003"},
                                    {**v, "CVE": "ADV2099-123"}])
        self.assertEqual(len(list(parse_msrc(doc))), 6)
        rows = list(parse_msrc(doc, {CVE}))
        self.assertEqual({(r["product"], r["kb"]) for r in rows},
                         {(X64, "KB7000001"), (ARM, "KB7000002")})
        self.assertEqual(list(parse_msrc(doc, set())), [])

    def test_adv_02_edition_with_no_fix_does_not_inherit_a_kb(self):
        x64, arm = parse_msrc(bulletin(fix()))
        self.assertEqual(x64["identity"], "90001")
        self.assertEqual(x64["branch"], "Windows build 10.0.26100")
        self.assertEqual(x64["url"], "https://support.microsoft.com/help/7000001")
        self.assertEqual(x64["restart"], True)
        self.assertEqual(x64["extra"]["supersedes"], ["KB7000000"])
        self.assertEqual(arm["action"], "review")
        self.assertEqual((arm["kb"], arm["fixed"]), ("", ""))
        self.assertIsNone(arm["restart"])

    def test_adv_03_keep_alternatives_and_hotpatch_distinct(self):
        regular, hotpatch = parse_msrc(bulletin(
            fix(), fix(kb="7000002", SubType="Security Hotpatch Update",
                       RestartRequired={"Value": "No"}), ids=["90001"]))
        self.assertNotEqual(regular["kb"], hotpatch["kb"])
        self.assertIs(hotpatch["restart"], False)
        self.assertIsNone(compare(hotpatch, "10.0.26100.100"))

    def test_adv_05_reference_never_creates_a_kb_or_fixed_build(self):
        row, = parse_msrc(bulletin(fix(Type=3, URL="https://example.invalid/patch"),
                                  ids=["90001"]))
        self.assertEqual((row["action"], row["kb"], row["fixed"]), ("review", "", ""))

    def test_adv_06_issuer_fields_only_and_generated_official_urls(self):
        row, = parse_msrc(bulletin(fix(URL="https://example.invalid/"),
                                  ids=["90001"]))
        self.assertEqual(row["action"], "update")
        self.assertNotIn("example.invalid", str(row))
        self.assertEqual(row["url"], "https://support.microsoft.com/help/7000001")
        row, = parse_msrc(bulletin(fix(kb="Release Notes", URL=""), ids=["90001"]))
        self.assertEqual(row["kb"], "")
        self.assertEqual(row["url"], "https://msrc.microsoft.com/update-guide/vulnerability/" + CVE)
        self.assertIsNone(compare(row, "10.0.26100.101"))

    def test_adv_10_conflicts_and_unresolved_scope_require_review(self):
        row, = parse_msrc(bulletin(fix(URL="https://catalog.update.microsoft.com/?q=KB7000999"),
                                  ids=["90001"]))
        self.assertEqual(row["action"], "review")
        self.assertNotIn("catalog", row["extra"])
        self.assertIsNone(compare(row, "10.0.26100.100"))
        doc = bulletin(fix(), ids=["90001"])
        doc["Vulnerability"][0]["ProductStatuses"].append({"Type": 1, "ProductID": ["90001"]})
        self.assertEqual(next(parse_msrc(doc))["action"], "review")
        for data in (bulletin(fix("44444")), bulletin(fix(GroupID=["unresolved"])), {}, None):
            with self.assertRaises(ValueError):
                list(parse_msrc(data))

    def test_no_component_fallback_to_host(self):
        row, = parse_msrc(bulletin(fix("90003-90001"), ids=["90003-90001"]))
        self.assertEqual(row["identity"], "90003-90001")
        self.assertFalse(matches(row, {"vendor": "microsoft", "product": "windows_11",
                                       "platform": "msrc:90001"}))
        self.assertIsNone(compare(row, "10.0.26100.101"))

    def test_ver_01_match_exact_product_and_servicing_family(self):
        row = next(parse_msrc(bulletin(fix())))
        data = {"vendor": "microsoft", "product": "windows_11", "platform": "msrc:90001"}
        self.assertTrue(matches(row, data))
        self.assertTrue(matches(row, {**data, "product": X64.lower().replace(" ", "_"),
                                      "platform": "x64"}))
        for change in ({"product": ARM}, {"product": "windows_10"}, {"platform": ""},
                       {"platform": "msrc:90002"}, {"product": X64, "platform": "arm64"},
                       {"vendor": "other"}):
            self.assertFalse(matches(row, {**data, **change}))
        self.assertEqual(compare(row, "10.0.26100.99"), -1)
        self.assertEqual(compare(row, "10.0.26100.100"), 0)
        self.assertEqual(compare(row, "10.0.26100.101"), 1)
        for unqualified in ("10.0.26101.101", "10.0.26099.110", "10.0.26100.101-preview",
                            "10.0.26100.01", "10.0.26100", "KB7000002", "1" * 5000,
                            "10.0.26100.101\n", "", None, 42):
            self.assertIsNone(compare(row, unqualified))

    def test_adv_16_preserve_exact_alternative_after_partial_withdrawal(self):
        doc = bulletin(fix(), fix(kb="7000002"), ids=["90001"])
        self.assertEqual(len(list(parse_msrc(doc))), 2)
        doc["Vulnerability"][0]["Remediations"].pop(0)
        self.assertEqual([r["kb"] for r in parse_msrc(doc)], ["KB7000002"])

    def test_conflicting_identity_and_unsupported_document_fail_closed(self):
        doc = bulletin(fix())
        doc["ProductTree"]["FullProductName"].append({"ProductID": "90001", "Value": ARM})
        with self.assertRaises(ValueError):
            list(parse_msrc(doc))
        doc = bulletin(fix())
        doc["DocumentTracking"]["Identification"]["ID"]["Value"] = "not-a-month"
        with self.assertRaises(ValueError):
            list(parse_msrc(doc))
