"""Offline publisher-only appliance claims using synthetic release matrices."""
from unittest import TestCase

from dashboards.remediation.edge_vendors import CNA_IDS, parse

CVE = "CVE-2099-10000"
FORTI = "https://fortiguard.com/psirt/FG-IR-99-111"
PAN = "https://security.paloaltonetworks.com/" + CVE


def record(source, product, versions, solution):
    vendor, url = (("Fortinet", FORTI) if source == "fortinet" else ("Palo Alto Networks", PAN))
    return {"dataType": "CVE_RECORD", "dataVersion": "5.2",
            "cveMetadata": {"assignerOrgId": CNA_IDS[source], "cveId": CVE, "state": "PUBLISHED"},
            "containers": {"cna": {
                "providerMetadata": {"orgId": CNA_IDS[source]},
                "references": [{"url": url}],
                "affected": [{"vendor": vendor, "product": product, "versions": versions}],
                "solutions": [{"lang": "en", "value": solution}],
            }}}


def forti(solution="Upgrade to FortiOS version 7.4.9 or above"):
    return record("fortinet", "FortiOS", [{
        "version": "7.4.0", "lessThanOrEqual": "7.4.6", "status": "affected", "versionType": "semver"
    }], solution)


def pan():
    return record("paloalto", "PAN-OS", [{
        "version": "11.1.0", "lessThan": "11.1.13, 11.1.10-h6", "status": "affected",
        "versionType": "custom", "changes": [
            {"at": "11.1.13", "status": "unaffected"},
            {"at": "11.1.10-h6", "status": "unaffected"},
        ]
    }], "PAN-OS 11.1  Upgrade to 11.1.13 or later.\n11.1.10  Upgrade to 11.1.10-h6 or later.")


class ApplianceClaims(TestCase):
    def test_exact_fortinet_release_and_named_upgrade(self):
        row, = parse("fortinet", forti())
        self.assertEqual((row["action"], row["fixed"], row["branch"]), ("update", "7.4.9", "7.4"))
        self.assertEqual(row["extra"], {"scheme": "fortinet", "lower": "7.4.0", "upper": "7.4.6"})
        self.assertEqual(row["url"], "https://fortiguard.fortinet.com/psirt/FG-IR-99-111")

    def test_no_guessed_successor_or_cross_product_fix(self):
        for advice in ("", "Upgrade to FortiProxy version 7.4.9 or above",
                       "Upgrade to FortiOS version 7.6.1 or above",
                       "Upgrade to upcoming FortiOS version 7.4.9 or above",
                       "Upgrade to FortiOS version 7.4.5 or above",
                       "Upgrade to FortiOS version 7.4.8 or above\nUpgrade to FortiOS version 7.4.9 or above"):
            with self.subTest(advice=advice):
                row, = parse("fortinet", forti(advice))
                self.assertEqual((row["action"], row["fixed"]), ("review", ""))

    def test_mixed_scopes_stay_for_review(self):
        for key, value in (("platforms", ["edge"]), ("modules", ["restricted"])):
            doc = forti()
            doc["containers"]["cna"]["affected"][0][key] = value
            row, = parse("fortinet", doc)
            self.assertEqual(row["action"], "review")
        doc = forti()
        doc["containers"]["cna"]["affected"][0]["versions"].append(
            {"version": "7.4.3", "status": "unaffected"})
        row, = parse("fortinet", doc)
        self.assertEqual(row["action"], "review")

    def test_multi_bound_panos_names_maintenance_fixes(self):
        row, = parse("paloalto", pan())
        self.assertEqual((row["fixed"], row["branch"], row["url"]), ("11.1.13", "11.1", PAN))
        self.assertEqual(row["extra"]["alternatives"], ["11.1.10-h6"])
        self.assertEqual(row["extra"]["maintenance"], "11.1.13")

    def test_panos_corroborates_named_fix_in_older_prose_format(self):
        doc = pan()
        cna = doc["containers"]["cna"]
        version = cna["affected"][0]["versions"][0]
        version.update(lessThan="11.1.10-h6", changes=version["changes"][1:])
        cna["solutions"][0]["value"] = "This issue is fixed in PAN-OS 10.2.3-h1, PAN-OS 11.1.10-h6, and later versions."
        row, = parse("paloalto", doc)
        self.assertEqual(row["fixed"], "11.1.10-h6")
        cna["solutions"][0]["value"] = "Upgrade to 11.1.10-h60 or later"
        row, = parse("paloalto", doc)
        self.assertEqual(row["action"], "review")

    def test_no_inference_from_exclusions_or_unconfirmed_boundaries(self):
        for edit in ({"changes": []}, {"lessThan": "11.1.14"}, {"lessThan": "11.1.13, 11.2.14"},
                     {"changes": [{"at": "11.1.13", "status": "affected"}]}):
            doc = pan()
            doc["containers"]["cna"]["affected"][0]["versions"][0].update(edit)
            row, = parse("paloalto", doc)
            self.assertEqual((row["fixed"], row["action"]), ("", "review"))
        doc = pan()
        doc["containers"]["cna"]["solutions"] = []
        row, = parse("paloalto", doc)
        self.assertEqual(row["action"], "review")

    def test_publisher_state_origin_and_advisory_binding(self):
        for key, value in (("state", "REJECTED"), ("assignerOrgId", CNA_IDS["fortinet"]),
                           ("cveId", "CVE-2099-33333")):
            doc = pan()
            doc["cveMetadata"][key] = value
            with self.assertRaises(ValueError):
                list(parse("paloalto", doc))
        for url in (FORTI + "?external=1", FORTI.replace(".com", ".com.example"),
                    FORTI.replace("https:", "http:")):
            doc = forti()
            doc["containers"]["cna"]["references"] = [{"url": url}]
            with self.assertRaises(ValueError):
                list(parse("fortinet", doc))
        doc = forti()
        doc["containers"]["cna"]["providerMetadata"]["orgId"] = CNA_IDS["paloalto"]
        with self.assertRaises(ValueError):
            list(parse("fortinet", doc))
