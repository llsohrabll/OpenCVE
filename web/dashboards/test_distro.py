"""Offline Linux adapter checks. Never read a customer's inventory or contact a publisher."""

import json
import shutil
import subprocess
from unittest import TestCase, skipUnless

from dashboards.remediation.distro import compare, matches, parse_debian, parse_redhat, select_debian


CVE = "CVE-2024-6387"
CPE = "cpe:/o:redhat:enterprise_linux:9"


def debian():
    return {"openssh": {CVE: {
        "description": 'Punctuation } { \\" and Unicode ✓',
        "releases": {
            "bookworm": {"status": "resolved", "fixed_version": "1:9.2p1-2+deb12u3",
                         "repositories": {"bookworm": "1:9.2p1-2+deb12u10"}},
            "sid": {"status": "resolved", "fixed_version": "1:9.7p1-7"},
        },
    }}}


def redhat():
    return {"name": CVE, "affected_release": [
        {"product_name": "Red Hat Enterprise Linux 9", "advisory": "RHSA-2024:4312",
         "package": "openssh-0:8.7p1-38.el9_4.1", "cpe": CPE},
        {"product_name": "Red Hat Enterprise Linux 9.0 Update Services for SAP Solutions",
         "advisory": "RHSA-2024:4389", "package": "openssh-0:8.7p1-12.el9_0.1",
         "cpe": "cpe:/a:redhat:rhel_e4s:9.0"},
    ]}


class TrackerTests(TestCase):
    def test_full_document_streaming_subset_preserves_escaped_text_and_version(self):
        selected = debian()
        doc = {"first": {"TEMP-1": {}}, **selected, "last": {"TEMP-2": {}}}
        for raw in (json.dumps(doc, ensure_ascii=False).encode(), bytearray(json.dumps(doc).encode())):
            self.assertEqual(select_debian(raw, ["openssh"]), selected)
        rows = list(parse_debian(selected))
        self.assertEqual([r["branch"] for r in rows], ["bookworm", "sid"])
        self.assertEqual(rows[0]["fixed"], "1:9.2p1-2+deb12u3")
        self.assertEqual(rows[0]["url"], "https://security-tracker.debian.org/tracker/" + CVE)
        self.assertEqual(rows[0]["action"], "update")

    def test_truncated_duplicate_or_sparse_index_cannot_replace_a_known_fix(self):
        raw = json.dumps(debian()).encode()
        for invalid in (
            raw[:-1], raw + b"x", raw[:-1] + b"," + raw[1:],
            b'{"openssh":{}}', b'{"openssh":{"CVE-2024-6387":{"releases":{}}}}',
            raw[:-1] + b',"other":{"bad":NaN}}', raw.replace(b"sid", b"\xff"),
        ):
            with self.subTest(sample=invalid[-8:]), self.assertRaises(ValueError):
                select_debian(invalid, ["openssh"])
        with self.assertRaises(ValueError):
            select_debian(raw, ["openssh", "missing"])
        with self.assertRaises(ValueError):
            select_debian(raw, ["openssh"], ["CVE-2025-99999"])

    def test_numerical_zero_and_unknown_state_are_not_patch_versions(self):
        doc = debian()
        doc["openssh"][CVE]["releases"] = {
            "bookworm": {"status": "resolved", "fixed_version": "0"},
            "sid": {"status": "undetermined"},
            "trixie": {"status": "open"},
            "forky": {"status": "resolved", "fixed_version": "bad version"},
        }
        rows = list(parse_debian(doc))
        self.assertEqual([row["action"] for row in rows], ["review", "review", "no_fix", "review"])
        self.assertFalse(any(row["fixed"] for row in rows))

    def test_vendor_scope_branch_and_source_are_required(self):
        claim = dict(next(parse_debian(debian())), source="debian")
        item = dict(vendor="debian", product="openssh", package="debian:openssh", platform="bookworm")
        self.assertTrue(matches(claim, item))
        for update in ({"vendor": "ubuntu"}, {"product": "openssh-server"}, {"platform": "sid"},
                       {"package": "pkg:deb/debian/openssh"}, {"package": ""}, {"package": "custom:openssh"}):
            self.assertFalse(matches(claim, {**item, **update}))

    def test_redhat_keeps_alternatives_attached_to_their_cpes(self):
        first, second = (dict(r, source="redhat") for r in parse_redhat(redhat()))
        self.assertEqual(first["advisory"], "RHSA-2024:4312")
        self.assertEqual(first["url"], "https://access.redhat.com/errata/RHSA-2024:4312")
        self.assertEqual(second["fixed"], "0:8.7p1-12.el9_0.1")
        item = dict(vendor="redhat", product="openssh", package="redhat:openssh", platform=CPE)
        self.assertTrue(matches(first, item))
        self.assertFalse(matches(second, item))
        self.assertFalse(matches(first, dict(item, package="third-party:openssh")))
        self.assertIsNone(compare(first, "0:8.7p1-39.el8_0.1"))
        self.assertIsNone(compare(first, "0:8.7p1-39.module+el9"))
        self.assertEqual(compare(first, "0:8.7p1-38.el9_4.1"), 0)

    def test_redhat_exclusions_and_unknowns_are_not_updates(self):
        doc = redhat()
        doc["affected_release"][0]["advisory"] = "https://example.invalid/update"
        doc["package_state"] = [
            {"package_name": "openssh", "cpe": "cpe:/o:redhat:enterprise_linux:8",
             "fix_state": "Not affected"},
            {"package_name": "openssh", "cpe": "cpe:/o:redhat:enterprise_linux:7",
             "fix_state": "Out of support scope"},
            {"package_name": "openssh", "cpe": "cpe:/a:redhat:ceph_storage:5",
             "fix_state": "Not affected"},
        ]
        rows = list(parse_redhat(doc))
        self.assertEqual([r["action"] for r in rows], ["review", "update", "not_affected", "review"])
        self.assertEqual(rows[0]["fixed"], "")
        self.assertTrue(all(r["url"].startswith("https://access.redhat.com/") for r in rows))

    def test_bad_schema_rejected(self):
        for doc in (None, {}, {"name": CVE, "affected_release": "invalid"}, {"name": CVE, "package_state": [{}]}):
            with self.assertRaises(ValueError):
                list(parse_redhat(doc))
        for doc in (None, {"openssh": "x"}, {"openssh": {CVE: [{}]}}):
            with self.assertRaises(ValueError):
                list(parse_debian(doc))


class VersionTests(TestCase):
    def ascending(self, scheme, seq):
        for first, second in zip(seq, seq[1:]):
            with self.subTest(scheme=scheme, pair=(first, second)):
                self.assertEqual(compare(dict(source=scheme, fixed=second), first), -1)
                self.assertEqual(compare(dict(source=scheme, fixed=first), second), 1)
                self.assertEqual(compare(dict(source=scheme, fixed=first), first), 0)

    def test_ver_04_rpm_evr_and_backports(self):
        self.ascending("redhat", ["1.0~beta2-1", "1.0-1", "1.0-2", "1.0-10",
                                  "1.0^20240501-1", "1.0.1-1", "0:9.9-9", "1:1.0-1"])
        self.assertEqual(compare(dict(source="redhat", fixed="0:1.0-1"), "1.0-01"), 0)

    def test_ver_05_06_debian_epoch_and_release_order(self):
        self.ascending("debian", ["1.0~~", "1.0~rc1", "1.0", "1.0-2", "1.0-10",
                                  "1.0a", "1.0+dfsg-1", "1:1.0-1"])
        current = dict(next(parse_debian(debian())), source="debian")
        self.assertEqual(compare(current, "1:9.2p1-2+deb12u2"), -1)
        self.assertEqual(compare(current, "1:9.2p1-2+deb12u10"), 1)

    @skipUnless(shutil.which("dpkg"), "dpkg is available in the Linux web image")
    def test_parity_with_dpkg_on_fixed_boundary_vectors(self):
        for a, b in [("1.0-2", "1.0-10"), ("1.0~rc1", "1.0"), ("1.0", "1.0-0"),
                     ("1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u10"), ("1:1.2-3", "9.0-1")]:
            order = compare(dict(source="debian", fixed=b), a)
            result = subprocess.run(
                ["dpkg", "--compare-versions", a, {-1: "lt", 0: "eq", 1: "gt"}[order], b],
                check=False, timeout=3,
            )
            self.assertEqual(result.returncode, 0)

    def test_ver_15_malformed_inputs_cannot_signal_a_fix(self):
        for source in ("debian", "redhat"):
            claim = dict(source=source, fixed="1.0-1")
            for value in (None, [], {}, 3, "", "1.0-", "1 0", "blah:1-1", "1" * 241, "۲.۳-1", "*"):
                self.assertIsNone(compare(claim, value))
        self.assertIsNone(compare(dict(source="unknown", fixed="2.0"), "1.0"))
