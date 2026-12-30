"""Read-only Debian collector tests. No host package, process or network access."""
from datetime import datetime, timedelta
import hashlib
from io import BytesIO
import json
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from tools import collect_debian_patch as helper

PACKAGE = "openssh-server"
SOURCE_VERSION = "1:9.2p1-2+deb12u3"
BINARY_VERSION = SOURCE_VERSION + "+b1"
PATH = "/usr/sbin/sshd"
INFO = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=11, st_ino=22, st_ctime_ns=12345, st_size=5)
STATE = (b"124", PATH, False, (11, 22, 12345, 5))
STATUS = "\t".join((PACKAGE, "installed", "ok", "openssh", BINARY_VERSION, SOURCE_VERSION, "amd64"))
OWNER = f"{PACKAGE}: {PATH}"
SUM = hashlib.md5(b"hello", usedforsecurity=False).hexdigest() + "  usr/sbin/sshd"


class DebianTests(unittest.TestCase):
    def setUp(self):
        self.body = dict(schema=1, organization=str(uuid4()), project=str(uuid4()), asset=str(uuid4()),
                         key_id="1" * 64, snapshot="2" * 64, sequence=1, installed="", active="",
                         collected="", kbs=[], mapping=dict(vendor="debian", product="openssh",
                         platform="bookworm", package="debian:openssh"))
        self.release = dict(ID="debian", VERSION_CODENAME="bookworm")
        self.start_patch(patch.object(helper.platform, "freedesktop_os_release", return_value=self.release))
        self.origin = SimpleNamespace(trusted=True, origin="Debian", codename="bookworm-security")
        self.installed = SimpleNamespace(version=BINARY_VERSION, architecture="amd64", source_name="openssh",
                                         source_version=SOURCE_VERSION, origins=[self.origin])
        self.apt = Mock()
        self.apt.Cache.return_value = {PACKAGE: SimpleNamespace(installed=self.installed)}
        self.start_patch(patch.dict("sys.modules", {"apt": self.apt}))
        self.os = self.start_patch(patch.object(helper, "os"))
        self.os.stat.return_value = INFO
        self.os.fstat.return_value = INFO
        self.os.path.samefile.return_value = True
        self.os.readlink.return_value = PATH
        self.file = self.start_patch(patch.object(helper, "open", create=True))
        self.file.return_value = BytesIO(b"hello")
        self.file.return_value.fileno = lambda: 5
        self.stat = self.start_patch(patch.object(helper.Path, "stat", return_value=INFO))
        self.proc_stat = b"123 (sshd ) sample) S " + b"0 " * 18 + b"124 0"
        self.proc = self.start_patch(patch.object(helper.Path, "read_bytes", return_value=self.proc_stat))
        self.query = self.start_patch(patch.object(helper, "query", side_effect=[STATUS, OWNER, SUM, STATUS]))

    def start_patch(self, replacement):
        self.addCleanup(replacement.stop)
        return replacement.start()

    def collect(self):
        return helper.collect(self.body, PACKAGE, 123)

    def test_receipt_is_unsigned_and_contains_source_version_only(self):
        result = self.collect()
        self.assertEqual(set(result), set(self.body) - {"mapping"})
        self.assertEqual(result["installed"], SOURCE_VERSION)
        self.assertEqual(result["active"], SOURCE_VERSION)
        self.assertEqual(result["kbs"], [])
        self.assertEqual(datetime.fromisoformat(result["collected"]).utcoffset(), timedelta())
        self.assertEqual(self.body["installed"], "")
        self.assertNotIn(PATH, json.dumps(result))
        self.apt.Cache.assert_called_once_with(memonly=True)
        self.assertEqual(self.query.call_args_list[1].args, ("--search", "--", PATH))

    def test_command_output(self):
        template = BytesIO(json.dumps(self.body).encode("utf-8-sig"))
        argv = ["collector", "--template", "asset.json", "--package", PACKAGE, "--pid", "123"]
        with patch.object(helper.Path, "open", return_value=template), patch("sys.argv", argv), \
                patch("builtins.print") as output:
            helper.main()
        output.assert_called_once()
        result = json.loads(output.call_args.args[0])
        self.assertNotIn("mapping", result)
        self.assertEqual(result["active"], SOURCE_VERSION)

    def test_scope_and_binary_are_exact(self):
        for key, wrong in (("vendor", "ubuntu"), ("package", "debian:ssh"),
                           ("platform", "bullseye"), ("product", "openssh-server")):
            with self.subTest(field=key), self.assertRaises(ValueError):
                helper.collect(dict(self.body, mapping=dict(self.body["mapping"], **{key: wrong})), PACKAGE, 123)
        for package, pid in (("openssh*", 123), ("--help", 123), (PACKAGE, 0)):
            with self.assertRaises(ValueError):
                helper.collect(self.body, package, pid)
        self.release["ID"] = "ubuntu"
        with self.assertRaises(ValueError):
            self.collect()
        self.query.assert_not_called()

    def test_untrusted_or_unrelated_indexes_rejected(self):
        for item, name, wrong in ((self.origin, "trusted", False), (self.origin, "origin", "Local"),
                                  (self.origin, "codename", "bullseye-security"),
                                  (self.installed, "version", SOURCE_VERSION),
                                  (self.installed, "source_version", BINARY_VERSION),
                                  (self.installed, "source_name", "fork"),
                                  (self.installed, "architecture", "arm64")):
            self.query.side_effect = [STATUS]
            with self.subTest(field=name), patch.object(item, name, wrong), self.assertRaises(ValueError):
                self.collect()

    def test_replaced_or_changed_binary_never_declares_active(self):
        self.os.readlink.return_value = PATH + " (deleted)"
        self.query.side_effect = [STATUS, OWNER, STATUS]
        self.assertEqual(self.collect()["active"], "")
        self.os.readlink.return_value = PATH
        self.os.stat.return_value = SimpleNamespace(**dict(vars(INFO), st_ino=99))
        self.query.side_effect = [STATUS, OWNER, STATUS]
        self.assertEqual(self.collect()["active"], "")
        self.os.stat.return_value = INFO
        self.query.side_effect = [STATUS, OWNER, "0" * 32 + "  usr/sbin/sshd", STATUS]
        self.assertEqual(self.collect()["active"], "")

    def test_dpkg_and_owner_mismatches_rejected(self):
        for answers in ([STATUS.replace("\topenssh\t", "\tother\t")],
                        [STATUS.replace("installed", "unpacked")], [STATUS, "other: " + PATH],
                        [STATUS, OWNER + "\nother: " + PATH],
                        [STATUS, OWNER, "", STATUS.replace("+b1", "+b2")]):
            self.query.side_effect = answers
            with self.assertRaises(ValueError):
                self.collect()

    def test_process_identity_and_namespace(self):
        self.assertEqual(helper.process(123), STATE)
        self.proc.side_effect = [self.proc_stat, self.proc_stat.replace(b"124", b"125")]
        with self.assertRaises(ValueError):
            self.collect()
        self.os.path.samefile.return_value = False
        with self.assertRaises(ValueError):
            self.collect()

    def test_reject_duplicate_keys_or_prepopulated_data(self):
        with self.assertRaises(ValueError):
            json.loads('{"key_id":1,"key_id":2}', object_pairs_hook=helper.unique)
        for field in ({"active": "9"}, {"kbs": ["KB1234567"]}, {"sequence": True}, {"extra": 0}):
            with self.assertRaises(ValueError):
                helper.scope(dict(self.body, **field))
