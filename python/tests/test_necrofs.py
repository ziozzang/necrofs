"""Tests for the necrofs Python bindings against a freshly built shared library.

Needs two environment variables, which ``cargo test -p necrofs-ffi --test python`` sets:

* ``NECROFS_LIB``: the built ``libnecrofs_ffi.so`` / ``.dylib`` / ``necrofs_ffi.dll``;
* ``NECROFS_TEST_FIXTURES``: ``fixtures.json`` written next to synthetic GPT/FAT32 and
  Ext4 images by ``cargo run -p necrofs-ffi --example ffi_fixtures -- <folder>``.

Run by hand with ``python3 -m pytest python/tests`` or
``python3 -m unittest discover -s python/tests`` (with ``python`` on ``PYTHONPATH``).
Without the variables the tests are skipped with this explanation, unless
``NECROFS_TEST_STRICT=1`` (as in the cargo hook) turns that into a failure.
"""

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import necrofs  # noqa: E402

SETUP_HINT = (
    "set NECROFS_LIB to the built necrofs-ffi shared library and NECROFS_TEST_FIXTURES to the "
    "fixtures.json written by `cargo run -p necrofs-ffi --example ffi_fixtures -- <folder>` "
    "(or run `cargo test -p necrofs-ffi --test python`, which does both)"
)


def load_fixtures():
    manifest = os.environ.get("NECROFS_TEST_FIXTURES")
    if not manifest or not os.environ.get("NECROFS_LIB"):
        if os.environ.get("NECROFS_TEST_STRICT") == "1":
            raise RuntimeError("NECROFS_TEST_STRICT=1 but fixtures are missing: " + SETUP_HINT)
        raise unittest.SkipTest(SETUP_HINT)
    with open(manifest, encoding="utf-8") as fh:
        return json.load(fh)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def names(report, live):
    return {e["name"].lower() for e in report["entries"] if e["live"] == live}


class NecrofsTestCase(unittest.TestCase):
    fixtures = None

    @classmethod
    def setUpClass(cls):
        cls.fixtures = load_fixtures()
        cls.fat = cls.fixtures["fat32"]
        cls.ext = cls.fixtures["ext4"]

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="necrofs-py-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class LibraryTests(NecrofsTestCase):
    def test_version_matches_package(self):
        self.assertEqual(necrofs.version(), necrofs.__version__)
        self.assertEqual(necrofs.abi_version(), necrofs.ABI_VERSION)

    def test_library_path_honours_env(self):
        self.assertEqual(necrofs.library_path(), Path(os.environ["NECROFS_LIB"]))
        saved = os.environ["NECROFS_LIB"]
        try:
            os.environ["NECROFS_LIB"] = str(self.tmp / "missing" / "libnecrofs_ffi.so")
            with self.assertRaises(necrofs.NecrofsError) as ctx:
                necrofs.library_path()
            self.assertEqual(ctx.exception.code, "LIBRARY_NOT_FOUND")
            os.environ["NECROFS_LIB"] = str(Path(saved).parent)
            self.assertEqual(necrofs.library_path().name, Path(saved).name)
        finally:
            os.environ["NECROFS_LIB"] = saved

    def test_hash_file_matches_hashlib(self):
        path = self.tmp / "hello.txt"
        path.write_bytes(b"hello world")
        h = necrofs.hash_file(path)
        self.assertEqual(h["sha256"], hashlib.sha256(b"hello world").hexdigest())
        self.assertEqual(h["sha1"], hashlib.sha1(b"hello world").hexdigest())
        self.assertEqual(h["md5"], hashlib.md5(b"hello world").hexdigest())
        self.assertEqual(h["bytes"], 11)

    def test_smart_decode_nvme(self):
        log = bytearray(512)
        log[0] = 0x04  # reliability degraded
        log[1:3] = (315).to_bytes(2, "little")  # 42 C
        report = necrofs.smart_decode(bytes(log), "nvme")
        self.assertEqual(report["status"], "CRITICAL_IMAGING_RECOMMENDED")
        with self.assertRaises(necrofs.NecrofsError) as ctx:
            necrofs.smart_decode(b"\x00" * 100, "nvme")
        self.assertEqual(ctx.exception.code, "USAGE")
        with self.assertRaises(necrofs.NecrofsError) as ctx:
            necrofs.smart_decode(b"", "scsi")
        self.assertEqual(ctx.exception.code, "USAGE")


class Fat32Tests(NecrofsTestCase):
    def test_probe(self):
        summary = necrofs.probe(self.fat["path"])
        self.assertEqual(summary["table"], "gpt")
        self.assertEqual(summary["regions"][0]["fs"], "fat32")
        self.assertEqual(summary["regions"][0]["partition"], self.fat["partition"])

    def test_scan_live_and_deleted(self):
        report = necrofs.scan(self.fat["path"], partition=self.fat["partition"])
        self.assertEqual(report["filesystem"], "fat32")
        self.assertIn(self.fat["live"]["name"], names(report, True))
        self.assertIn(self.fat["deleted"]["name"], names(report, False))
        live = necrofs.scan(
            self.fat["path"], partition=self.fat["partition"], include_deleted=False
        )
        self.assertTrue(all(e["live"] for e in live["entries"]))

    def test_scan_only_and_filters(self):
        only = necrofs.scan(
            self.fat["path"], partition=self.fat["partition"], only=[self.fat["live"]["name"]]
        )
        self.assertEqual(len(only["entries"]), 1)
        entry = only["entries"][0]
        self.assertEqual(entry["size"], self.fat["live"]["size"])
        self.assertEqual(entry["sha256"], self.fat["live"]["sha256"])
        deleted = necrofs.scan(
            self.fat["path"], partition=self.fat["partition"], filters=["kind:deleted"]
        )
        self.assertTrue(deleted["entries"])
        self.assertTrue(all(e["deleted"] for e in deleted["entries"]))
        quick = necrofs.scan(self.fat["path"], partition=self.fat["partition"], quick=True)
        self.assertIn(self.fat["live"]["name"], names(quick, True))

    def test_scan_catalog(self):
        catalog = self.tmp / "catalog.sqlite"
        first = necrofs.scan(self.fat["path"], partition=self.fat["partition"], catalog=catalog)
        self.assertTrue(catalog.is_file())
        again = necrofs.scan(self.fat["path"], partition=self.fat["partition"], catalog=catalog)
        self.assertEqual(len(first["entries"]), len(again["entries"]))

    def test_extract_matches_sha256(self):
        before = sha256(self.fat["path"])
        target = self.tmp / "recovered"
        report = necrofs.extract(self.fat["path"], target, partition=self.fat["partition"])
        self.assertEqual(report["verify_failures"], 0, report)
        for expected in (self.fat["live"], self.fat["deleted"]):
            matches = [
                f for f in report["files"] if f["path"].lower().endswith(expected["name"])
            ]
            self.assertEqual(len(matches), 1, report)
            written = matches[0]
            self.assertTrue(written["verified"])
            self.assertEqual(sha256(written["output"]), expected["sha256"])
            self.assertEqual(written["sha256"], expected["sha256"])
        self.assertEqual(sha256(self.fat["path"]), before, "source must stay untouched")

    def test_check(self):
        whole = necrofs.check(self.fat["path"])
        self.assertEqual(whole["filesystem"], "partition_table")
        self.assertTrue(whole["ok"], whole)
        part = necrofs.check(self.fat["path"], partition=self.fat["partition"])
        self.assertEqual(part["filesystem"], "fat32")

    def test_errors_raise_necrofs_error(self):
        with self.assertRaises(necrofs.NecrofsError) as ctx:
            necrofs.probe(self.tmp / "no-such.img")
        self.assertNotEqual(ctx.exception.code, "PANIC")
        self.assertTrue(ctx.exception.message)
        with self.assertRaises(necrofs.NecrofsError) as ctx:
            necrofs.scan(self.fat["path"], partition=self.fat["partition"], filters=["colour:red"])
        self.assertEqual(ctx.exception.code, "USAGE")
        with self.assertRaises(necrofs.NecrofsError) as ctx:
            necrofs.scan(self.fat["path"], partition=1, offset=0)
        self.assertEqual(ctx.exception.code, "USAGE")
        with self.assertRaises(necrofs.NecrofsError) as ctx:
            necrofs.scan(self.fat["path"], only="report.pdf")
        self.assertEqual(ctx.exception.code, "USAGE")
        # The library stays usable after errors.
        self.assertEqual(necrofs.probe(self.fat["path"])["table"], "gpt")


class Ext4Tests(NecrofsTestCase):
    def test_probe_scan_extract(self):
        before = sha256(self.ext["path"])
        self.assertEqual(necrofs.probe(self.ext["path"])["regions"][0]["fs"], "ext4")
        report = necrofs.scan(self.ext["path"])
        self.assertIn(self.ext["live"]["name"], names(report, True))
        self.assertIn(self.ext["deleted"]["name"], names(report, False))
        target = self.tmp / "ext"
        wanted = [self.ext["live"]["name"], self.ext["deleted"]["name"]]
        extracted = necrofs.extract(self.ext["path"], target, only=wanted)
        self.assertEqual(extracted["verify_failures"], 0, extracted)
        for expected in (self.ext["live"], self.ext["deleted"]):
            matches = [f for f in extracted["files"] if f["path"].endswith(expected["name"])]
            self.assertEqual(len(matches), 1, extracted)
            self.assertEqual(sha256(matches[0]["output"]), expected["sha256"])
        self.assertEqual(sha256(self.ext["path"]), before, "source must stay untouched")


if __name__ == "__main__":
    unittest.main()
