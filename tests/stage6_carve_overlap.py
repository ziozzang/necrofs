"""Image regressions for integration with the concurrent stage 5 carving changes.

Run with python3 tests/stage6_carve_overlap.py path/to/necrofs.
"""
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
import zlib

from fixed_images import FIX, ROOT, run, sha


class CarveIntegration(unittest.TestCase):
    def scan_objects(self, payloads, level):
        with tempfile.TemporaryDirectory(dir=ROOT) as work:
            work = Path(work)
            image = work / "volume.img"
            db = work / "catalog"
            run("zstd", "-qd", FIX / "F1/deleted.img.zst", "-o", image)
            objects = []
            # Keep objects contiguous and away from blocks claimed by the journal oracle.
            with image.open("r+b") as disk:
                for i, payload in enumerate(payloads):
                    obj = f"blob {len(payload)}".encode() + b"\0" + payload
                    objects.append(hashlib.sha1(obj).hexdigest())
                    data = zlib.compress(obj, level)
                    first = image.stat().st_size // 4096 - 256 + i * 32
                    assert len(data) <= 32 * 4096
                    for block in range(first, first + (len(data) + 4095) // 4096):
                        assert "not in use" in run("debugfs", "-R", f"testb {block}", image)
                    disk.seek(first * 4096)
                    disk.write(data)
                # A later ordinary file must survive exhaustion of the Git budget.
                last = image.stat().st_size // 4096 - 1
                self.assertIn("not in use", run("debugfs", "-R", f"testb {last}", image))
                disk.seek(last * 4096)
                disk.write(b"#!/bin/sh\necho later\n".ljust(4096, b"\0"))
            image.chmod(0o444)
            before = sha(image)
            scan = (BINARY, "scan", "--source", image, "--catalog", db, "--json")
            try:
                report = json.loads(run(*scan))
            finally:
                self.assertEqual(before, sha(image))
            with sqlite3.connect(db) as catalog:
                rows = [json.loads(r[0]) for r in catalog.execute(
                    "select record_json from candidates")]
            # Either previous branch could produce version 6 without these objects.
            with sqlite3.connect(db) as catalog:
                catalog.execute("update source set schema_version=6")
                catalog.execute("delete from candidates where engine='auxiliary'")
            try:
                self.assertEqual(report, json.loads(run(*scan)))
            finally:
                self.assertEqual(before, sha(image))
            self.assertTrue(any(r["engine"] == "journal" for r in rows))
            self.assertTrue(any(r["name"] == f"block-{last}.sh" for r in rows))
            return report, objects, {r["git_oid"] for r in rows if r.get("git_oid")}

    def test_inflated_objects_do_not_abort_scan(self):
        report, objects, found = self.scan_objects(
            [bytes([i + 1]) * (14 << 20) for i in range(5)], 9)
        self.assertEqual(set(objects[:4]), found)
        self.assertIn("Inference incomplete: AUXILIARY_INFLATE_LIMIT", report["warnings"])

    def test_zlib_level_three_is_discovered(self):
        _, objects, found = self.scan_objects([b"sample level three"], 3)
        self.assertEqual(set(objects), found)


if __name__ == "__main__":
    BINARY = sys.argv.pop(1)
    unittest.main()
