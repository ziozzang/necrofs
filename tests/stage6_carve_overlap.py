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
            image.chmod(0o444)
            before = sha(image)
            try:
                report = json.loads(run(BINARY, "scan", "--source", image,
                                        "--catalog", db, "--json"))
            finally:
                self.assertEqual(before, sha(image))
            with sqlite3.connect(db) as catalog:
                rows = [json.loads(r[0]) for r in catalog.execute(
                    "select record_json from candidates")]
            self.assertTrue(any(r["engine"] == "journal" for r in rows))
            return report, objects, {r["git_oid"] for r in rows if r.get("git_oid")}

    def test_inflated_objects_do_not_abort_scan(self):
        report, objects, found = self.scan_objects(
            [bytes([i + 1]) * (14 << 20) for i in range(5)], 9)
        self.assertTrue(found and found <= set(objects))
        if found != set(objects):
            self.assertTrue(any("LIMIT" in w or "BUDGET" in w for w in report["warnings"]))

    def test_zlib_level_three_is_discovered(self):
        _, objects, found = self.scan_objects([b"sample level three"], 3)
        self.assertEqual(set(objects), found)


if __name__ == "__main__":
    BINARY = sys.argv.pop(1)
    unittest.main()
