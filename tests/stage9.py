"""Check isolated ext3 map evidence on a private copy of the kernel-rm fixture."""

import hashlib
import json
import sqlite3
import struct
import sys
import tempfile
from pathlib import Path

from fixed_images import FIX, ROOT, run, sha
from stage5 import BS, dump, journal_only


def array(count):
    header = f"{{'descr': '|u1', 'shape': ({count},), 'fortran_order': False}}"
    header = header.encode().ljust(117) + b"\n"
    return (b"\x93NUMPY\x01\0" + struct.pack("<H", len(header)) + header
            + bytes(range(256)) * (count // 256) + bytes(range(count % 256)))


def main(binary):
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        folder = Path(tmp)
        image = folder / "source.img"
        run("zstd", "-qd", "--sparse", FIX / "F4/deleted.img.zst", "-o", image)
        journal_only(image)
        end = image.stat().st_size // BS
        maps = []
        with image.open("r+b") as disk:
            for i, count in enumerate([12 * BS, BS, 13 * BS, BS]):
                data = array(count)
                start = end - 120 + 24 * i
                home = start + 12
                maps.append(home)
                # An interposed indirect block separates the prefix from its last block.
                assert all("not in use" in run("debugfs", "-R", f"testb {n}", image)
                           for n in range(start, home + 3))
                disk.seek(start * BS)
                disk.write(data[:12 * BS])
                disk.seek(home * BS)
                pointers = struct.pack("<I", home + 1)
                if i == 3:
                    pointers += struct.pack("<I", home + 2)
                disk.write(pointers.ljust(BS, b"\0"))
                disk.write(data[12 * BS:])
        rows = dump(binary, image, folder / "result")
        found = {r["orphan_map"]["map_block"]: r for r in rows if r.get("orphan_map")}
        assert set(maps[1:]).isdisjoint(found)
        row = found[maps[0]]
        assert row["orphan_map"]["assumed_prefix_blocks"] == 12
        assert row["engine"] == "orphan" and row["confidence"] == "MAPPED_ORPHAN"
        assert set(row["flags"]) >= {"CONTIG_ASSUMED", "FREE_MAP", "LOW_CONFIDENCE"}
        assert row["name_status"] == "fallback" and not row["size_exact"]
        digest = hashlib.sha256(array(12 * BS)).hexdigest()
        assert sha(folder / "result/dump" / row["output"]) == digest

        catalog = folder / "result/catalog"
        with sqlite3.connect(catalog) as db:
            db.execute("UPDATE source SET schema_version=12")
            db.execute("DELETE FROM candidates WHERE engine='orphan'")
        before = sha(image)
        refreshed = json.loads(run(binary, "filter", "--source", image, "--catalog", catalog,
                                   "--json"))["files"]
        assert any(r["engine"] == "orphan" and r["content_sha256"] == digest for r in refreshed)
        assert sha(image) == before


if __name__ == "__main__":
    main(sys.argv[1])
