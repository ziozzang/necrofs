"""Carve NPY time arrays from unallocated blocks of a private image."""
import json
import sqlite3
import struct
import sys
import tempfile
from pathlib import Path

from fixed_images import ROOT, run, sha
from stage5 import BS, dump
from stage5_limits import unpack


def array(descriptor, endian):
    header = f"{{'descr': '{descriptor}', 'fortran_order': False, 'shape': (700,), }}"
    header = header.encode().ljust(117) + b"\n"
    return (b"\x93NUMPY\x01\0" + struct.pack("<H", len(header)) + header
            + struct.pack(endian + "700q", *range(-350, 350)))


def main(binary):
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        folder = Path(tmp)
        image = unpack(ROOT / "tests/fixtures/stage5/S2/deleted.img.zst", folder)
        valid = {16000: array("<M8[ns]", "<"), 16004: array(">m8[3ms]", ">"),
                 16008: array("<M8", "<")}
        invalid = {16012: "<M4[D]", 16016: "<m8[0s]", 16020: "<M8[moon]",
                   16024: "<m8[999999999999s]"}
        with image.open("r+b") as disk:
            for block, data in (valid | {b: array(d, "<") for b, d in invalid.items()}).items():
                disk.seek(block * BS)
                disk.write(data)

        result = folder / "result"
        rows = {r["name"]: r for r in dump(binary, image, result)}
        for block, data in valid.items():
            row = rows[f"block-{block}.npy"]
            assert row["engine"] == "carve"
            assert (result / "dump" / row["output"]).read_bytes() == data
        for block in invalid:
            assert f"block-{block}.npy" not in rows

        catalog = result / "catalog"
        with sqlite3.connect(catalog) as db:
            db.execute("UPDATE source SET schema_version=13")
            db.execute("DELETE FROM candidates WHERE engine='carve'")
        before = sha(image)
        files = json.loads(run(binary, "filter", "--source", image, "--catalog", catalog,
                               "--json"))["files"]
        assert {f"block-{b}.npy" for b in valid} <= {r["name"] for r in files}
        assert sha(image) == before


if __name__ == "__main__":
    main(sys.argv[1])
