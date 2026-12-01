"""Exercise damaged inference budgets and dump name collisions on detached images."""
import json
import sqlite3
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from fixed_images import FIX, ROOT, run, sha
from stage5 import BS, dump


def unpack(archive, folder):
    image = folder / "source.img"
    subprocess.run(["zstd", "-qd", archive, "-o", image], check=True)
    return image


def leaf(entries):
    data = struct.pack("<HHHHI", 0xf30a, len(entries), (BS - 12) // 12, 0, 0)
    for logical, length, physical in entries:
        data += struct.pack("<IHHI", logical, length, 0, physical)
    return data.ljust(BS, b"\0")


def budgets_and_names(binary, folder):
    archive = ROOT / "tests/fixtures/stage5/S2/deleted.img.zst"
    image = unpack(archive, folder)
    with image.open("r+b") as f:
        def write(block, data):
            f.seek(block * BS)
            f.write(data)

        # S2 blocks 15745..16383 are free. Two 40 MiB logical maps cannot
        # both fit in the 64 MiB source budget. The rejected tail remains free.
        for i in range(2):
            write(16000 + i, leaf([(0, 1, 16010 + i), (10239, 1, 16020 + i)]))
        write(16021, b"print('after budget')\n".ljust(BS, b"\0"))
        for i in range(3):
            write(16002 + i, leaf([(0, 32769, 16030), (1, 1, 16040 + i)]))
            write(16040 + i, bytes([i + 1]) * BS)
        # Header at EOF claims more bytes than can fit. A valid script follows it.
        hdr = b"{'descr': '|u1', 'shape': (65536,), 'fortran_order': False}\n"
        write(16382, (b"\x93NUMPY\x01\0" + struct.pack("<H", len(hdr)) + hdr).ljust(BS, b"\0"))
        write(16383, b"echo safe\n".ljust(BS, b"\0"))
    out = folder / "recovery"
    rows = dump(binary, image, out)
    assert any(r["path"] == "/study/large.npy" and r["engine"] == "journal" for r in rows)
    assert any(r["name"] == "block-16021.py" for r in rows)
    assert any(r["name"] == "block-16383.sh" for r in rows)
    assert all(r["name"] != "block-16382.npy" for r in rows)
    collisions = [r for r in rows if r["name"] == "block-16030.bin"]
    assert len(collisions) == len({r["output"] for r in collisions}) == 3
    for r in collisions:
        index = r["orphan_map"]["map_block"] - 16002
        assert (out / "dump" / r["output"]).read_bytes() == bytes(BS) + bytes([index + 1]) * BS
    with sqlite3.connect(out / "catalog") as db:
        warnings = json.loads(db.execute("SELECT warnings FROM source").fetchone()[0])
    assert "Inference incomplete: inferred output size limit" in warnings


def candidate_count(binary, folder):
    image = unpack(FIX / "F2/deleted.img.zst", folder)
    # Same BLOCK_UNINIT group as the fixed bitmap gate (1 KiB blocks).
    with image.open("r+b") as f:
        g = 3
        flags_at = 2048 + 64 * g + 18
        f.seek(flags_at)
        flags = int.from_bytes(f.read(2), "little")
        f.seek(flags_at)
        f.write((flags | 2).to_bytes(2, "little"))
        f.seek((1 + 8192 * g + 2048) * 1024)
        f.write(b"print(1)\n".ljust(1024, b"\0") * 4100)
    image.chmod(0o444)
    digest = sha(image)
    catalog = folder / "catalog"
    args = ["scan", "--source", image, "--catalog", catalog, "--json"]
    report = json.loads(run(binary, *args))
    assert "Inference incomplete: candidate count limit" in report["warnings"]
    with sqlite3.connect(catalog) as db:
        assert db.execute("SELECT count(*) FROM candidates WHERE engine != 'journal'").fetchone()[0] == 4096
    assert json.loads(run(binary, *args)) == report
    # A schema-5 cache predates the inference limits and must be recomputed.
    with sqlite3.connect(catalog) as db:
        db.execute("DELETE FROM candidates")
        db.execute("UPDATE source SET schema_version=5")
    assert json.loads(run(binary, *args)) == report
    assert sha(image) == digest


if __name__ == "__main__":
    for case in (budgets_and_names, candidate_count):
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as tmp:
            case(sys.argv[1], Path(tmp))
