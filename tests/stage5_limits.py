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

    # Force a three-way flat collision on a 255-byte UTF-8 basename.
    name = "한" * 85
    with sqlite3.connect(out / "catalog") as db:
        # Model three catalog paths referring to the same physical content.
        shared = collisions[0]
        for rowid, record in db.execute("SELECT rowid,record_json FROM candidates").fetchall():
            row = json.loads(record)
            if row["name"] == "block-16030.bin":
                row = dict(shared)
                row["name"] = name
                row["path"] = f"/{rowid}/{name}"
                db.execute("UPDATE candidates SET record_json=? WHERE rowid=?",
                           (json.dumps(row), rowid))
    flat = folder / "flat"
    rows = json.loads(run(binary, "dump", "--source", image, "--catalog", out / "catalog",
                          "--target", flat, "--no-preserve-tree", "--json"))["files"]
    names = {Path(r["output"]).name for r in rows if r["path"].endswith("/" + name)}
    suffix = f'.block-{shared["runs"][0]["physical"]}'
    suffixes = ["", suffix, suffix + "-2"]
    assert names == {"한" * ((255 - len(s)) // 3) + s for s in suffixes}, names
    assert all((flat / "files_partial" / n).is_file() for n in names)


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
        assert db.execute("SELECT count(*) FROM candidates WHERE engine NOT IN ('journal', 'live')").fetchone()[0] == 4096
    assert json.loads(run(binary, *args)) == report
    # A schema-5 cache predates the inference limits and must be recomputed.
    with sqlite3.connect(catalog) as db:
        db.execute("DELETE FROM candidates")
        db.execute("UPDATE source SET schema_version=5")
    assert json.loads(run(binary, *args)) == report
    assert sha(image) == digest


def damaged_group(binary, folder):
    for variant, descriptor, affected in [("F2", 2048 + 7 * 64, False), ("F1", 4096, True)]:
        case = folder / variant
        case.mkdir()
        image = unpack(FIX / variant / "deleted.img.zst", case)
        # Corrupt either an unused group's bitmap pointer or the group that
        # contains the recovered files. Only the latter loses allocation evidence.
        with image.open("r+b") as disk:
            disk.seek(descriptor)
            disk.write(b"\xff" * 4)
        rows = dump(binary, image, case / "result")
        oracle = json.loads((FIX / variant / "expected.json").read_text())["files"]
        expected = {f["path"]: f["sha256"] for f in oracle}
        assert {r["path"]: r["content_sha256"] for r in rows if r["engine"] == "journal"} == expected
        assert all(r["ok"] != affected for r in rows if r["kind"] != "LIVE")
        with sqlite3.connect(case / "result/catalog") as db:
            warnings = json.loads(db.execute("SELECT warnings FROM source").fetchone()[0])
        if affected:
            # A single group has no backup descriptor. The search cannot exclude metadata.
            assert "Inference incomplete: block pointer outside filesystem" in warnings
        else:
            # The backup descriptor table supplies the location and the search completes
            # (DECISIONS D55). Files in the other groups stay verified.
            assert "BACKUP_GROUP_DESCRIPTOR group 7 read from the backup in group 1" in warnings
            assert not any(w.startswith("Inference incomplete") for w in warnings)


if __name__ == "__main__":
    for case in (budgets_and_names, candidate_count, damaged_group):
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as tmp:
            case(sys.argv[1], Path(tmp))
