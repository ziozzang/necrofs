"""Exercise scan -> persisted catalog -> dump on unmounted, read-only images."""

import json
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from fixed_images import FIX, ROOT, run, sha

BS = 4096
MAGIC = 0xC03B3998


def dump(binary, img, folder, disk=False):
    folder.mkdir()
    img.chmod(0o444)
    before = sha(img)
    args = ["--source", img, "--catalog", folder / "catalog"]
    out = folder / "dump"
    try:
        run(binary, "scan", *args)
        options = ["--target-kind", "image", "--json"] if disk else ["--json"]
        rows = json.loads(run(binary, "dump", *args, "--target", out, *options))[
            "files"
        ]
        with sqlite3.connect(folder / "catalog") as db:
            assert db.execute("select count(*) from candidates").fetchone()[0] == len(
                rows
            )
        for r in rows:
            if not disk:
                assert sha(out / r["output"]) == r["content_sha256"]
            if r["engine"] == "live":
                assert r["kind"] == "LIVE"
                assert r["free_block_ratio"] == 0.0
                assert r["status"] in ("LIVE", "PARTIAL")
                assert r["ok"] == (r["status"] == "LIVE")
                assert r["output"].startswith(
                    "files/" if r["ok"] else "files_partial/"
                )
            elif r["engine"] != "journal":
                assert "LOW_CONFIDENCE" in r["flags"]
                assert not r["ok"] and r["status"] != "VERIFIED" and not r["trusted"]
                assert r["output"].startswith("files_partial/")
                assert r["attributes"] is None and r["name_evidence"] == ["OFFSET"]
        return rows
    finally:
        assert sha(img) == before


def journal_only(img, leaf=None):
    """Replace history on a private copy with one independently encoded leaf transaction."""
    img.chmod(0o600)
    blocks = list(map(int, run("debugfs", "-R", "blocks <8>", img).split()))
    with img.open("r+b") as f:

        def block(n):
            f.seek(n * BS)
            return f.read(BS)

        def write(n, data):
            f.seek(n * BS)
            f.write(data)

        # F4's debugfs block listing also includes indirect metadata; bmap is unambiguous.
        ring = [int(run("debugfs", "-R", f"bmap <8> {n}", img)) for n in range(5)]
        sb = bytearray(BS)
        struct.pack_into(">8I", sb, 0, MAGIC, 4, 0, BS, 5, 1, 2, 0)
        leaf_data = None
        if leaf:
            home, stat = leaf
            entries = [
                (int(lo), int(hi or lo) - int(lo) + 1, 0, int(phys))
                for lo, hi, phys in re.findall(r"\((\d+)(?:-(\d+))?\):(\d+)", stat)
            ]
            count = len(entries)
            leaf_data = next(
                b
                for n in blocks
                if (b := block(n)).startswith(
                    struct.pack("<4H", 0xF30A, count, (BS - 12) // 12, 0)
                )
                and list(struct.iter_unpack("<IHHI", b[12 : 12 + 12 * count]))
                == entries
            )
            write(home, bytes(BS))
        write(ring[0], sb)
        for n in ring[1:]:
            write(n, bytes(BS))
        if leaf:
            desc = bytearray(BS)
            struct.pack_into(">4IHH", desc, 0, MAGIC, 1, 1, home, 0, 10)
            write(ring[1], desc)
            write(ring[2], leaf_data)
            write(ring[3], struct.pack(">3I", MAGIC, 2, 1))
        return leaf_data


def main(binary, scenario):
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as temp:
        temp = Path(temp)
        folder = (
            FIX / "F4"
            if scenario == "ext3"
            else ROOT / "tests/fixtures/stage5" / scenario
        )
        gold = json.loads((folder / "expected.json").read_text())
        img = temp / "source.img"
        subprocess.run(
            ["zstd", "-qd", folder / "deleted.img.zst", "-o", img], check=True
        )
        if scenario == "ext3":
            journal_only(img)
            rows = dump(binary, img, temp / "ext3")
            large = next(f for f in gold["files"] if f["path"].endswith("large.npy"))
            (row,) = [r for r in rows if r["content_sha256"] == large["sha256"]]
            assert row["engine"] == "orphan" and row["confidence"] == "MAPPED_ORPHAN"
            assert "CONTIG_ASSUMED" in row["flags"]
            print("ext3: direct prefix and surviving indirect map match original hash")
            return
        assert sha(img) == gold["source"]
        rows = dump(binary, img, temp / "original")
        if scenario == "S2":
            (r,) = [
                r for r in rows if r["path"] == gold["path"] and r["kind"] != "LIVE"
            ]
            assert not r["ok"] and r["status"] == "PARTIAL"
            assert r["damaged_ranges"] == gold["damaged_ranges"]
            print("S2: exact damaged byte intervals", r["damaged_ranges"], "ok=false")
            # Remove the journal on a copy and demand the same exclusion from D.
            journal_only(img)
            inferred = dump(binary, img, temp / "carved")
            (r,) = [
                r for r in inferred if r["engine"] == "carve" and r["size"] == 2097280
            ]
            assert (
                r["status"] == "PARTIAL"
                and r["damaged_ranges"] == gold["damaged_ranges"]
            )
            content = (temp / "carved/dump" / r["output"]).read_bytes()
            for a, b in r["damaged_ranges"]:
                assert content[a:b] == bytes(b - a)
            print("S2: carved replacement bytes excluded and zero-filled")
        elif scenario == "S3":
            non_live = [r for r in rows if r["kind"] != "LIVE"]
            assert non_live and all(r["engine"] == "carve" for r in non_live), (
                "missing free-space candidates"
            )
            code = json.loads((FIX / "F1/expected.json").read_text())["files"]
            hashes = {r["content_sha256"]: r for r in non_live}
            for f in code:
                if f["size"] <= 3 * BS:
                    row = hashes[f["sha256"]]
                    assert row["path"] != f["path"] and "CONTIG_ASSUMED" in row["flags"]
                    assert row["name"].endswith(Path(f["path"]).suffix)
                    if row["name"].endswith(".mat") and "userblock" not in f["path"]:
                        assert "signal" in row["variables"]
            assert len([r for r in non_live if r["ok"]]) == 0
            disk_rows = [
                r
                for r in dump(binary, img, temp / "image-export", disk=True)
                if r["kind"] != "LIVE"
            ]
            assert {r["content_sha256"] for r in disk_rows} == set(hashes)
            before = sha(img)
            catalog = temp / "original/catalog"
            with sqlite3.connect(catalog) as db:
                address, body = db.execute(
                    "SELECT rowid,record_json FROM candidates WHERE engine = 'carve' LIMIT 1"
                ).fetchone()
                saved = json.loads(body)
                saved.update(status="VERIFIED", trusted=True)
                db.execute(
                    "UPDATE candidates SET record_json=? WHERE rowid=?",
                    (json.dumps(saved), address),
                )
            report = json.loads(
                run(binary, "scan", "--source", img, "--catalog", catalog, "--json")
            )
            assert report["verified"] == 0, (
                "a cached carve was promoted without a journal identity"
            )
            with sqlite3.connect(catalog) as db:
                db.execute("DELETE FROM candidates")
                db.execute("UPDATE source SET schema_version=4")
            report = json.loads(
                run(
                    binary,
                    "scan",
                    "--source",
                    img,
                    "--catalog",
                    temp / "original/catalog",
                    "--json",
                )
            )
            assert report["candidates"] == len(rows) and sha(img) == before
            print(
                "S3: 4/4 small code files match, binary formats match, zero journal rows or ok"
            )
        else:
            (r,) = [
                r for r in rows if r["path"] == gold["path"] and r["kind"] != "LIVE"
            ]
            assert r["content_sha256"] == gold["sha256"] and len(r["runs"]) >= 5
            # Prove the named file uses the journal even with the home leaf unreadable.
            img.chmod(0o600)
            with img.open("r+b") as stream:
                stream.seek(gold["leaf"] * BS)
                stream.write(bytes(BS))
            (named,) = [
                r
                for r in dump(binary, img, temp / "no-home-leaf")
                if r["path"] == gold["path"]
            ]
            assert (
                named["engine"] == "journal"
                and named["content_sha256"] == gold["sha256"]
            )
            leaf = journal_only(img, (gold["leaf"], (folder / "stat.txt").read_text()))
            orphan = dump(binary, img, temp / "journal-leaf")

            def check_orphan(rows, evidence):
                (r,) = [
                    r
                    for r in rows
                    if r["kind"] != "LIVE" and r["content_sha256"] == gold["sha256"]
                ]
                assert r["engine"] == "orphan" and r["confidence"] == "MAPPED_ORPHAN"
                assert r["status"] == "UNVERIFIED" and not r["ok"]
                assert evidence in r["flags"] and len(r["runs"]) >= 5
                assert r["orphan_map"]["map_block"] == gold["leaf"]
                assert (r["orphan_map"]["journal_seq"] is not None) == (
                    evidence == "JOURNAL_MAP"
                )

            check_orphan(orphan, "JOURNAL_MAP")
            journal_only(img)
            with img.open("r+b") as stream:
                stream.seek(gold["leaf"] * BS)
                stream.write(leaf)
            check_orphan(dump(binary, img, temp / "free-leaf"), "FREE_MAP")
            print(
                "S7: journal inode, isolated journal leaf and free leaf match",
                gold["fragments"],
                "fragments",
            )


if __name__ == "__main__":
    main(*sys.argv[1:])
