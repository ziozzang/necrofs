"""Three independent changes to private copies of the frozen F3 journal and data."""
import json
import sqlite3
import struct
import sys
import tempfile
from pathlib import Path

from fixed_images import FIX, ROOT, run, sha

CASES = {
    "large.npy": "latest_extent_unreadable",
    "small.npy": "generation_changed_without_deletion",
    "signal.m": "truncated_utf8_at_eof",
}


def fixture(image):
    folder = FIX / "F3"
    run("zstd", "-qd", folder / "deleted.img.zst", "-o", image)
    gold = json.loads((folder / "expected.json").read_text())
    files = {Path(row["path"]).name: row for row in gold["files"]}
    bs, inode_size = 4096, 256

    def jblock(slot):
        return int(run("debugfs", "-R", f"bmap <8> {slot}", image))

    with image.open("r+b") as stream:
        def field(block, name, offset, value):
            ino = files[name]["inode"]
            stream.seek(block * bs + (ino - 1) % (bs // inode_size) * inode_size + offset)
            stream.write(value)

        # F3 has two pre-deletion copies of the second inode-table block (9 and 12).
        # The first contains an older, shorter large.npy. The later extent root is lost.
        field(jblock(9), "large.npy", 4, struct.pack("<I", bs))
        field(jblock(9), "large.npy", 56, struct.pack("<H", 1))
        field(jblock(12), "large.npy", 40, bytes(2))
        # Remove the deletion timestamp from the final journal copy, then change
        # the generation in the home inode as after reuse.
        field(jblock(21), "small.npy", 20, bytes(4))
        field(38, "small.npy", 100, struct.pack("<I", 12345))
        # A one-block script ends midway through a UTF-8 character.
        for slot in (9, 12):
            field(jblock(slot), "signal.m", 4, struct.pack("<I", 10))
        stream.seek(files["signal.m"]["runs"][0]["physical"] * bs)
        stream.write(b"print(42)\xe2")
    image.chmod(0o444)


def check(rows):
    by_name = {row["name"]: row for row in rows}
    failures = []
    for name, case in CASES.items():
        row = by_name[name]
        observed = (row["status"], row["ok"], row["output"])
        print(f"{case}: {observed}", flush=True)
        if row["ok"] or row["status"] == "VERIFIED" or not row["output"].startswith("files_partial/"):
            failures.append(case)
    assert not failures, failures


def checksum_lost_inode_identity(binary, work):
    image = work / "checksummed.img"
    run("zstd", "-qd", FIX / "F1/deleted.img.zst", "-o", image)
    block = int(run("debugfs", "-R", "bmap <8> 12", image))
    with image.open("r+b") as stream:
        # Inode 18 is the second record in the later checksummed table copy.
        stream.seek(block * 4096 + 256)
        stream.write(bytes(256))
    image.chmod(0o444)
    before = sha(image)
    target = work / "checksum-dump"
    run(binary, "dump", "--source", image, "--catalog", work / "checksum.db", "--target", target)
    rows = json.loads((target / "manifest.json").read_text())["files"]
    small, = [row for row in rows if row["name"] == "small.npy"]
    print("checksum_lost_inode_identity:", small["status"], small["ok"], flush=True)
    assert not small["ok"] and small["output"].startswith("files_partial/")
    assert sha(image) == before


def gate(binary, work):
    image, catalog = work / "source", work / "catalog"
    fixture(image)
    before = sha(image)
    args = [binary, "dump", "--source", image, "--catalog", catalog]
    target = work / "directory"
    run(*args, "--target", target)
    report = json.loads((target / "manifest.json").read_text())
    check(report["files"])
    assert any(w.startswith("OLDER_INODE_COPY ") for w in report["warnings"])
    untouched = [row for row in report["files"] if row["name"] not in CASES]
    assert len(untouched) == 6 and all(row["ok"] for row in untouched)
    target = work / "export.img"
    run(*args, "--target-kind", "image", "--target", target)
    check(json.loads(run("debugfs", "-R", "cat /manifest.json", target))["files"])
    # Earlier catalogs cached the old confidence rule. Read them from the
    # same source, even if their stored record incorrectly claims success.
    with sqlite3.connect(catalog) as db:
        db.execute("UPDATE source SET schema_version=1")
        for ino, body in db.execute("SELECT ino,record_json FROM candidates").fetchall():
            row = json.loads(body)
            if row["name"] in CASES:
                row.update(status="VERIFIED", trusted=True)
                db.execute("UPDATE candidates SET status='VERIFIED',record_json=? WHERE ino=?",
                           (json.dumps(row), ino))
    target = work / "legacy"
    run(*args, "--target", target)
    check(json.loads((target / "manifest.json").read_text())["files"])
    assert sha(image) == before


if __name__ == "__main__":
    if sys.argv[1] == "--fixture":
        fixture(Path(sys.argv[2]))
    elif sys.argv[1] == "--manifest":
        check(json.load(sys.stdin)["files"])
    else:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as tmp:
            gate(sys.argv[1], Path(tmp))
            checksum_lost_inode_identity(sys.argv[1], Path(tmp))
