"""Third-review regressions on private copies of the frozen journal."""
import json
import sqlite3
import struct
import sys
import tempfile
from pathlib import Path
from fixed_images import FIX, ROOT, run, sha

CASES = {
    "small.npy": "unlinked_open_truncate",
    "signal.m": "unlinked_open_write",
    "large.npy": "partial_extent_tail",
    "compressed.mat": "invalid_compressed_checksum",
    "plain.mat": "invalid_matrix_length",
    "userblock.mat": "invalid_hdf_eof",
    "analyze.py": "invalid_text_after_first_block",
}


def fixture(image):
    folder = FIX / "F3"
    run("zstd", "-qd", folder / "deleted.img.zst", "-o", image)
    files = {Path(f["path"]).name: f for f in json.loads((folder / "expected.json").read_text())["files"]}
    bs = 4096
    table = int(run("debugfs", "-R", "bmap <8> 12", image))
    with image.open("r+b") as stream:
        def field(name, offset, value):
            stream.seek(table * bs + (files[name]["inode"] - 1) % 16 * 256 + offset)
            stream.write(value)

        for name in ("small.npy", "signal.m"):
            field(name, 26, bytes(2))  # zero links, no deletion timestamp yet
        field("small.npy", 4, bytes(4))
        field("signal.m", 16, struct.pack("<I", 1800000000))  # write in place, same map
        field("large.npy", 56, struct.pack("<H", 2))  # keep first two blocks of 513
        stream.seek((files["analyze.py"]["runs"][0]["physical"] + 1) * bs + 10)
        stream.write(b"\xff")
        compressed = files["compressed.mat"]
        stream.seek(compressed["runs"][0]["physical"] * bs + compressed["size"] - 1)
        checksum = stream.read(1)
        stream.seek(-1, 1)
        stream.write(bytes([checksum[0] ^ 1]))
        for name, offset in [("plain.mat", 132), ("userblock.mat", 512 + 40)]:
            stream.seek(files[name]["runs"][0]["physical"] * bs + offset)
            stream.write(bytes(4))
    image.chmod(0o444)


def check(report):
    rows = {r["name"]: r for r in report["files"]}
    failures = []
    for name, case in CASES.items():
        r = rows[name]
        print(case, r["status"], r["ok"], r["output"], flush=True)
        if r["ok"] or r["status"] == "VERIFIED" or not r["output"].startswith("files_partial/"):
            failures.append(case)
    assert not failures, failures


def gate(binary, tmp):
    image = tmp / "source.img"
    fixture(image)
    digest = sha(image)
    args = [binary, "dump", "--source", image, "--catalog", tmp / "catalog"]
    run(*args, "--target", tmp / "out")
    check(json.loads((tmp / "out/manifest.json").read_text()))
    # Schema 2 could cache VERIFIED for all these rows. Dump must reopen the evidence.
    with sqlite3.connect(tmp / "catalog") as db:
        db.execute("UPDATE source SET schema_version=2")
        for ino, body in db.execute("SELECT ino,record_json FROM candidates").fetchall():
            row = json.loads(body)
            if row["name"] in CASES:
                row.update(trusted=True, status="VERIFIED")
                db.execute("UPDATE candidates SET status='VERIFIED', record_json=? WHERE ino=?", (json.dumps(row), ino))
    run(*args, "--target-kind", "image", "--target", tmp / "dest.img")
    check(json.loads(run("debugfs", "-R", "cat /manifest.json", tmp / "dest.img")))
    assert sha(image) == digest


def interval_fixture(image):
    """F3 contains two linked copies and a final deletion in the same inode table."""
    folder = FIX / "F3"
    run("zstd", "-qd", folder / "deleted.img.zst", "-o", image)
    files = {Path(f["path"]).name: f for f in json.loads((folder / "expected.json").read_text())["files"]}
    later, final = [int(run("debugfs", "-R", f"bmap <8> {slot}", image)) for slot in (12, 21)]
    with image.open("r+b") as f:
        def field(block, name, offset, value):
            f.seek(block * 4096 + (files[name]["inode"] - 1) % 16 * 256 + offset)
            f.write(value)
        # Open orphan followed by an incomplete deletion record.
        field(later, "small.npy", 26, bytes(2))
        field(final, "small.npy", 20, bytes(4))
        # A linked truncate followed by unlink. A live empty inode with the
        # same generation also makes the truncation map match the home map.
        for name in ("large.npy", "signal.m"):
            field(later, name, 4, bytes(4))
        field(38, "signal.m", 26, struct.pack("<H", 1))
        field(38, "signal.m", 20, bytes(4))
        # Simulate reuse after truncate with equally plausible MATLAB text.
        row = files["signal.m"]
        f.seek(row["runs"][0]["physical"] * 4096)
        f.write(b"%" * row["size"])
    image.chmod(0o444)


def check_interval(report):
    rows = {r["name"]: r for r in report["files"]}
    assert rows["analyze.py"]["ok"]
    assert "large.npy" not in rows  # last linked copy was already empty
    for name in ("small.npy", "signal.m"):
        row = rows[name]
        print("orphan_or_truncate", name, row["status"], row["ok"], flush=True)
        assert not row["ok"] and row["output"].startswith("files_partial/")


def interval(binary, tmp):
    image = tmp / "source"
    interval_fixture(image)
    digest = sha(image)
    args = [binary, "dump", "--source", image, "--catalog", tmp / "catalog"]
    run(*args, "--target", tmp / "out")
    report = json.loads((tmp / "out/manifest.json").read_text())
    script = next(r for r in report["files"] if r["name"] == "signal.m")
    oracle = json.loads((FIX / "F3/expected.json").read_text())["files"]
    original = next(r for r in oracle if r["path"].endswith("/signal.m"))
    assert sha(tmp / "out" / script["output"]) != original["sha256"]
    check_interval(report)
    with sqlite3.connect(tmp / "catalog") as db:
        db.execute("UPDATE source SET schema_version=3")
        for ino, body in db.execute("SELECT ino,record_json FROM candidates").fetchall():
            row = json.loads(body)
            if row["name"] == "signal.m":
                row.update(trusted=True, status="VERIFIED")
                db.execute("UPDATE candidates SET status='VERIFIED',record_json=? WHERE ino=?",
                           (json.dumps(row), ino))
    run(*args, "--target-kind", "image", "--target", tmp / "disk.img")
    check_interval(json.loads(run("debugfs", "-R", "cat /manifest.json", tmp / "disk.img")))
    assert sha(image) == digest


def magic_fixture(image):
    run("zstd", "-qd", FIX / "F1/deleted.img.zst", "-o", image)
    slot = int(run("debugfs", "-R", "bmap <8> 12", image))
    with image.open("r+b") as stream:
        stream.seek(slot * 4096)
        stream.write(bytes.fromhex("c03b3998"))
    image.chmod(0o444)


def check_magic(report):
    ok = [r["name"] for r in report["files"] if r["ok"]]
    print("unexpected_journal_magic", ok, report["warnings"], flush=True)
    assert report["files"] and not ok and any("INVALID_TRANSACTION" in w for w in report["warnings"])
    assert all(r["output"].startswith("files_partial/") for r in report["files"])


def journal_magic(binary, tmp):
    image = tmp / "magic.img"
    magic_fixture(image)
    digest = sha(image)
    args = [binary, "dump", "--source", image, "--catalog", tmp / "magic.db"]
    run(*args, "--target", tmp / "out")
    check_magic(json.loads((tmp / "out/manifest.json").read_text()))
    run(*args, "--target-kind", "image", "--target", tmp / "disk.img")
    check_magic(json.loads(run("debugfs", "-R", "cat /manifest.json", tmp / "disk.img")))
    assert sha(image) == digest


def later_bitmap(binary, tmp):
    """A freed block contains valid numeric data from its intervening owner."""
    from synthetic_journal import MAGIC, crc
    folder = FIX / "F1"
    row = next(r for r in json.loads((folder / "expected.json").read_text())["files"] if r["path"].endswith("/large.npy"))
    image = tmp / "reuse.img"
    run("zstd", "-qd", folder / "deleted.img.zst", "-o", image)
    bs = 4096
    addresses = [int(run("debugfs", "-R", f"bmap <8> {slot}", image)) for slot in (0, 32, 33, 34)]
    with image.open("r+b") as f:
        f.seek(bs)
        bitmap, = struct.unpack("<I", f.read(4))
        f.seek(bitmap * bs)
        bits = bytearray(f.read(bs))
        data = row["runs"][0]["physical"] + 2
        assert not bits[data // 8] & (1 << (data % 8))
        bits[data // 8] |= 1 << (data % 8)
        f.seek(data * bs + 8)
        old = f.read(1)
        f.seek(-1, 1)
        f.write(bytes([old[0] ^ 1]))
        f.seek(addresses[0] * bs + 48)
        seed = crc(f.read(16))
        seq = 7
        desc, commit = bytearray(bs), bytearray(bs)
        tag_sum = crc(struct.pack(">I", seq) + bits, seed)
        struct.pack_into(">7I", desc, 0, MAGIC, 1, seq, bitmap, 10, 0, tag_sum)
        struct.pack_into(">I", desc, bs - 4, crc(desc, seed))
        struct.pack_into(">3I", commit, 0, MAGIC, 2, seq)
        struct.pack_into(">I", commit, 16, crc(commit, seed))
        for address, block in zip(addresses[1:], (desc, bits, commit)):
            f.seek(address * bs)
            f.write(block)
    for label in ("later_allocation", "unreadable_later_bitmap"):
        if label == "unreadable_later_bitmap":
            # Destroy just the positive allocation evidence; its tag checksum fails.
            with image.open("r+b") as f:
                f.seek(addresses[2] * bs + data // 8)
                f.write(bytes([bits[data // 8] ^ (1 << (data % 8))]))
        digest = sha(image)
        dest = tmp / label
        run(binary, "dump", "--source", image, "--catalog", tmp / (label + ".db"),
            "--target", dest, "--path-prefix", row["path"])
        recovered, = json.loads((dest / "manifest.json").read_text())["files"]
        print(label, recovered["status"], recovered["ok"], flush=True)
        assert sha(dest / recovered["output"]) != row["sha256"]
        assert not recovered["ok"] and recovered["output"].startswith("files_partial/")
        assert sha(image) == digest


if __name__ == "__main__":
    if sys.argv[1] == "--fixture":
        fixture(Path(sys.argv[2]))
    elif sys.argv[1] == "--interval-fixture":
        interval_fixture(Path(sys.argv[2]))
    elif sys.argv[1] == "--interval-manifest":
        check_interval(json.load(sys.stdin))
    elif sys.argv[1] == "--magic-fixture":
        magic_fixture(Path(sys.argv[2]))
    elif sys.argv[1] == "--magic-manifest":
        check_magic(json.load(sys.stdin))
    elif sys.argv[1] == "--manifest":
        check(json.load(sys.stdin))
    else:
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as tmp:
            {"interval": interval, "content": gate, "journal": journal_magic, "bitmap": later_bitmap}[sys.argv[2]](sys.argv[1], Path(tmp))
