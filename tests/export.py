"""Exercise the real dump CLI using only private regular image files."""
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
from fixed_images import FIX, ROOT, run, sha


def main(binary, work):
    fixture = FIX / "F1"
    src, db, out = (work / name for name in ("source.img", "catalog", "out.img"))
    run("zstd", "-qd", fixture / "deleted.img.zst", "-o", src)
    src.chmod(0o444)
    oracle = json.loads((fixture / "expected.json").read_text())
    args = [binary, "dump", "--source", src, "--catalog", db, "--target-kind", "image"]
    def refused(target, *extra):
        p = subprocess.run([*args, "--target", target, *extra], capture_output=True)
        assert p.returncode == 20, (p.returncode, p.stderr)
    plan = json.loads(run(*args, "--target", out, "--dry-run", "--json"))
    assert plan["files"] == len(oracle["files"]) and plan["target"] == str(out)
    assert 0 < plan["required_bytes"] == plan["size_bytes"] < src.stat().st_size
    assert not out.exists() and not db.exists()
    directory = work / "directory"
    denied = subprocess.run([*args[:-2], "--target", directory, "--size", "4096"], capture_output=True)
    assert denied.returncode == 20 and not directory.exists() and not db.exists()
    refused(src)
    alias = work / "alias"
    os.link(src, alias)
    refused(alias)
    refused(out, "--size", "4096")
    assert not out.exists() and not db.exists()
    run(*args, "--target", out, "--mkfs-option", "label=RECOVERED")
    assert out.stat().st_size == plan["size_bytes"]
    assert "RECOVERED" in run("dumpe2fs", "-h", out)
    manifest = json.loads(run("debugfs", "-R", "cat /manifest.json", out))
    for row in manifest["files"]:
        gold = next(f for f in oracle["files"] if f["path"] == row["path"])
        cmd = "dump /" + row["output"] + " " + str(work / "file")
        run("debugfs", "-R", cmd, out)
        assert sha(work / "file") == row["content_sha256"] == gold["sha256"]
        stat = run("debugfs", "-R", "stat /" + row["output"], out)
        for pattern in (r"Mode:\s+(\d+)", r"User:\s+(\d+)", r"Group:\s+(\d+)",
                        r"Size:\s+(\d+)", r"mtime:\s+(0x[0-9a-f:]+)",
                        r"ctime:\s+(0x[0-9a-f:]+)", r"atime:\s+(0x[0-9a-f:]+)"):
            assert re.search(pattern, stat)[1] == re.search(pattern, gold["debugfs_stat"])[1], pattern
    saved = sha(out)
    refused(out)
    assert sha(out) == saved and sha(src) == oracle["images"]["deleted"]
    # Reuse records from the original catalog schema, including a byte-escaped path.
    old = sqlite3.connect(db)
    with old:
        for ino, body in old.execute("select ino,record_json from candidates").fetchall():
            row = json.loads(body)
            row.pop("attributes")
            if row["name"] == "plot.R":
                row["path"] = "/utf/%FF%25plot.R"
            old.execute("update candidates set record_json=? where ino=?", (json.dumps(row), ino))
    old.close()
    subset = work / "selected.img"
    run(*args, "--target", subset, "--path-prefix", "/utf/", "--size", "32MiB",
        "--fs-type", "ext3", "--mkfs-option", "block-size=2048")
    assert subset.stat().st_size == 32 * 1024**2
    files = json.loads(run("debugfs", "-R", "cat /manifest.json", subset))["files"]
    single, = files
    assert single["output_encoding"] == "percent-bytes"
    assert single["output"] == "files/utf/%FF%25plot.R"
    assert single["content_sha256"] == next(f["sha256"] for f in oracle["files"] if f["path"].endswith("/plot.R"))
    assert re.search(r"Block size:\s+2048", run("dumpe2fs", "-h", subset))
    refused(work / "unverified.img", "--no-verify-hash")
    assert sha(src) == oracle["images"]["deleted"]
    print(f'{src.stat().st_size} -> {out.stat().st_size} bytes; {plan["files"]} independent hash and inode checks passed')


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as tmp:
        main(sys.argv[1], Path(tmp))
