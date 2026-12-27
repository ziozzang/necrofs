"""Verify recovered bytes, metadata, catalog provenance and image immutability."""
from pathlib import Path
import json
import re
import sqlite3
import subprocess
import sys
import tempfile
from fixed_images import ROOT, FIX, sha, run


def gate(binary, folder, tmp, scenario):
    gold = json.loads((folder / "expected.json").read_text())
    case = tmp / (gold["variant"] + scenario)
    case.mkdir()
    img, db, target = case/"input.img", case/"catalog.db", case/"out"
    subprocess.run(["zstd", "-qd", folder/"deleted.img.zst", "-o", img], check=True)
    img.chmod(0o444)
    source_hash = sha(img)
    assert source_hash == (gold["images"]["deleted"] if scenario=="S1" else gold["sha256"])
    try:
        args = ["--source", img, "--catalog", db]
        if scenario != "S6":
            report = json.loads(run(binary, "scan", *args, "--json"))
            assert report["deleted_files"] == len(gold["files"])
            if scenario == "S4":
                assert report["needs_recovery"] and report["replayed_blocks"] > 0
        run(binary, "dump", *args, "--target", target)
        all_rows = json.loads((target/"manifest.json").read_text())["files"]
        rows = [r for r in all_rows if r["kind"] != "LIVE"]
        assert len(rows) == len(gold["files"])
        by_path = {r["path"]: r for r in rows}
        before = json.loads((FIX/gold["variant"]/"expected.json").read_text())
        for f in gold["files"]:
            r = by_path[f["path"]]
            path = target / "files" / f["path"].lstrip("/")
            stat = next(g["debugfs_stat"] for g in before["files"] if g["inode"]==f["inode"])
            assert r["status"]=="VERIFIED" and r["ok"] and r["damaged_ranges"]==[]
            # debugfs prints seconds and the encoded fractional/epoch word.
            # The short inodes in F2 have no extra word.
            stamp = re.search(r"mtime:\s+0x([0-9a-f]+)(?::([0-9a-f]+))?", stat)
            low = int(stamp[1], 16)
            extra = int(stamp[2] or "0", 16)
            signed_low = low if low < 2**31 else low - 2**32
            epoch = signed_low + ((extra & 3) << 32)
            assert path.stat().st_mtime_ns == epoch * 10**9 + (extra >> 2)
            assert sha(path) == r["content_sha256"] == f["sha256"]
            assert path.stat().st_size == f["size"] and int(path.stat().st_mtime)==epoch
        with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
            assert conn.execute("select count(*) from candidates where kind != 'LIVE'").fetchone()[0] == len(rows)
            for table in ("journal_tx","journal_inode_versions","journal_dirents"):
                assert conn.execute(f"select count(*) from {table}").fetchone()[0] > 0
            if scenario=="S8":
                live = gold["live_reuse"]
                assert not conn.execute("select 1 from candidates where kind != 'LIVE' and ino=? and generation=?",
                                        (live["ino"],live["generation"])).fetchone()
        print(f'{gold["variant"]}/{scenario}: {len(rows)} names, hashes and mtimes match, zero false successes.')
    finally:
        assert sha(img) == source_hash
        img.unlink()


def main(binary):
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as temp:
        for v in ("F1","F2","F3","F4"):
            gate(binary,FIX/v,Path(temp),"S1")
            for scene in ("S4","S6"):
                gate(binary,FIX.parent/"recovery"/f"{v}-{scene}",Path(temp),scene)
        gate(binary,FIX.parent/"recovery/F1-S8",Path(temp),"S8")


if __name__ == "__main__":
    main(sys.argv[1])
