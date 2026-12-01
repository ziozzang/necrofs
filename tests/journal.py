"""Recover from clean journal history without looking at the before image."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from fixed_images import ROOT, FIX, run, sha
from live_tree import blocks


def main(binary):
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".gate-") as temp:
        for variant in ("F1", "F2", "F3", "F4"):
            folder = FIX / variant
            gold = json.loads((folder / "expected.json").read_text())
            path = Path(temp) / (variant + ".img")
            subprocess.run(["zstd", "-qd", folder / "deleted.img.zst", "-o", path], check=True)
            path.chmod(0o444)
            try:
                j = json.loads(run(binary, "journal", "--source", path, "--json"))
                assert j["start"] == 0
                copies = [c for t in j["transactions"] for c in t["copies"]]
                assert copies and all(t["committed"] for t in j["transactions"])
                if variant in ("F1", "F2"):
                    assert all(c["csum_ok"] is True for c in copies)
                rows = json.loads(run(binary, "timeline", "--source", path, "--json"))
                by_path = {r["path"]: r for r in rows}
                assert len(rows) == len(by_path) == len(gold["files"]), rows
                for f in gold["files"]:
                    r = by_path[f["path"]]
                    assert (r["ino"], r["size"]) == (f["inode"], f["size"])
                    assert blocks(r["runs"]) == blocks(f["runs"]), r
                    assert r["deleted_seq"] is not None and r["commit_time"] > 0
                lines = run(binary, "timeline", "--source", path, "--csv").splitlines()
                assert all(line.endswith(",verified") for line in lines[1:])
                listed = list(csv.DictReader(lines))
                assert {r["path"] for r in listed} == by_path.keys()
                print(f"{variant}: {len(rows)} historical files, {len(copies)} journal copies checked.")
            finally:
                assert sha(path) == gold["images"]["deleted"]


if __name__ == "__main__":
    main(sys.argv[1])
