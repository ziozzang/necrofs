"""Recover two independently named scripts from unmounted image copies, with and without a digest list."""

import hashlib
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

from fixed_images import FIX, run, sha


def main(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        scripts = {
            "sampling.py": b"print('count measurements')\n",
            "standardize.py": b"print('normalize measurements')\n",
        }

        def digest(data):
            return hashlib.sha256(data).hexdigest()

        for listed in (False, True):
            work = root / str(listed)
            work.mkdir()
            img = work / "copy.img"
            run("zstd", "-qd", FIX / "F1/before.img.zst", "-o", img)
            img.chmod(0o600)
            if listed:
                sums = work / "list"
                sums.write_text(
                    "".join(
                        f"{digest(data)}  data/{name}{ending}"
                        for (name, data), ending in zip(
                            scripts.items(), ("\r\n", "\n"), strict=True
                        )
                    )
                    + "0" * 64
                    + " *mismatched.py\n"
                )
                run("debugfs", "-w", "-R", f"write {sums} /SHA256SUMS", img)
            for name, data in scripts.items():
                file = work / name
                file.write_bytes(data)
                run("debugfs", "-w", "-R", f"write {file} /{name}", img)
            for name in scripts:
                run("debugfs", "-w", "-R", f"rm /{name}", img)
            img.chmod(0o444)
            before = sha(img)
            args = ["--source", img, "--catalog", work / "case.sqlite"]
            rows = json.loads(
                run(binary, "dump", *args, "--target", work / "out", "--json")
            )["files"]
            hits = {r["content_sha256"]: r for r in rows}
            for name, data in scripts.items():
                row = hits[digest(data)]
                assert (
                    row["engine"] == "carve"
                    and row["status"] == "UNVERIFIED"
                    and not row["ok"]
                )
                assert (row["name"] == name) == listed
                if listed:
                    assert row["name_hypotheses"][0]["source"] == "/SHA256SUMS"
            if listed:
                # A pre-CRLF catalog has no usable checksum-list name clues.
                with sqlite3.connect(work / "case.sqlite") as db:
                    db.execute("UPDATE source SET schema_version=9")
                    db.execute("DELETE FROM candidates WHERE engine='carve'")
                refreshed = json.loads(run(binary, "filter", *args, "--json"))["files"]
                assert {
                    r["name"] for r in refreshed if r["engine"] == "carve"
                } >= scripts.keys()
            assert sha(img) == before
            print(
                f"Digest list present={listed}: {2 if listed else 0}/2 exact basenames, unchanged source."
            )


if __name__ == "__main__":
    main(sys.argv[1])
