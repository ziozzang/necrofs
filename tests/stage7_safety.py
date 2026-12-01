"""Exercise the dump guards using only private, unmounted regular files."""

import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

from fixed_images import FIX, run, sha


def main(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "source.img"
        run("zstd", "-qd", FIX / "F1/deleted.img.zst", "-o", source)
        source.chmod(0o444)
        before = sha(source)
        catalog = root / "catalog"
        dump = [binary, "dump", "--source", source, "--catalog", catalog]

        def refused(target, *args, message, code=20):
            p = subprocess.run(
                [*dump, "--target", target, *args],
                check=False,
                capture_output=True,
                text=True,
            )
            assert p.returncode == code and message in p.stderr, (
                p.returncode,
                p.stderr,
            )

        alias = root / "different-name.img"
        os.link(source, alias)
        refused(alias, message=f"unsafe output: {alias}")
        block = root / "target.img"
        block.write_bytes(b"preserve these bytes")
        confirmation = "repeat the exact target path"
        refused(block, "--target-kind", "block", message=confirmation)
        refused(
            block,
            "--target-kind",
            "block",
            "--i-understand-this-erases",
            alias,
            message=confirmation,
        )
        refused(
            block,
            "--target-kind",
            "block",
            "--i-understand-this-erases",
            block,
            message="expected a block device",
        )
        assert block.read_bytes() == b"preserve these bytes"
        out = root / "out"
        refused(
            out, "--target-kind", "image", "--size", "4096", message="need at least"
        )
        assert not catalog.exists() and not out.exists()

        # Observe a successful read from the actual staged output after writing it.
        trace = root / "reads"
        report = json.loads(
            run(
                "strace",
                "-qq",
                "-yy",
                "-e",
                "trace=read",
                "-s",
                "0",
                "-o",
                trace,
                *dump,
                "--target",
                out,
                "--json",
                "--path-prefix",
                "/study/analyze.py",
            )
        )
        (row,) = report["files"]
        assert row["ok"] and sha(out / row["output"]) == row["content_sha256"]
        staged = re.escape(str(root)) + r"/\.necrofs-[^/]+/" + re.escape(row["output"])
        assert re.search(
            r"read\(\d+<" + staged + r">, .* = [1-9]\d*", trace.read_text()
        )

        # A wrong reference digest must fail specifically in directory readback,
        # before the later comparison against the source-stream digest.
        with sqlite3.connect(catalog) as db:
            ((key, body),) = db.execute(
                "SELECT rowid,record_json FROM candidates WHERE path=?", (row["path"],)
            ).fetchall()
            record = json.loads(body)
            record["content_sha256"] = "0" * 64
            db.execute(
                "UPDATE candidates SET record_json=? WHERE rowid=?",
                (json.dumps(record), key),
            )
        failed = root / "refused"
        refused(
            failed,
            "--path-prefix",
            row["path"],
            message="recovered output hash mismatch",
            code=1,
        )
        assert not failed.exists() and not list(root.glob(".necrofs-*"))
        assert sha(source) == before


if __name__ == "__main__":
    main(sys.argv[1])
