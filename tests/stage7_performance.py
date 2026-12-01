"""Time a fresh scan including two source hashes and both free-space sweeps."""

import argparse
import json
import resource
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

from fixed_images import sha


def limit_scan_memory():
    # Includes the scanner, SQLite and all mapped libraries.
    limit = 512 << 20
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))


def main(binary, dense):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        image = root / "ten-gib.img"
        with image.open("xb") as f:
            if dense:
                chunk = b"\xff" * (1 << 20)
                for _ in range(10 * 1024):
                    f.write(chunk)
            else:
                f.truncate(10 << 30)
        subprocess.run(
            ["mkfs.ext4", "-q", "-F", "-E", "nodiscard", "-b", "4096", image],
            check=True,
        )
        code = root / "probe.py"
        code.write_bytes(b"print('stage seven performance probe')\n" * 7)
        for cmd in [f"write {code} /probe.py", "rm /probe.py"]:
            subprocess.run(
                ["debugfs", "-w", "-R", cmd, image], check=True, capture_output=True
            )
        image.chmod(0o444)
        if dense:
            assert image.stat().st_blocks * 512 >= 9 << 30
        before = sha(image)
        start = time.monotonic()
        db = root / "catalog"
        result = subprocess.run(
            [binary, "scan", "--source", image, "--catalog", db, "--json"],
            capture_output=True,
            check=True,
            timeout=300,
            preexec_fn=limit_scan_memory,
        )
        seconds = time.monotonic() - start
        report = json.loads(result.stdout)
        print(
            json.dumps(
                dict(
                    seconds=seconds,
                    layout="dense" if dense else "sparse",
                    address_space_limit_bytes=512 << 20,
                    allocated_bytes=image.stat().st_blocks * 512,
                    logical_bytes=image.stat().st_size,
                    **report,
                )
            ),
            flush=True,
        )
        assert not report["warnings"] and report["source_sha256"] == before == sha(
            image
        )
        with sqlite3.connect(db) as conn:
            rows = [
                json.loads(r[0])
                for r in conn.execute("SELECT record_json FROM candidates")
            ]
        assert any(r["content_sha256"] == sha(code) for r in rows)
        assert seconds < 300


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--dense", action="store_true")
    args = parser.parse_args()
    main(args.binary, args.dense)
