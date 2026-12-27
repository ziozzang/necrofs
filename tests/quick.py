"""Exercise the journal estimate, full scan and readback using a private fixture."""
import json
import os
from pathlib import Path
import pty
import subprocess
import sys
import tempfile

from fixed_images import FIX, sha


def agent(binary, *args):
    proc = subprocess.run([binary, "--agent", *args], capture_output=True, check=True)
    events = [json.loads(line) for line in proc.stdout.splitlines()]
    assert events[0]["event"] == "start" and events[-1]["ok"]
    counters = {}
    for event in events:
        if event["event"] == "progress":
            done, total = event["done"], event["total"]
            assert 0 <= done <= total
            counters.setdefault(event["phase"], []).append((done, total))
    return events[-1]["summary"], counters


def main(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        image = root / "evidence.img"
        subprocess.run(["zstd", "-qd", FIX / "F1/deleted.img.zst", "-o", image], check=True)
        image.chmod(0o444)
        gold = json.loads((FIX / "F1/expected.json").read_text())
        db = root / "case.sqlite"
        inputs = ["--source", image, "--catalog", db]
        quick = ["scan", "--quick", *inputs]
        result, counts = agent(binary, *quick)
        assert result["estimate"] is True and result["scan_kind"] == "quick"
        assert result["skipped"] == ["source_hash", "orphan_map", "free_block_sweep"]
        assert result["not_examined"] == result["skipped"] and result["examined"] == ["live_metadata", "journal"]
        # This fixture was unmounted cleanly, so there is nothing to replay.
        assert result["metadata_view"] == "clean" and result["replayed_blocks"] == 0
        assert result["live_files"]["count"] == 0
        assert result["deleted_files"]["count"] == len(gold["files"])
        assert result["previous_versions"]["count"] == 0
        assert result["conclusion"] == "DELETED_FILES_IN_JOURNAL"
        assert result["candidates"] == result["named"] == len(gold["files"])
        assert result["total_bytes"] == sum(f["size"] for f in gold["files"])
        assert result["latest_deleted_at"] > 0 and result["suspected_damage_ratio"] == 0
        top = sorted(gold["files"], key=lambda f: (-f["size"], f["path"]))[:5]
        assert [f["path"] for f in result["largest_files"]] == [f["path"] for f in top]
        assert {"source_hash_bytes", "free_block_sweep", "orphan_map_blocks"}.isdisjoint(counts)
        assert any(0 < d < t for d, t in counts["journal_blocks"])
        assert "journal_transaction_headers" in counts and "metadata_groups" in counts
        assert not db.exists()

        proc = subprocess.run([binary, *quick, "--json"], capture_output=True, check=True)
        assert json.loads(proc.stdout) == result
        assert proc.stderr and b"\r" not in proc.stderr
        # Point quick at an unreadable-as-SQLite file and request an empty selection.
        db.write_bytes(b"existing unrelated catalog")
        empty, _ = agent(binary, *quick, "--path-prefix", "/absent/")
        assert empty["candidates"] == empty["named"] == empty["total_bytes"] == 0
        assert empty["latest_deleted_at"] is None and empty["suspected_damage_ratio"] is None
        # An empty quick result must point at the full scan instead of claiming nothing is left.
        assert empty["conclusion"] == "NO_DELETED_FILES_IN_JOURNAL"
        assert "full scan" in empty["advice"]
        assert empty["next_actions"][0]["command"].startswith("necrofs scan --full --source ")
        assert db.read_bytes() == b"existing unrelated catalog"
        db.unlink()

        # Attach only stderr to a terminal. stdout must remain one JSON document.
        master, slave = pty.openpty()
        try:
            proc = subprocess.run([binary, *quick, "--json"], stdout=subprocess.PIPE,
                                  stderr=slave, check=True)
            assert json.loads(proc.stdout) == result
            bar = os.read(master, 65536)
            assert b"\rReading journal blocks [" in bar and b"100%" in bar
        finally:
            os.close(slave)
            os.close(master)

        full, counts = agent(binary, "scan", *inputs)
        assert full["source_sha256"] == gold["images"]["deleted"] and db.is_file()
        assert full["metadata_view"] == "clean" and "free_block_sweep" in counts
        size = image.stat().st_size
        hashes = counts["source_hash_bytes"]
        assert hashes.count((0, size)) == hashes.count((size, size)) == 2
        assert any(0 < d < t for d, t in hashes)
        db_hash = sha(db)
        again, _ = agent(binary, *quick)
        assert again == result and sha(db) == db_hash
        dump, counts = agent(binary, "dump", *inputs, "--target", root / "out")
        for phase in ("dump_files", "verify_files"):
            assert counts[phase][-1] == (len(dump["files"]), len(dump["files"]))
            assert any(0 < d < t for d, t in counts[phase])
        assert sha(image) == gold["images"]["deleted"]

        # Remove the two journal locators in our test image, leaving the ring itself intact.
        image.chmod(0o600)
        with image.open("r+b") as stream:
            stream.seek(1024 + 0xe0)
            stream.write(bytes(4))
            stream.seek(1024 + 0x10c)
            stream.write(bytes(68))
        image.chmod(0o444)
        before = sha(image)
        proc = subprocess.run([binary, *quick], capture_output=True)
        assert proc.returncode == 1 and b"could not locate the journal" in proc.stderr
        assert sha(image) == before and sha(db) == db_hash


if __name__ == "__main__":
    main(sys.argv[1])
