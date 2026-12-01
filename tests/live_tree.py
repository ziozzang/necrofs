"""Compare live paths, metadata, block allocation and SHA-256 with independent tools."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from fixed_images import FIX, ROOT, run, sha


def blocks(runs):
    return [(r["logical"] + i, r["physical"] + i) for r in runs for i in range(r["length"])]


def main(binary):
    with tempfile.TemporaryDirectory(prefix=".gate-", dir=ROOT) as temp:
        for variant in ("F1", "F2", "F3", "F4"):
            folder = FIX / variant
            expected = json.loads((folder / "expected.json").read_text())
            image = Path(temp) / (variant + ".img")
            subprocess.run(["zstd", "-qd", folder / "before.img.zst", "-o", image], check=True)
            image.chmod(0o444)
            before = sha(image)
            assert before == expected["images"]["before"]
            try:
                result = json.loads(run(binary, "inspect", "--source", image, "--live-tree", "--json"))
                files = {row["path"]: row for row in result["live_tree"] if row["kind"] == "file"}
                assert set(files) == {f["path"] for f in expected["files"]}
                for gold in expected["files"]:
                    path = gold["path"]
                    current = files[path]
                    stat = run("debugfs", "-R", "stat " + path, image)
                    current_blocks = []
                    for lo, hi, physical in re.findall(r"\((\d+)(?:-(\d+))?\):(\d+)", stat):
                        current_blocks.extend((i, int(physical) + i - int(lo))
                                              for i in range(int(lo), int(hi or lo) + 1))
                    assert current_blocks == blocks(gold["runs"])
                    assert int(re.search(r"Inode:\s+(\d+)", stat)[1]) == gold["inode"]
                    assert int(re.search(r"\bSize:\s+(\d+)", stat)[1]) == gold["size"]
                    for key in ("inode", "size", "sha256"):
                        assert current[key] == gold[key], (path, key)
                    for key in ("ctime", "atime", "mtime"):
                        match = re.search(key + r":\s+0x([0-9a-fA-F]+)", stat)
                        assert current[key] == int(match[1], 16)
                    assert current["generation"] == int(re.search(r"Generation:\s+(\d+)", stat)[1])
                    assert blocks(current["runs"]) == blocks(gold["runs"]), path
                    for r in current["runs"]:
                        marks = run("debugfs", "-R", f'testb {r["physical"]} {r["length"]}', image).splitlines()
                        assert len(marks) == r["length"] and all("marked in use" in s for s in marks)
                    assert current["all_blocks_allocated"] and current["inode_allocated"]
                print(f"{variant}: {len(files)} paths, maps, allocation, timestamps and SHA-256 match.")
            finally:
                assert sha(image) == before


if __name__ == "__main__":
    main(sys.argv[1])
