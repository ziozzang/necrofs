"""Record independent debugfs and pre-deletion evidence; inputs are private regular images."""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

image, out, work = map(Path, sys.argv[1:])
assert image.is_file() and not image.is_symlink()
reference = json.loads(
    (
        Path(__file__).resolve().parents[1] / "tests/fixtures/images/F1/expected.json"
    ).read_text()
)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ranges(stat):
    for lo, hi, begin, end in re.findall(
        r"\((\d+)(?:-(\d+))?\):(\d+)(?:-(\d+))?", stat
    ):
        yield int(lo), int(begin), int(hi or lo) - int(lo) + 1


gold = {"source": sha(image)}
if out.name == "S2":
    f = next(f for f in reference["files"] if f["path"].endswith("large.npy"))
    stat = subprocess.check_output(
        ["debugfs", "-R", "stat /study/replacement", image], text=True
    )
    used = {p + i for _, p, length in ranges(stat) for i in range(length)}
    damage = []
    for r in f["runs"]:
        for i in range(r["length"]):
            if i + r["physical"] in used:
                start = (r["logical"] + i) * 4096
                if damage and damage[-1][1] == start:
                    damage[-1][1] = min(f["size"], start + 4096)
                else:
                    damage.append([start, min(f["size"], start + 4096)])
    assert damage and sum(b - a for a, b in damage) < f["size"], damage
    gold.update(path=f["path"], damaged_ranges=damage)
elif out.name == "S7":
    stat = (out / "stat.txt").read_text()
    leaf = int(re.search(r"\(ETB0\):(\d+)", stat)[1])
    assert len(list(ranges(stat))) >= 5
    gold.update(
        leaf=leaf,
        path="/study/fragmented.py",
        sha256=sha(work / "gold"),
        size=(work / "gold").stat().st_size,
        fragments=len(list(ranges(stat))),
    )
(out / "expected.json").write_text(json.dumps(gold, indent=2) + "\n")
