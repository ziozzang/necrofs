"""Compare recovered output with independent pre-overwrite and pre-deletion hashes."""

import json
from pathlib import Path
import sys
import tempfile

from fixed_images import FIX, ROOT, run, sha


def main(binary):
    originals = json.loads((FIX / "F1/expected.json").read_text())["files"]
    for scenario, compressed in [
        ("S5", ROOT / "tests/fixtures/stage6/overwrite.img.zst"),
        ("S3", ROOT / "tests/fixtures/stage5/S3/deleted.img.zst"),
    ]:
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            folder = Path(tmp)
            image = folder / "source"
            run("zstd", "-qd", compressed, "-o", image)
            image.chmod(0o444)
            before = sha(image)
            args = ["--source", image, "--catalog", folder / "catalog"]
            run(binary, "scan", *args)
            out = folder / "dump"
            rows = json.loads(run(binary, "dump", *args, "--target", out, "--json"))[
                "files"
            ]
            assert sha(image) == before
            non_live = [r for r in rows if r["kind"] != "LIVE"]
            by_hash = {sha(out / r["output"]): r for r in non_live}
            if scenario == "S5":
                f = next(f for f in originals if f["path"] == "/study/analyze.py")
                assert (
                    run("debugfs", "-R", "cat /study/analyze.py", image)
                    == 'print("replacement")\n'
                )
                row = by_hash[f["sha256"]]
                assert row["kind"] == "PREV_VERSION" and row["path"] == f["path"]
                assert not row["ok"]
                print("S5: old bytes and name match; replacement is live", flush=True)
            else:
                matches = [
                    by_hash[f["sha256"]]["name"] == Path(f["path"]).name
                    for f in originals
                ]
                print(f"S3 exact basenames {sum(matches)}/{len(matches)}", flush=True)
                guesses = [
                    r for r in by_hash.values() if r["name_hypotheses"][0]["tier"] < 7
                ]
                code = [
                    f
                    for f in originals
                    if Path(f["path"]).suffix in {".R", ".sh", ".py", ".m"}
                ]
                correct_code = sum(
                    by_hash[f["sha256"]]["name"] == Path(f["path"]).name for f in code
                )
                print(
                    f"S3 code basenames {correct_code}/{len(code)}, {len(guesses)} non-fallback proposals across recovered content",
                    flush=True,
                )
                assert all(not r["ok"] and r["name_hypotheses"] for r in non_live)


if __name__ == "__main__":
    main(sys.argv[1])
