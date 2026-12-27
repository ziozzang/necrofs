"""Measure DESIGN §7.7 on fixed images. Only files under the temporary directory are written."""

import collections
import json
import sys
import tempfile
from pathlib import Path

from fixed_images import FIX, run, sha


def cases():
    fixtures = FIX.parent
    for variant in ["F1", "F2", "F3", "F4"]:
        yield variant, "S1", FIX / variant
        for scenario in ["S4", "S6"]:
            yield variant, scenario, fixtures / "recovery" / f"{variant}-{scenario}"
    for scenario in ["S2", "S3", "S7"]:
        yield "F1", scenario, fixtures / "stage5" / scenario
    yield "F1", "S5", fixtures / "stage6"
    yield "F1", "S8", fixtures / "recovery/F1-S8"


def check(binary, variant, scenario, folder, temp):
    originals = json.loads((FIX / variant / "expected.json").read_text())["files"]
    gold = (
        {} if scenario == "S5" else json.loads((folder / "expected.json").read_text())
    )
    expected = {f["path"]: f["sha256"] for f in gold.get("files", originals)}
    if scenario == "S7":
        expected[gold["path"]] = gold["sha256"]
    image = temp / "source.img"
    frame = "overwrite.img.zst" if scenario == "S5" else "deleted.img.zst"
    run("zstd", "-qd", folder / frame, "-o", image)
    image.chmod(0o444)
    before = sha(image)
    recorded = gold.get("source") or gold.get("sha256")
    if scenario == "S1":
        recorded = gold["images"]["deleted"]
    if recorded:
        assert before == recorded
    args = ["--source", image, "--catalog", temp / "catalog"]
    out = temp / "out"
    try:
        scan = json.loads(run(binary, "scan", *args, "--json"))
        assert scan["source_sha256"] == before
        events = run(binary, "--agent", "dump", *args, "--target", out).splitlines()
        result = json.loads(events[-1])
        manifest = json.loads((out / "manifest.json").read_text())
        assert result["event"] == "result" and result["exit_code"] == 0 and result["ok"]
        assert result["summary"] == manifest
        rows = manifest["files"]
        actual = {r["output"]: sha(out / r["output"]) for r in rows}
        assert len(actual) == len(rows), "multiple candidates share one output"
        for r in rows:
            assert actual[r["output"]] == r["content_sha256"]
        non_live = [r for r in rows if r["kind"] != "LIVE"]
        good = [r for r in non_live if r["ok"]]
        false = [
            r["output"]
            for r in rows
            if (
                r["engine"] != "live"
                or r["status"] not in ("LIVE", "PARTIAL")
                or r["ok"] != (r["status"] == "LIVE")
                if r["kind"] == "LIVE"
                else (r["ok"] or r["status"] == "VERIFIED")
                and (
                    r["ok"] != (r["status"] == "VERIFIED")
                    or r["engine"] != "journal"
                    or r["kind"] != "DELETED"
                    or actual[r["output"]] != expected.get(r["path"])
                )
            )
        ]
        metrics = {
            "variant": variant,
            "scenario": scenario,
            "files": len(non_live),
            "ok": len(good),
            "false_ok": false,
        }
        assert not false, metrics
        by_path = collections.defaultdict(list)
        for row in non_live:
            by_path[row["path"]].append(row)
        if scenario in {"S1", "S4", "S6", "S8"}:
            assert len(good) == len(expected)
            assert {r["path"]: actual[r["output"]] for r in good} == expected
        if scenario == "S4":
            assert scan["needs_recovery"] and scan["replayed_blocks"] > 0
        if scenario == "S8":
            assert not any(
                (r["ino"], r["generation"])
                == (gold["live_reuse"]["ino"], gold["live_reuse"]["generation"])
                for r in non_live
            )
        if scenario == "S2":
            (row,) = by_path[gold["path"]]
            assert (
                row["status"] == "PARTIAL"
                and row["damaged_ranges"] == gold["damaged_ranges"]
                and not row["ok"]
            )
            metrics["damage"] = row["damaged_ranges"]
        if scenario == "S7":
            (row,) = by_path[gold["path"]]
            assert actual[row["output"]] == gold["sha256"] and len(row["runs"]) >= 5
            metrics["runs"] = len(row["runs"])
        if scenario == "S5":
            assert non_live and all(
                r["kind"] == "PREV_VERSION" and not r["ok"] for r in non_live
            )
            assert any(
                r["path"] == "/study/analyze.py"
                and actual[r["output"]] == expected[r["path"]]
                for r in non_live
            )
            for r in non_live:
                if r["path"] == "/study/analyze.py":
                    assert r["status"] == "UNVERIFIED" and not r["damaged_ranges"]
                else:
                    assert r["status"] == "PARTIAL" and r["damaged_ranges"] == [
                        [0, r["size"]]
                    ]
        if scenario == "S3":
            assert non_live and all(
                r["engine"] in {"carve", "orphan"}
                and r["status"] == "UNVERIFIED"
                and not r["ok"]
                for r in non_live
            )
            by_hash = collections.defaultdict(set)
            for r in non_live:
                by_hash[actual[r["output"]]].add(r["name"])
            code = [
                f
                for f in originals
                if f["size"] <= 3 * 4096
                and Path(f["path"]).suffix in {".R", ".m", ".sh", ".py"}
            ]
            metrics.update(
                code_total=len(code),
                code_content=sum(f["sha256"] in by_hash for f in code),
                code_names=sum(
                    Path(f["path"]).name in by_hash[f["sha256"]] for f in code
                ),
                all_names=sum(
                    Path(f["path"]).name in by_hash[f["sha256"]] for f in originals
                ),
                originals=len(originals),
            )
            assert code and metrics["code_content"] >= 0.9 * len(code)
    finally:
        assert sha(image) == before
    return {**metrics, "source_unchanged": True}


def main(binary):
    for variant, scenario, folder in cases():
        with tempfile.TemporaryDirectory() as temp:
            print(
                json.dumps(check(binary, variant, scenario, folder, Path(temp))),
                flush=True,
            )


if __name__ == "__main__":
    main(sys.argv[1])
