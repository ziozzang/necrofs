"""Run the emitted argv directly, including a source and target with shell punctuation."""

import json
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from fixed_images import FIX, sha


def main(binary, validate_schemas=False):
    validators = {}
    if validate_schemas:
        from jsonschema import Draft202012Validator

        for name in (
            "event",
            "inspect",
            "plan",
            "manifest",
            "candidate",
            "plugin-request",
            "plugin-response",
        ):
            schema = json.loads(subprocess.check_output([binary, "schema", name]))
            Draft202012Validator.check_schema(schema)
            validators[name] = Draft202012Validator(schema)

    def call(*args, code=0):
        p = subprocess.run([binary, *args], capture_output=True, text=True, check=False)
        assert p.returncode == code, (args, p.stderr, p.stdout[:300])
        events = [json.loads(line) for line in p.stdout.splitlines()]
        if validators:
            for event in events:
                validators["event"].validate(event)
        last = events[-1]
        assert events[0]["event"] == "start" and last["event"] == "result"
        assert last["ok"] == (code == 0) and last["exit_code"] == code
        assert last["next_actions"] and last["do_not"]
        if code:
            assert last["error"]["remedy"] and "needs_human" in last
        return last

    for flag in ["--force-live", "--allow-same-device"]:
        assert call("inspect", "--source", "absent", "--agent", flag, code=22)[
            "needs_human"
        ]
    call("--agent", "unknown", code=2)
    call("--agent", "ui", code=2)
    call("--agent", "--help")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        src = root / "source ' $(false).img"
        target = root / "restored files"
        subprocess.run(
            ["zstd", "-qd", FIX / "F1/deleted.img.zst", "-o", src], check=True
        )
        src.chmod(0o444)
        before = sha(src)
        plan = call("--agent", "plan", "--source", src, "--target", target)["summary"]
        assert sorted(root.iterdir()) == [src]
        if validators:
            validators["plan"].validate(plan)
        for step in plan["steps"]:
            assert {
                "id",
                "purpose",
                "reads",
                "writes",
                "expected_exit_codes",
                "on_failure",
            } <= step.keys()
            argv = step["argv"]
            assert shlex.split(step["command"]) == argv and argv[0] == "necrofs"
            summary = call(*argv[1:])["summary"]
            if validators and step["id"] == "inspect":
                validators["inspect"].validate(summary)
            if validators and step["id"] == "dump":
                validators["manifest"].validate(summary)
        rows = json.loads((target / "manifest.json").read_text())["files"]
        oracle = json.loads((FIX / "F1/expected.json").read_text())["files"]
        assert {r["path"]: sha(target / r["output"]) for r in rows} == {
            f["path"]: f["sha256"] for f in oracle
        }
        args = ["--source", src, "--catalog", root / "unused.sqlite"]
        result = call(
            "filter",
            *args,
            "--agent",
            "--filter",
            "engine:journal",
            "--filter",
            "status:verified",
            "--path-prefix",
            "/study/analyze",
        )["summary"]
        assert [c["path"] for c in result["files"]] == ["/study/analyze.py"]
        candidate = result["files"][0]
        catalog = next(
            step["writes"][0] for step in plan["steps"] if step["id"] == "scan"
        )
        source_args = ["--source", src, "--catalog", catalog]
        boundary = candidate["deleted_at"]
        selection = [
            "--filter",
            f"deleted>={boundary}",
            "--filter",
            f"uid:{candidate['uid']}",
            "--filter",
            f"path-prefix:{candidate['path']}",
            "--filter",
            "engine:journal",
            "--filter",
            "status:VERIFIED",
        ]
        cached = call("--agent", "filter", *source_args, *selection)["summary"]["files"]
        assert cached == [candidate]
        assert not call(
            "--agent",
            "filter",
            *source_args,
            *selection,
            "--filter",
            f"deleted<{boundary}",
        )["summary"]["files"]
        assert (
            call("--agent", "scan", *source_args, *selection)["summary"]["candidates"]
            == 1
        )
        assert (
            call(
                "--agent",
                "dump",
                *source_args,
                *selection,
                "--dry-run",
                "--target",
                root / "subset",
            )["summary"]["files"]
            == 1
        )
        assert not (root / "subset").exists()
        if validators:
            validators["candidate"].validate(candidate)
            validators["plugin-request"].validate({"schema": 1, "candidate": candidate})
            validators["plugin-response"].validate(
                {"schema": 1, "notes": ["0 damaged ranges"]}
            )
            assert not validators["event"].is_valid({"event": "result", "ok": True})
            print(
                "All seven JSON schemas validated against reports and protocol examples."
            )
        assert not (root / "unused.sqlite").exists()
        call("filter", *args, "--agent", "--filter", "uid:oops", code=2)
        call("plan", "--agent", "--source", src, "--target", src, code=20)
        linked = root / "empty-link"
        empty = root / "empty"
        empty.mkdir()
        linked.symlink_to(empty)
        call("plan", "--agent", "--source", src, "--target", linked, code=20)
        assert not list(empty.iterdir())
        call("doctor", "--agent", "--target", bytes(root) + b"/non-utf8-\xff", code=1)
        assert before == sha(src)


if __name__ == "__main__":
    main(sys.argv[1], "--validate-schemas" in sys.argv[2:])
