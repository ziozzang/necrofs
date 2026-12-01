"""Check that the test gates notice wrong reports and stop before privileged setup."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from fixed_images import ROOT, inspect


class Gates(unittest.TestCase):
    def test_fixed_gate_detects_wrong_report(self):
        header = """Block size: 1024
Block count: 65
Blocks per group: 32
First block: 1
Inode size: 128
Filesystem features: extent
"""
        good = dict(block_size=1024, block_count=65, first_data_block=1, blocks_per_group=32,
                    discard_supported=None, groups=2, descriptor_size=32, inode_size=128, features=["extent"],
                    source_kind="ImageFile", mounted_rw=False, warnings=[], bad_ranges=[])
        with patch("fixed_images.run", side_effect=[json.dumps(good), header]):
            inspect("fixture-reader", "fixture-image")
        for field, wrong in dict(first_data_block=0, blocks_per_group=8, inode_size=256,
                                 features=["extent", "extent"], mounted_rw=True,
                                 warnings=["LIVE_SOURCE"], bad_ranges=[{}]).items():
            with self.subTest(field=field), patch("fixed_images.run", side_effect=[
                json.dumps({**good, field: wrong}), header
            ]), self.assertRaises(AssertionError):
                inspect("fixture-reader", "fixture-image")

    def test_loop_preflight(self):
        # Intercept the first setup operation. Never allocate a directory or a device.
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            root = Path(td)
            for name, script in {"mktemp": "echo setup-started >&2; exit 70",
                                 "id": 'echo "$TEST_UID"'}.items():
                tool = root / name
                tool.write_text("#!/bin/sh\n" + script + "\n")
                tool.chmod(0o755)
            for directory in ("", ".", str(root / "absent"), str(root / "has space")):
                (root / "has space").mkdir(exist_ok=True)
                with self.subTest(directory=directory):
                    self.check_preflight(["bash", "-ec", 'source "$1"', "_",
                                          ROOT / "scripts/private_loop.sh"], root, directory, "1000")
            for uid, binary in [("0", "/bin/true"), ("1000", root / "absent")]:
                with self.subTest(uid=uid):
                    self.check_preflight(["bash", ROOT / "scripts/test_loop_safety.sh", binary],
                                         root, str(ROOT), uid)

    def check_preflight(self, args, tools, directory, uid):
        env = dict(os.environ, ROOT=directory, TEST_UID=uid, PATH=f"{tools}:{os.environ['PATH']}")
        proc = subprocess.run(args, cwd=tools, env=env, capture_output=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn(b"setup-started", proc.stderr)


if __name__ == "__main__":
    unittest.main()
