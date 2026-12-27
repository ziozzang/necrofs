#!/usr/bin/env python3
"""Write the license notices of everything linked into a necrofs executable.

    python3 scripts/third_party_licenses.py <target triple> <output file>

The list comes from Cargo.lock through `cargo metadata`, so it is what the build used.
Fails when a crate has no license text, or a license that is not on the list below.
"""
import json
import subprocess
import sys
from pathlib import Path

ACCEPTED = {"MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "Zlib", "0BSD", "Unlicense",
            "BSD-3-Clause", "Unicode-3.0", "CC0-1.0", "BSL-1.0", "ISC", "CDLA-Permissive-2.0"}
NAMES = ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")
HERE = Path(__file__).resolve().parent.parent


def terms(expression):
    """The choices of an SPDX expression, one set of licenses that must all be accepted each."""
    text = expression.replace("/", " OR ").replace("(", " ").replace(")", " ")
    choices = []
    for part in text.split(" AND "):
        choices.append({choice.strip() for choice in part.split(" OR ") if choice.strip()})
    return choices


def linked(metadata):
    """Every package reached from the program through ordinary dependencies."""
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    root = metadata["resolve"]["root"]
    seen, todo = set(), [root]
    while todo:
        package = todo.pop()
        if package in seen:
            continue
        seen.add(package)
        for dependency in nodes[package]["deps"]:
            if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                todo.append(dependency["pkg"])
    seen.discard(root)
    return seen


def main(target, output):
    metadata = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target],
        cwd=HERE, check=True, capture_output=True).stdout)
    wanted = linked(metadata)
    packages = sorted((p for p in metadata["packages"] if p["id"] in wanted),
                      key=lambda p: (p["name"], p["version"]))
    problems, sections, texts = [], [], {}
    for package in packages:
        name = f'{package["name"]} {package["version"]}'
        license_name = package["license"] or ""
        if not license_name or not all(choice & ACCEPTED for choice in terms(license_name)):
            problems.append(f"{name}: license {license_name!r} is not on the accepted list")
        folder = Path(package["manifest_path"]).parent
        files = sorted(f for f in folder.iterdir()
                       if f.is_file() and f.name.upper().startswith(NAMES))
        found = []
        for file in files:
            text = file.read_text(encoding="utf-8", errors="replace").strip().replace("\r\n", "\n")
            # The same text appears in many crates. Print it once and refer to it.
            number = texts.setdefault(text, len(texts) + 1)
            found.append(f"text {number}")
        if not found:
            extra = HERE / "docs/licenses" / f'{package["name"]}.txt'
            if extra.is_file():
                text = extra.read_text(encoding="utf-8").strip()
                found.append(f"text {texts.setdefault(text, len(texts) + 1)}")
            else:
                problems.append(f"{name}: no license file in the package or docs/licenses")
        sections.append(f'{name}\n    {license_name}\n    {package["repository"] or "no repository named"}\n'
                        f'    {", ".join(found)}')
    if problems:
        sys.exit("\n".join(problems))
    fixed = [("Rust standard library", "MIT OR Apache-2.0", "https://github.com/rust-lang/rust", "rust-std.txt")]
    if target.endswith("musl"):
        fixed.append(("musl libc", "MIT", "https://musl.libc.org", "musl.txt"))
    for name, license_name, home, file in fixed:
        text = (HERE / "docs/licenses" / file).read_text(encoding="utf-8").strip()
        number = texts.setdefault(text, len(texts) + 1)
        sections.append(f"{name}\n    {license_name}\n    {home}\n    text {number}")
    lines = [
        "Third-party software in necrofs", "",
        f"necrofs itself is under the MIT License (LICENSE). The executable for {target}",
        "also contains the software below. Each entry names its license and the numbers of",
        "the license texts that follow the list.", "",
        "SQLite (inside libsqlite3-sys) is in the public domain: https://sqlite.org/copyright.html", "",
        "\n\n".join(sections), ""]
    for text, number in texts.items():
        lines += ["", "=" * 78, f"text {number}", "=" * 78, "", text]
    Path(output).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{output}: {len(sections)} components, {len(texts)} license texts")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
