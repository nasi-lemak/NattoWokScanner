#!/usr/bin/env python3
"""Collects the licenses of everything built into NattoWok.

  python3 scripts/licenses.py          write THIRD-PARTY-LICENSES.txt
  python3 scripts/licenses.py --check  is it complete for Cargo.lock?

Run it after changing dependencies. The file goes into every package and
into the program itself (`nattowok licenses`).
"""

import gzip
import html
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "THIRD-PARTY-LICENSES.txt"
# The same text, compiled into the program.
PACKED = ROOT / "data/licenses.txt.gz"
# What packages are, or could be, built for.
TARGETS = [
    "x86_64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-gnu",
    "aarch64-unknown-linux-musl",
    "x86_64-pc-windows-gnu",
    "x86_64-pc-windows-msvc",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
]
STD = "The Rust standard library"
LINE = "=" * 78
NAMES = re.compile(r"^(licen[sc]e|copying|copyright|notice|unlicense)", re.I)


def run(*args):
    return subprocess.run(args, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def crates():
    """Name and version of every crate linked in on those systems, leaving
    out what only runs during the build or in tests."""
    found = set()
    for target in TARGETS:
        tree = run(
            "cargo", "tree", "--locked", "-e", "normal,no-proc-macro", "--target", target, "--prefix", "none", "-f", "{p}"
        )
        found |= {tuple(line.split()[:2]) for line in tree.splitlines() if line.strip()}
    return sorted((name, version.lstrip("v")) for name, version in found if name != "nattowok")


def heading(name, version):
    return f"{name} {version}"


def tidy(text):
    return "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").strip("\n").split("\n"))


def standard_mit(p):
    """For a library published without a license file that names MIT."""
    if "MIT" not in re.split(r"[^\w.-]+", p.get("license") or ""):
        sys.exit(f"{p['name']} {p['version']} has no license file and isn't MIT; add its text by hand")
    authors = ", ".join(re.sub(r"\s*<[^>]*>", "", a) for a in p.get("authors") or [])
    mit = (ROOT / "LICENSE").read_text(encoding="utf-8")
    body = mit[mit.index("Permission is hereby granted") :]
    holder = authors or f"the authors of {p['repository']}"
    return tidy(
        "This library is published without a license file. Its package names the MIT\n"
        "license, whose standard text follows.\n\n"
        f"Copyright (c) {holder}\n\n{body}"
    )


def std_notice():
    """The toolchain's own notice, or the one already collected if this
    toolchain came without its documents."""
    path = Path(run("rustc", "--print", "sysroot").strip()) / "share/doc/rust/COPYRIGHT-library.html"
    if path.exists():
        text = path.read_text(encoding="utf-8")
        text = re.sub(r"<(head|style)\b.*?</\1>", "", text, flags=re.S)
        return re.sub(r"\n\s*\n+", "\n\n", tidy(html.unescape(re.sub(r"<[^>]+>", "", text)))).strip("\n")
    if OUT.exists():
        section = OUT.read_text(encoding="utf-8").split(f"{LINE}\n{STD}\n{LINE}\n\n")
        if len(section) == 2:
            return section[1].split(f"\n\n{LINE}\n")[0]
    sys.exit("this Rust toolchain has no license notice; install it with `rustup component add rust-docs`")


def write():
    packages = {
        (p["name"], p["version"]): p
        for p in json.loads(run("cargo", "metadata", "--locked", "--format-version", "1"))["packages"]
    }
    texts, listing = {}, []
    for name, version in crates():
        p = packages[name, version]
        folder = Path(p["manifest_path"]).parent
        files = sorted(f for f in folder.iterdir() if f.is_file() and NAMES.match(f.name))
        found = [tidy(f.read_text(encoding="utf-8", errors="replace")) for f in files] or [standard_mit(p)]
        numbers = [texts.setdefault(text, len(texts) + 1) for text in found]
        source = p.get("repository") or f"https://crates.io/crates/{name}"
        used = ", ".join(str(n) for n in sorted(set(numbers)))
        listing.append(f"{heading(name, version)}\n    {p.get('license') or 'see its text'}\n    {source}\n    Texts: {used}")
    out = [
        "Licenses of the software built into NattoWok Scanner\n\n"
        "NattoWok itself is under the MIT license (see LICENSE). These are the\n"
        "libraries inside the program, on Linux, Windows or macOS, and the texts that\n"
        "come with them. Where a library offers a choice of licenses, NattoWok uses it\n"
        "under any one of them. Every library is used unchanged; its source is at the\n"
        "address given and at https://crates.io.\n\n"
        "Written by scripts/licenses.py; don't edit.",
        "\n\n".join(listing),
    ]
    out += [f"{LINE}\nText {n}\n{LINE}\n\n{text}" for text, n in texts.items()]
    musl = tidy((ROOT / "packaging/licenses/musl.txt").read_text(encoding="utf-8"))
    out.append(f"{LINE}\nmusl libc (in the static Linux builds)\n{LINE}\n\n{musl}")
    out.append(f"{LINE}\n{STD}\n{LINE}\n\n{std_notice()}")
    text = ("\n\n".join(out) + "\n").encode()
    OUT.write_bytes(text)
    PACKED.write_bytes(gzip.compress(text, 9, mtime=0))
    print(f"{len(listing)} libraries, {len(texts)} texts")


def check():
    listed = OUT.read_text(encoding="utf-8").split(LINE)[0] if OUT.exists() else ""
    have = set(re.findall(r"^([\w-]+) (\d\S*)$", listed, flags=re.M))
    want = set(crates())
    if have != want:
        for name, version in sorted(want - have):
            print(f"missing: {name} {version}")
        for name, version in sorted(have - want):
            print(f"no longer used: {name} {version}")
    if have != want or gzip.decompress(PACKED.read_bytes()) != OUT.read_bytes():
        sys.exit("THIRD-PARTY-LICENSES.txt is out of date; run python3 scripts/licenses.py")


check() if "--check" in sys.argv[1:] else write()
