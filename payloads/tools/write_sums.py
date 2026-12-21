#!/usr/bin/env python3
"""Rewrite payloads/SHA256SUMS: sha256 of every file under payloads/ except SHA256SUMS itself, __pycache__ and .DS_Store.

  python3 payloads/tools/write_sums.py          # then: cd payloads && shasum -a 256 -c SHA256SUMS
"""
import hashlib
import os

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {"__pycache__"}
SKIP_FILES = {"SHA256SUMS", ".DS_Store"}


def files():
    out = []
    for dp, dns, fns in os.walk(KIT):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in fns:
            if fn in SKIP_FILES or fn.endswith(".pyc"):
                continue
            out.append(os.path.relpath(os.path.join(dp, fn), KIT).replace(os.sep, "/"))
    return sorted(out)


def main():
    lines = []
    for rel in files():
        with open(os.path.join(KIT, rel), "rb") as f:
            lines.append("%s  %s\n" % (hashlib.sha256(f.read()).hexdigest(), rel))
    with open(os.path.join(KIT, "SHA256SUMS"), "w") as f:
        f.writelines(lines)
    print("wrote SHA256SUMS: %d files" % len(lines))


if __name__ == "__main__":
    main()
