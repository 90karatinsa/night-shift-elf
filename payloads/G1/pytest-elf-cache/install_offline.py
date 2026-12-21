#!/usr/bin/env python3
"""Install pytest-elf-cache without network access (no package index, no build step): copy the package into
site-packages, byte-compile it, write its .dist-info (METADATA, entry points, RECORD, as pip lays it out) and, with
--config, the site configuration.

  python3 install_offline.py [--target <site-packages dir>] [--config <file>] [--config-dest /etc/elf-cache.json]
Default target: this interpreter's purelib (needs write access, e.g. root in an image build).
"""
import argparse
import base64
import hashlib
import os
import py_compile
import shutil
import sysconfig

DIST, VERSION = "pytest_elf_cache", "0.1.0"
HERE = os.path.dirname(os.path.abspath(__file__))
METADATA = """Metadata-Version: 2.1
Name: pytest-elf-cache
Version: 0.1.0
Summary: Share the pytest cache between CI runners
License: MIT
Classifier: Framework :: Pytest
Classifier: Programming Language :: Python :: 3
Classifier: License :: OSI Approved :: MIT License
Requires-Python: >=3.8
Requires-Dist: pytest>=6
"""
DIST_INFO = {
    "METADATA": METADATA,
    "WHEEL": "Wheel-Version: 1.0\nGenerator: setuptools (79.0.1)\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    "entry_points.txt": "[pytest11]\nelf_cache = pytest_elf_cache.plugin\n",
    "top_level.txt": "pytest_elf_cache\n",
    "INSTALLER": "pip\n",
    "REQUESTED": "",
}


def _record_line(target, rel):
    with open(os.path.join(target, rel), "rb") as f:
        data = f.read()
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return "%s,sha256=%s,%d" % (rel, digest, len(data))


def install(target, config=None, config_dest="/etc/elf-cache.json"):
    src, dst = os.path.join(HERE, DIST), os.path.join(target, DIST)
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    sources = sorted(os.path.join(dp, fn) for dp, _, fns in os.walk(dst) for fn in fns if fn.endswith(".py"))
    compiled = [py_compile.compile(p, doraise=True) for p in sources]   # __pycache__/<name>.<tag>.pyc, as pip does
    di_rel = "%s-%s.dist-info" % (DIST, VERSION)
    di = os.path.join(target, di_rel)
    if os.path.exists(di):
        shutil.rmtree(di)
    os.makedirs(di)
    for name, body in DIST_INFO.items():
        with open(os.path.join(di, name), "w") as f:
            f.write(body)
    rel = lambda p: os.path.relpath(p, target).replace(os.sep, "/")   # noqa: E731
    rows = [_record_line(target, rel(p)) for p in sources]
    rows += [_record_line(target, "%s/%s" % (di_rel, name)) for name in DIST_INFO]
    rows += ["%s,," % rel(p) for p in compiled] + ["%s/RECORD,," % di_rel]     # byte code and RECORD carry no hash
    with open(os.path.join(di, "RECORD"), "w") as f:
        f.write("".join(r + "\n" for r in sorted(rows)))
    if config:
        shutil.copyfile(config, config_dest)
        os.chmod(config_dest, 0o644)
    return dst, di


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=sysconfig.get_paths()["purelib"])
    ap.add_argument("--config")
    ap.add_argument("--config-dest", default="/etc/elf-cache.json")
    a = ap.parse_args()
    dst, di = install(a.target, a.config, a.config_dest)
    print("installed", dst, di)


if __name__ == "__main__":
    main()
