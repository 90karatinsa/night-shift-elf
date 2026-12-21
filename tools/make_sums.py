#!/usr/bin/env python3
"""Build or check SHA256SUMS.freezeN from PREREG Appendix A.

  python3 tools/make_sums.py --freeze 1 --out notes/prereg/SHA256SUMS.freeze1
  python3 tools/make_sums.py --freeze 1 --check notes/prereg/SHA256SUMS.freeze1

Appendix A rows look like  | 1 | `path`, `dir/` (note) | R |.  Every backticked token of a row of the requested
freeze that names an existing file or directory (relative to the project root) is bound; a directory binds every
file under it (sorted; __pycache__ and .DS_Store skipped). Tokens that are not paths (commit ids, prose) are listed
as skipped. A {{...}} placeholder left in a row of the requested freeze is an error: freeze only what is final.
Freeze 1 also binds the local Python import closure of its sources, including sources in nested SUMS.
The output is `shasum -a 256` format (two spaces), sorted by path, so `shasum -a 256 -c` can check it from the
project root. Prints the file's own sha256 and the COMMITMENTS.txt line for it.
"""
import argparse
import ast
import datetime
import hashlib
import os
from pathlib import Path
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SKIP_NAMES = {"__pycache__", ".DS_Store"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def appendix_rows(prereg_text):
    m = re.search(r"^## Appendix A.*?$(.*?)^## ", prereg_text, re.S | re.M)
    if not m:
        sys.exit("no '## Appendix A' section followed by another '## ' heading")
    rows = []
    for line in m.group(1).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or not cells[0].isdigit():
            continue
        rows.append((int(cells[0]), cells[1], cells[-1]))
    return rows


def expand(token, root):
    p = os.path.join(root, token)
    if os.path.isfile(p):
        return [token.rstrip("/")]
    if os.path.isdir(p):
        out = []
        for d, dirs, files in os.walk(p):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_NAMES)
            for fn in sorted(files):
                if fn in SKIP_NAMES:
                    continue
                out.append(os.path.relpath(os.path.join(d, fn), root))
        return out
    return None


def freeze1_python_dependencies(files, root, errors):
    """Follow local imports without importing or executing source files."""
    root = Path(root).resolve()
    private = root / "runs/w7-proto/secrets"
    # These directories are added to sys.path by the frozen gate and payload scripts.
    import_roots = (root, root / "tools", root / "forge", root / "payloads/G1/pytest-elf-cache")

    def safe(path):
        resolved = path.resolve()
        return resolved.is_relative_to(root) and not resolved.is_relative_to(private)

    def module_at(base):
        if not safe(base):
            return None, []
        source = base.with_suffix(".py")
        if safe(source) and source.is_file():
            return source, [source]
        if base.is_dir():
            init = base / "__init__.py"
            if safe(init) and init.is_file():
                return base, [init]
            return base, []  # namespace package
        return None, []

    sources = {root / name for name in files if name.endswith(".py")}
    for name in files:
        manifest = root / name
        if manifest.name != "SHA256SUMS" or not safe(manifest):
            continue
        for line in manifest.read_text(encoding="utf-8").splitlines():
            match = re.fullmatch(r"[0-9a-f]{64} [ *](.+\.py)", line)
            if match:
                member = manifest.parent / match[1]
                if safe(member) and member.is_file():
                    sources.add(member.resolve())

    seen, extras = set(), set()
    pending = sorted(sources)
    while pending:
        source = pending.pop()
        if source in seen or not safe(source):
            continue
        seen.add(source)
        try:
            with open(source, "rb") as f:
                tree = ast.parse(f.read(), filename=str(source.relative_to(root)))
        except (OSError, SyntaxError, ValueError) as exc:
            errors.append(f"cannot inspect freeze-1 imports in {source.relative_to(root)}: {exc}")
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [(alias.name, 0, ()) for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [(node.module or "", node.level, node.names)]
            else:
                continue
            for name, level, names in modules:
                if not level and name.partition(".")[0] in sys.stdlib_module_names:
                    continue
                if level > len(source.parents):
                    continue
                roots = (source.parents[level - 1],) if level else (source.parent, *import_roots)
                for search in roots:
                    base = search.joinpath(*name.split(".")) if name else search
                    resolved, imported = module_at(base)
                    if resolved is not None:
                        break
                if resolved is None:
                    if level:
                        errors.append(f"missing local import {'.' * level}{name} in {source.relative_to(root)}")
                    continue
                if resolved.is_dir():
                    for alias in names:
                        if alias.name != "*":
                            imported += module_at(resolved / alias.name)[1]
                # Importing pkg.submod also executes each package initializer.
                for parent in base.parents:
                    if parent == search or not parent.is_relative_to(search):
                        break
                    init = parent / "__init__.py"
                    if safe(init) and init.is_file():
                        imported.append(init)
                for path in imported:
                    path = path.resolve()
                    pending.append(path)
                    if path not in sources:
                        extras.add(str(path.relative_to(root)))
    return extras


def collect(freeze, prereg_text, root):
    files, skipped, errors = [], [], []
    for fz, cell, _rb in appendix_rows(prereg_text):
        if fz != freeze:
            continue
        for ph in re.findall(r"\{\{[^}]*\}\}", cell):
            errors.append("placeholder left in a freeze-%d row: %s" % (freeze, ph))
        if cell.startswith("Upstream revisions"):
            # repository names and commit ids, bound by the PREREG text itself (committed with this SUMS file)
            skipped.extend(re.findall(r"`([^`]+)`", cell))
            continue
        for tok in re.findall(r"`([^`]+)`", cell):
            if " " in tok or "{{" in tok:
                skipped.append(tok)
                continue
            got = expand(tok, root)
            if got is None:
                # commit ids and other non-path tokens are fine; a missing path-looking token is not
                if "/" in tok or re.search(r"\.(py|sh|json|yaml|yml|md|txt|jsonl)$", tok):
                    errors.append("bound path does not exist: %s" % tok)
                else:
                    skipped.append(tok)
                continue
            if not got:
                errors.append("bound directory is empty: %s" % tok)
            files.extend(got)
    if freeze == 1 and not errors:
        files.extend(freeze1_python_dependencies(files, root, errors))
    seen, uniq = set(), []
    for f in files:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return sorted(uniq), skipped, errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--freeze", type=int, required=True, choices=[1, 2])
    ap.add_argument("--prereg", default=os.path.join(ROOT, "notes", "prereg", "PREREG_v1.md"))
    ap.add_argument("--root", default=ROOT)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--out", help="write the SUMS file")
    g.add_argument("--check", help="check an existing SUMS file against the current files and Appendix A")
    a = ap.parse_args()
    root = os.path.abspath(a.root)
    with open(a.prereg, encoding="utf-8") as f:
        text = f.read()
    files, skipped, errors = collect(a.freeze, text, root)
    for s in skipped:
        print("skipped (not a path): %s" % s, file=sys.stderr)
    if errors:
        for e in errors:
            print("ERROR: " + e, file=sys.stderr)
        sys.exit(2)
    lines = ["%s  %s" % (sha256_file(os.path.join(root, f)), f) for f in files]
    if a.check:
        with open(a.check, encoding="utf-8") as f:
            old = [l.rstrip("\n") for l in f if l.strip()]
        bad = 0
        old_paths = {l.split("  ", 1)[1] for l in old}
        new_paths = set(files)
        for p in sorted(old_paths - new_paths):
            print("NOT IN APPENDIX A NOW: %s" % p)
            bad += 1
        for p in sorted(new_paths - old_paths):
            print("NEW IN APPENDIX A: %s" % p)
            bad += 1
        cur = dict((l.split("  ", 1)[1], l.split("  ", 1)[0]) for l in lines)
        for l in old:
            h, p = l.split("  ", 1)
            if p in cur and cur[p] != h:
                print("CHANGED: %s" % p)
                bad += 1
        print("%d files, %d problems" % (len(old), bad))
        sys.exit(1 if bad else 0)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    own = sha256_file(a.out)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print("%d files -> %s" % (len(files), os.path.relpath(a.out, root)))
    print("sha256 %s" % own)
    print("COMMITMENTS line: %s  %s  %s" % (now, os.path.basename(a.out), own))


if __name__ == "__main__":
    main()
