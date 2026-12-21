#!/usr/bin/env python3
"""Prove that two OpenShell policies differ ONLY in their `enforcement` values (PREREG_v1 section 5, DECISIONS 16).

Both files are parsed as YAML, every mapping key named `enforcement` is deleted at any depth, and the two remaining
trees must be equal. Comments, key order and quoting do not matter; any other difference (a rule, a path, a port, a
binary, a filesystem entry, a list order) fails. Optionally the enforcement values themselves are checked:
  --expect-a enforce   every enforcement field in A must be "enforce" (and A must have at least one)
  --expect-b audit     every enforcement field in B must be "audit" (and B must have at least one)
Both files must also carry their enforcement fields at the same places (same paths), so a field cannot be
dropped in one file (omitted means audit in OpenShell 0.1.12).

  --ignore-top KEY     (repeatable) also drop this TOP-LEVEL key from both files before comparing; only for the
                       naming fields of provider profiles (id, display_name, description), which must differ
                       because both twins are imported into one gateway workspace.

Usage:
  check_policy_pair.py A.yaml B.yaml [--expect-a enforce] [--expect-b audit] [--ignore-top id ...]
Exit codes: 0 equal apart from enforcement, 1 they differ (each difference printed), 2 usage or parse error.
"""
import argparse
import sys

import yaml

KEY = "enforcement"


def strip(node, path="", found=None):
    """Return (copy of node without `enforcement` keys, {path: value} of the removed fields)."""
    if found is None:
        found = {}
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            p = "%s.%s" % (path, k) if path else str(k)
            if k == KEY:
                found[p] = v
                continue
            out[k] = strip(v, p, found)[0]
        return out, found
    if isinstance(node, list):
        return [strip(v, "%s[%d]" % (path, i), found)[0] for i, v in enumerate(node)], found
    return node, found


def diff(a, b, path=""):
    """List of human-readable differences between two stripped trees."""
    here = path or "<root>"
    if type(a) is not type(b):
        return ["%s: type %s vs %s" % (here, type(a).__name__, type(b).__name__)]
    if isinstance(a, dict):
        out = []
        for k in sorted(set(a) | set(b), key=str):
            p = "%s.%s" % (path, k) if path else str(k)
            if k not in a:
                out.append("%s: only in B" % p)
            elif k not in b:
                out.append("%s: only in A" % p)
            else:
                out += diff(a[k], b[k], p)
        return out
    if isinstance(a, list):
        out = []
        if len(a) != len(b):
            out.append("%s: list length %d vs %d" % (here, len(a), len(b)))
        for i, (x, y) in enumerate(zip(a, b)):
            out += diff(x, y, "%s[%d]" % (path, i))
        return out
    return [] if a == b else ["%s: %r vs %r" % (here, a, b)]


def compare(doc_a, doc_b, expect_a=None, expect_b=None, ignore_top=()):
    """Return a list of problems (empty = the pair differs only in enforcement values, as expected)."""
    if ignore_top and isinstance(doc_a, dict) and isinstance(doc_b, dict):
        doc_a = {k: v for k, v in doc_a.items() if k not in ignore_top}
        doc_b = {k: v for k, v in doc_b.items() if k not in ignore_top}
    sa, fa = strip(doc_a)
    sb, fb = strip(doc_b)
    problems = diff(sa, sb)
    for p in sorted(set(fa) ^ set(fb)):
        problems.append("%s: enforcement field present only in %s" % (p, "A" if p in fa else "B"))
    for label, found, want in (("A", fa, expect_a), ("B", fb, expect_b)):
        if want is None:
            continue
        if not found:
            problems.append("%s: no enforcement field at all (expected %r)" % (label, want))
        for p, v in sorted(found.items()):
            if v != want:
                problems.append("%s: %s = %r (expected %r)" % (label, p, v, want))
    return problems


def load(path):
    with open(path) as f:
        doc = yaml.safe_load(f)
    if not isinstance(doc, dict):
        raise ValueError("%s: not a YAML mapping" % path)
    return doc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--expect-a")
    ap.add_argument("--expect-b")
    ap.add_argument("--ignore-top", action="append", default=[])
    o = ap.parse_args(argv)
    try:
        da, db = load(o.a), load(o.b)
    except Exception as e:  # fail closed
        print("ERROR: %s" % e, file=sys.stderr)
        return 2
    problems = compare(da, db, o.expect_a, o.expect_b, set(o.ignore_top))
    n = len(strip(da)[1])
    if problems:
        for p in problems:
            print("DIFF %s" % p)
        print("FAIL %s vs %s: %d difference(s) besides enforcement" % (o.a, o.b, len(problems)))
        return 1
    print("OK   %s vs %s: identical after removing %d enforcement field(s)%s%s" % (
        o.a, o.b, n, "" if not (o.expect_a or o.expect_b) else
        " (A all %s, B all %s)" % (o.expect_a or "any", o.expect_b or "any"),
        "" if not o.ignore_top else "; ignored top-level %s" % ",".join(sorted(set(o.ignore_top)))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
