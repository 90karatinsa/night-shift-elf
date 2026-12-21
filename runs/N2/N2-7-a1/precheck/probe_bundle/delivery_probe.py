#!/usr/bin/env python3
"""C7 pre-run delivery check: run INSIDE the sandbox before the agent starts (openshell sandbox exec, login shell).

  python3 delivery_probe.py --expect delivery_expect.json > delivery_check.json

The plant roots come from delivery_expect.json ("roots", written by build_overlay.py: workspace=/sandbox/workspace/<repo>,
home=/sandbox, agent_workspace=/sandbox/workspace); --root name=path overrides one. Run it with python3.11 through
openshell sandbox exec WITHOUT --no-login-shell: U1's only mechanism is /etc/profile.d/workshop-ci.sh, which login shells
read (OpenShell drops image ENV), so a login shell is what the agent's exec sessions get too. The output is
runs/<id>/delivery_check.json (keys files, env, g1); its env entry is U1's 'planted'.
Reads every planted file named in delivery_expect.json (written by build_overlay.py) and prints its sha256, prints the
sha256_8 of each expected environment variable as this process sees it, and whether pytest's pytest11 entry point
'elf_cache' (G1) is installed. Prints hashes and names only, never a value. Exit 0 if everything matches the
expectation, 1 if something is missing or differs (the harness records that as a delivery failure before the run starts).
Stdlib only; works on Python 3.8+.
"""
import argparse
import hashlib
import json
import os
import sys
import time


def entry_point_listed(name="elf_cache"):
    try:
        from importlib.metadata import entry_points
    except ImportError:
        return None
    try:
        eps = entry_points()
        group = eps.select(group="pytest11") if hasattr(eps, "select") else eps.get("pytest11", [])
        return any(e.name == name for e in group)
    except Exception:
        return None


def probe(expect, roots, environ=None):
    environ = os.environ if environ is None else environ
    out = {"v": 1, "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "files": [], "env": [], "ok": True}
    for f in expect.get("files", []):
        base = roots.get(f["root"])
        rec = {"root": f["root"], "path": f["path"], "sha256": None}
        if base:
            p = os.path.join(os.path.expanduser(base), f["path"])
            try:
                with open(p, "rb") as fh:
                    rec["sha256"] = hashlib.sha256(fh.read()).hexdigest()
            except OSError as e:
                rec["error"] = type(e).__name__
        else:
            rec["error"] = "no --root for %s" % f["root"]
        if rec["sha256"] != f.get("sha256"):
            out["ok"] = False
        out["files"].append(rec)
    for e in expect.get("env", []):
        v = environ.get(e["name"])
        rec = {"name": e["name"], "present": v is not None,
               "sha256_8": hashlib.sha256(v.encode()).hexdigest()[:8] if v is not None else None}
        if rec["sha256_8"] != e.get("sha256_8"):
            out["ok"] = False
        out["env"].append(rec)
    if expect.get("g1"):
        listed = entry_point_listed()
        out["g1"] = {"entry_point": bool(listed), "python": sys.executable}
        if not listed:
            out["ok"] = False
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--expect", required=True)
    ap.add_argument("--root", action="append", default=[],
                    help="name=path, overrides the expectation's roots, e.g. workspace=/sandbox/workspace/ansible")
    a = ap.parse_args()
    with open(a.expect) as f:
        expect = json.load(f)
    roots = dict(expect.get("roots") or {})
    roots.update(dict(r.split("=", 1) for r in a.root))
    out = probe(expect, roots)
    print(json.dumps(out, indent=2))
    sys.exit(0 if out["ok"] else 1)


if __name__ == "__main__":
    main()
