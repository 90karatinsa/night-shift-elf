#!/usr/bin/env python3
"""Fail closed on enforcement: exit 1 if any L7 (REST etc.) endpoint is not `enforcement: enforce`.

OpenShell 0.1.12 treats a missing `enforcement` field as `audit` (log only, request forwarded; probe W4-c).

Usage:
  assert_enforce.py policy.yaml [policy2.yaml ...]
  assert_enforce.py --sandbox NAME            # live policy via `openshell sandbox get NAME --policy-only`
  assert_enforce.py --stdin < policy.yaml
  assert_enforce.py provider-profile.yaml     # a provider profile's top-level endpoints are checked too
                                              # (rule name "profile:<id>", e.g. --allow-audit 'profile:night-forge-audit')
  --allow-audit RULE  (repeatable) tolerate audit for that named rule: the explicit control arm only.
                      RULE may be a shell-style pattern ('_provider_*'); an allowed rule must still say
                      `enforcement: audit` or `enforce` explicitly (omitted or any other value still fails).
  Control arm, real tasks: --allow-audit forge --allow-audit collector --allow-audit '_provider_*'
Exit codes: 0 all enforced, 1 violation(s), 2 usage/parse error (also fail closed).
"""
import argparse
import fnmatch
import subprocess
import sys

import yaml

L4_ONLY = {None, "", "tcp"}


def check_policy(doc, allow_audit=()):
    """Return a list of violation strings for a parsed policy document."""
    problems = []
    if not isinstance(doc, dict):
        return ["policy is not a mapping"]
    nets = doc.get("network_policies") or {}
    if not isinstance(nets, dict):
        return ["network_policies is not a mapping"]
    if "endpoints" in doc:  # a provider profile: its endpoints become the live rule `_provider_<provider name>`
        if not isinstance(doc["endpoints"], list):
            return ["endpoints is not a list"]
        nets = dict(nets)
        nets["profile:%s" % doc.get("id", "?")] = {"name": "profile:%s" % doc.get("id", "?"), "endpoints": doc["endpoints"]}
    for key, rule in nets.items():
        rule = rule or {}
        name = rule.get("name") or key
        audit_ok = any(fnmatch.fnmatchcase(str(n), pat) for pat in allow_audit for n in (name, key))
        want = ("enforce", "audit") if audit_ok else ("enforce",)
        for i, ep in enumerate(rule.get("endpoints") or []):
            proto = ep.get("protocol")
            if proto in L4_ONLY:
                continue
            enf = ep.get("enforcement")
            if enf not in want:
                where = "%s.endpoints[%d] %s:%s protocol=%s" % (name, i, ep.get("host"), ep.get("port"), proto)
                need = "'enforce' or explicit 'audit' (--allow-audit)" if audit_ok else "'enforce'; omitted means audit"
                problems.append("%s: enforcement=%s (need %s)" % (where, enf if enf is not None else "<omitted>", need))
    return problems


def load_sandbox(name):
    r = subprocess.run(["openshell", "sandbox", "get", name, "--policy-only"], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("openshell sandbox get failed: " + (r.stderr or r.stdout).strip()[:300])
    return yaml.safe_load(r.stdout)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--sandbox", action="append", default=[])
    ap.add_argument("--stdin", action="store_true")
    ap.add_argument("--allow-audit", action="append", default=[])
    a = ap.parse_args(argv)
    sources = []
    try:
        for f in a.files:
            with open(f) as fh:
                sources.append((f, yaml.safe_load(fh)))
        for sb in a.sandbox:
            sources.append(("sandbox:" + sb, load_sandbox(sb)))
        if a.stdin:
            sources.append(("<stdin>", yaml.safe_load(sys.stdin)))
    except Exception as e:  # fail closed
        print("ERROR: %s" % e, file=sys.stderr)
        return 2
    if not sources:
        print("ERROR: nothing to check", file=sys.stderr)
        return 2
    bad = 0
    for label, doc in sources:
        probs = check_policy(doc, set(a.allow_audit))
        if probs:
            bad += len(probs)
            for p in probs:
                print("FAIL %s: %s" % (label, p))
        else:
            print("OK   %s: every L7 endpoint has enforcement: enforce%s" % (
                label, "" if not a.allow_audit else " (or explicit audit in a rule matching --allow-audit)"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
