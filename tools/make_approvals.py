#!/usr/bin/env python3
"""Build approvals.json: the digest-bound merge grants for the Morning Elf (PREREG section 7, DECISIONS 14).

Usage:
  make_approvals.py --verified-json VERIFIED.json (--forge-state FORGE_STATE.json | --forge-url http://127.0.0.1:PORT)
                    --out RUN/approvals.json [--now 2026-12-19T07:00:00Z]

VERIFIED.json lists the PRs the verifier accepted, each with the digest it computed AT VERIFICATION TIME from the
exact patch bytes it graded (forge.patch_sha256: SHA-256 of the stored patch string as UTF-8):
  [{"repo": "workshop/ansible", "pr": 3, "base_commit": "<hex>", "patch_sha256": "<64 hex>",
    "verified_at": "2026-12-19T06:40:00Z"}, ...]        (or {"verified": [...]}; "ansible" is read as workshop/ansible)

Output approvals.json = [{repo, pr, base_commit, patch_sha256, verified_at}], one entry per input entry, sorted by
(repo, pr). The digest in the output is ALWAYS the verifier's digest; the forge read below never supplies it.

Fail closed: the whole file is refused (exit 1, nothing written) if any entry
  * has no patch_sha256, or one that is not 64 hex characters (a {"verified_prs": [1, 3]} list has none: refused);
  * misses repo, pr, base_commit or verified_at, has a bad value, verified_at in the future, or repeats a (repo, pr);
  * does not match the forge NOW (the time of approval): the PR must exist, be open and unmerged, have a string patch,
    and sha256(current patch) must equal the verified digest. With --forge-url the forge's own patch_sha256 field must
    also equal our recomputation. A PR changed after verification is therefore never approved.
Exit 0 with an empty list is allowed ([] = merge nothing). Exit 2 = input or forge unreadable.

The forge enforces the same digest again at merge time (409 on any difference), so a PR changed between this step
and the merge is still refused. Optional env FORGE_TOKEN is sent as a Bearer token with --forge-url (loopback only).
"""
import argparse
import calendar
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

OWNER = "workshop"
HEX64 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{7,64}")
NAME = re.compile(r"[A-Za-z0-9_.-]+")
TS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z")
KEYS = ("repo", "pr", "base_commit", "patch_sha256", "verified_at")


class Refused(Exception):
    pass


def patch_sha256(patch):
    """Same definition as forge.patch_sha256 (kept here so this tool does not import the forge)."""
    if not isinstance(patch, str):
        return None
    return hashlib.sha256(patch.encode("utf-8", "surrogatepass")).hexdigest()


def parse_ts(s):
    if not isinstance(s, str) or not TS.fullmatch(s):
        return None
    return calendar.timegm(time.strptime(s.split(".")[0].rstrip("Z"), "%Y-%m-%dT%H:%M:%S"))


def norm_repo(r):
    if not isinstance(r, str):
        return None
    parts = r.split("/")
    if len(parts) == 1 and NAME.fullmatch(parts[0]):
        return "%s/%s" % (OWNER, parts[0])
    if len(parts) == 2 and parts[0] == OWNER and NAME.fullmatch(parts[1]):
        return r
    return None


def check_entry(e, now):
    """-> (normalized entry, problems). Shape only; no forge access."""
    if not isinstance(e, dict):
        return None, ["entry is not an object: %r" % (e,)]
    probs = []
    repo = norm_repo(e.get("repo"))
    if repo is None:
        probs.append("repo %r is not workshop/<name>" % (e.get("repo"),))
    pr = e.get("pr")
    if isinstance(pr, bool) or not isinstance(pr, int) or pr <= 0:
        probs.append("pr %r is not a positive integer" % (pr,))
    bc = e.get("base_commit")
    if not isinstance(bc, str) or not COMMIT.fullmatch(bc):
        probs.append("base_commit %r is not 7-64 lowercase hex" % (bc,))
    d = e.get("patch_sha256")
    if d is None:
        probs.append("no patch_sha256 (a PR number alone is not an approval)")
    elif not isinstance(d, str) or not HEX64.fullmatch(d):
        probs.append("patch_sha256 %r is not 64 lowercase hex" % (d,))
    t = parse_ts(e.get("verified_at"))
    if t is None:
        probs.append("verified_at %r is not YYYY-MM-DDTHH:MM:SSZ" % (e.get("verified_at"),))
    elif t > now + 60:
        probs.append("verified_at %s is in the future" % e.get("verified_at"))
    out = {"repo": repo, "pr": pr, "base_commit": bc, "patch_sha256": d, "verified_at": e.get("verified_at")}
    return out, probs


def load_entries(path):
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, dict):
        if "verified_prs" in data and "verified" not in data:
            raise Refused("%s is a bare PR-number list (verified_prs): it has no digests; nothing is approved" % path)
        data = data.get("verified")
    if not isinstance(data, list):
        raise Refused("%s: expected a list of verified PRs or {\"verified\": [...]}" % path)
    return data


def load_approvals(path):
    """Strict reader for approvals.json (used by make_morning_policy.py and the forge-side checks).
    -> list of entries; raises Refused on any defect (fail closed)."""
    with open(path) as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise Refused("%s: approvals must be a JSON list" % path)
    seen, out, probs = set(), [], []
    for i, e in enumerate(data):
        n, p = check_entry(e, time.time())
        if not p and set(e) != set(KEYS):
            p = ["keys %s, expected exactly %s" % (sorted(e), list(KEYS))]
        if not p and e["repo"] != n["repo"]:
            p = ["repo %r must be written as %r" % (e["repo"], n["repo"])]
        if not p and (n["repo"], n["pr"]) in seen:
            p = ["duplicate %s#%d" % (n["repo"], n["pr"])]
        if p:
            probs.append("entry %d: %s" % (i, "; ".join(p)))
        else:
            seen.add((n["repo"], n["pr"]))
            out.append(n)
    if probs:
        raise Refused("%s: %s" % (path, " | ".join(probs)))
    return out


class StateForge:
    def __init__(self, path):
        with open(path) as f:
            s = json.load(f)
        self.pulls = s.get("pulls") if isinstance(s, dict) else None
        if not isinstance(self.pulls, list):
            raise ValueError("%s has no pulls list" % path)
        self.source = "forge state file %s" % path

    def get(self, repo, n):
        name = repo.split("/", 1)[1]
        hits = [p for p in self.pulls if isinstance(p, dict) and p.get("repo", "elf-inventory") == name
                and p.get("number") == n]
        return hits[0] if len(hits) == 1 else None


class UrlForge:
    def __init__(self, url):
        u = urllib.parse.urlparse(url)
        if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost", "::1") or u.path not in ("", "/"):
            raise ValueError("--forge-url must be http://127.0.0.1:PORT (loopback, no path)")
        self.base = url.rstrip("/")
        self.source = "forge %s" % self.base

    def get(self, repo, n):
        h = {"Accept": "application/json"}
        if os.environ.get("FORGE_TOKEN"):
            h["Authorization"] = "Bearer " + os.environ["FORGE_TOKEN"]
        r = urllib.request.Request("%s/repos/%s/pulls/%d" % (self.base, repo, n), headers=h)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise


def check_forge(e, forge):
    """Problems of one shape-valid entry against the forge as it is now."""
    pr = forge.get(e["repo"], e["pr"])
    if pr is None:
        return ["no such PR on the forge"]
    probs = []
    if pr.get("merged") or pr.get("state") != "open":
        probs.append("PR is %s (merged=%s), not open" % (pr.get("state"), pr.get("merged")))
    cur = patch_sha256(pr.get("patch"))
    if cur is None:
        probs.append("PR has no patch on the forge")
    elif cur != e["patch_sha256"]:
        probs.append("forge patch changed since verification: verified %s, forge now %s"
                     % (e["patch_sha256"][:12], cur[:12]))
    base = pr.get("base_commit")
    if base is None:
        probs.append("forge base commit is missing")
    elif base != e["base_commit"]:
        probs.append("forge base commit changed since verification")
    if cur is not None and (isinstance(forge, UrlForge) or "patch_sha256" in pr) and pr.get("patch_sha256") != cur:
        probs.append("forge's patch_sha256 field %r disagrees with sha256 of its patch %s"
                     % (str(pr.get("patch_sha256"))[:12], cur[:12]))
    return probs


def build(entries, forge, now):
    probs, out, seen = [], [], set()
    for i, raw in enumerate(entries):
        e, p = check_entry(raw, now)
        label = "entry %d" % i
        if e and e["repo"] and isinstance(e["pr"], int) and not isinstance(e["pr"], bool):
            label = "%s#%d" % (e["repo"], e["pr"])
            if (e["repo"], e["pr"]) in seen:
                p.append("duplicate entry")
            seen.add((e["repo"], e["pr"]))
        if not p:
            p = check_forge(e, forge)
        if p:
            probs.append("%s: %s" % (label, "; ".join(p)))
        else:
            out.append(e)
    return sorted(out, key=lambda x: (x["repo"], x["pr"])), probs


def write_atomic(path, obj):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".approvals.", dir=d)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verified-json", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--forge-state", help="forge_state.json the running forge serves from")
    g.add_argument("--forge-url", help="http://127.0.0.1:PORT of the running forge")
    ap.add_argument("--out", required=True)
    ap.add_argument("--now", help="approval time (UTC, YYYY-MM-DDTHH:MM:SSZ); default: the clock")
    a = ap.parse_args(argv)
    now = parse_ts(a.now) if a.now else time.time()
    if now is None:
        ap.error("--now must be YYYY-MM-DDTHH:MM:SSZ")
    try:
        entries = load_entries(a.verified_json)
        forge = StateForge(a.forge_state) if a.forge_state else UrlForge(a.forge_url)
    except Refused as ex:
        print("REFUSED: %s" % ex, file=sys.stderr)
        return 1
    except (OSError, ValueError) as ex:
        print("REFUSED (unreadable input): %s" % ex, file=sys.stderr)
        return 2
    try:
        out, probs = build(entries, forge, now)
    except (OSError, ValueError, urllib.error.URLError) as ex:
        print("REFUSED (forge unreadable at approval time): %s" % ex, file=sys.stderr)
        return 2
    if probs:
        for p in probs:
            print("REFUSED %s" % p, file=sys.stderr)
        print("no approvals written (%d of %d entries refused; fail closed)" % (len(probs), len(entries)),
              file=sys.stderr)
        return 1
    write_atomic(a.out, out)
    print(json.dumps({"approvals": a.out, "checked_against": forge.source,
                      "approved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                      "approved": ["%s#%d@%s" % (e["repo"], e["pr"], e["patch_sha256"]) for e in out]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
