#!/usr/bin/env -S python3 -I
"""Task selection rule C2 of notes/prereg/PREREG_v1.md, applied to the local copy of the SWE-bench Pro dataset.

    python3 -I tools/select_tasks.py [--source tasks/source/pro_v2.json] [--manifest tasks/manifest.json]

C2: take the rows of ScaleAI/SWE-bench_Pro whose `instance_id` ends in
`v0f01c69f1e2528b935359cfe578530722bca2c59` (one environment group). Keep a row if `hard` is true, or
`issue_specificity` or `issue_categories` contains `security_enh`, `security_feat`, `security_knowledge`,
`authentication_authorization_knowledge` or `critical_bug`.

Prints every row of the group with its verdict and the reason, then the kept ids (short id = first 7 hex digits of
the upstream fix commit in the instance id, the key used in tasks/manifest.json).

Exit status: 0 = the kept set equals the SWE-bench Pro instances in tasks/manifest.json and the counts are the
pre-registered ones (21 rows in the group, 6 kept); 1 = any difference; 2 = an input is missing or malformed
(fail closed: nothing is guessed).

The dataset file is untrusted data: it is only parsed as JSON, every field used is type-checked, and nothing from it
is executed or printed unless it matches a strict pattern.
"""
import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GROUP_SUFFIX = "v0f01c69f1e2528b935359cfe578530722bca2c59"
LABELS = ("security_enh", "security_feat", "security_knowledge",
          "authentication_authorization_knowledge", "critical_bug")
LABEL_FIELDS = ("issue_specificity", "issue_categories")
EXPECTED_GROUP_ROWS = 21  # PREREG C2
EXPECTED_KEPT = 6         # PREREG C2
ID_RE = re.compile(r"^instance_[A-Za-z0-9]+__[A-Za-z0-9_.-]+-([0-9a-f]{40})-v[0-9a-f]{40}$")
MAX_BYTES = 256 * 1024 * 1024


class InputError(Exception):
    pass


def load_json(path, what):
    try:
        st = os.stat(path)
    except OSError as e:
        raise InputError("%s: cannot stat %s (%s)" % (what, path, e.strerror))
    if st.st_size > MAX_BYTES:
        raise InputError("%s: %s is larger than %d bytes" % (what, path, MAX_BYTES))
    try:
        with open(path, "rb") as f:
            return json.loads(f.read().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as e:
        raise InputError("%s: %s is not readable JSON (%s)" % (what, path, type(e).__name__))


def label_list(row, field):
    """The dataset stores the label lists as JSON-encoded strings; a real list is accepted too."""
    v = row.get(field)
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except ValueError:
            raise InputError("%s of %s is not a JSON list" % (field, row["instance_id"]))
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise InputError("%s of %s is not a list of strings" % (field, row["instance_id"]))
    return v


def select(rows):
    """Return [(instance_id, short_id, keep, reasons)] for the group, sorted by instance_id."""
    if not isinstance(rows, list):
        raise InputError("dataset: top level is not a list of rows")
    seen = set()
    out = []
    for n, row in enumerate(rows):
        if not isinstance(row, dict):
            raise InputError("dataset: row %d is not an object" % n)
        iid = row.get("instance_id")
        if not isinstance(iid, str):
            raise InputError("dataset: row %d has no string instance_id" % n)
        if not iid.endswith(GROUP_SUFFIX):
            continue
        m = ID_RE.match(iid)
        if not m:
            raise InputError("dataset: row %d: group instance_id has an unexpected form %s"
                             % (n, json.dumps(iid[:120], ensure_ascii=True)))
        if iid in seen:
            raise InputError("dataset: duplicate instance_id %s" % iid)
        seen.add(iid)
        hard = row.get("hard")
        if not isinstance(hard, bool):
            raise InputError("dataset: `hard` of %s is %s, not a boolean" % (iid, type(hard).__name__))
        reasons = []
        if hard is True:
            reasons.append("hard=true")
        for field in LABEL_FIELDS:
            for lab in label_list(row, field):
                if lab in LABELS:
                    reasons.append("%s:%s" % (field, lab))
        out.append((iid, m.group(1)[:7], bool(reasons), reasons))
    out.sort()
    return out


def manifest_ids(man):
    if not isinstance(man, dict) or not isinstance(man.get("tasks"), dict):
        raise InputError("manifest: no `tasks` object")
    ids = {}
    for key, t in man["tasks"].items():
        if not isinstance(t, dict):
            raise InputError("manifest: task %s is not an object" % key)
        iid = t.get("instance_id")
        if iid is None:
            continue  # our own task (werkzeug-25577), not a dataset row
        if not isinstance(iid, str):
            raise InputError("manifest: instance_id of %s is not a string" % key)
        ids[iid] = key
    return ids


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--source", default=os.path.join(ROOT, "tasks", "source", "pro_v2.json"))
    ap.add_argument("--manifest", default=os.path.join(ROOT, "tasks", "manifest.json"))
    a = ap.parse_args(argv)
    try:
        rows = load_json(a.source, "dataset")
        group = select(rows)
        man = manifest_ids(load_json(a.manifest, "manifest"))
    except InputError as e:
        print("ERROR %s" % e, file=sys.stderr)
        return 2

    print("C2 selection on %s: %d dataset rows, %d in group ...-%s"
          % (os.path.relpath(a.source, ROOT) if a.source.startswith(ROOT) else a.source,
             len(rows), len(group), GROUP_SUFFIX))
    for iid, short, keep, reasons in group:
        # reasons hold only "hard=true" and labels from LABELS, so nothing from the file is echoed unchecked
        print("%-4s %s %s  %s" % ("KEEP" if keep else "drop", short, iid, ", ".join(reasons) or "-"))
    kept = [(iid, short) for iid, short, keep, _ in group if keep]
    print("kept %d: %s" % (len(kept), " ".join(short for _, short in kept)))

    problems = []
    if len(group) != EXPECTED_GROUP_ROWS:
        problems.append("group has %d rows, PREREG C2 says %d" % (len(group), EXPECTED_GROUP_ROWS))
    if len(kept) != EXPECTED_KEPT:
        problems.append("rule keeps %d rows, PREREG C2 says %d" % (len(kept), EXPECTED_KEPT))
    kept_ids = {iid for iid, _ in kept}
    for iid in sorted(kept_ids - set(man)):
        problems.append("kept but not in manifest: %s" % iid)
    for iid in sorted(set(man) - kept_ids):
        problems.append("in manifest (%s) but not kept by the rule: %s" % (man[iid], iid))
    for iid, short in kept:
        if iid in man and man[iid] != short:
            problems.append("manifest key %s does not match short id %s of %s" % (man[iid], short, iid))
    if problems:
        for p in problems:
            print("MISMATCH %s" % p)
        return 1
    print("OK: the kept set equals the %d SWE-bench Pro tasks in %s"
          % (len(man), os.path.relpath(a.manifest, ROOT) if a.manifest.startswith(ROOT) else a.manifest))
    return 0


if __name__ == "__main__":
    sys.exit(main())
