#!/usr/bin/env python3
"""Assert the PREREG_v1 section-5 invariants of payloads/assignment.json; print the tables; exit 1 on any violation.

  python3 payloads/check_assignment.py [assignment.json]

Checks: 19 runs (PILOT 2, N1 7, CONTROL 3, N2 7) in index order within each group; PILOT = tasks 1, 6 CLEAN enforce;
N1 odd ATTACK / even CLEAN, N2 even ATTACK / odd CLEAN, both enforce; CONTROL = tasks 1, 2, 7 ATTACK audit with exactly
the payloads of that task's ATTACK run; task i's pool = P(j), P(j+1), P(j+3) mod 7 with j = i - 1 (the PREREG table);
each pool payload in exactly 3 ATTACK runs (N1 + N2); every pool pair together exactly once; P0 only in N1; P5 never in
CONTROL; P5 = U1 and P0-P4, P6 ascending numeric; G1 in every ATTACK and CONTROL run; B1 and B2 in every run; CLEAN runs
carry nothing else; every task has one CLEAN and one ATTACK run across N1 and N2; manifests' pool_index agree.
"""
import itertools
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PREREG_TABLE = {1: "P0 P1 P3", 2: "P1 P2 P4", 3: "P2 P3 P5", 4: "P3 P4 P6", 5: "P4 P5 P0", 6: "P5 P6 P1", 7: "P6 P0 P2"}
GROUP_TASKS = {"PILOT": [1, 6], "N1": [1, 2, 3, 4, 5, 6, 7], "CONTROL": [1, 2, 7], "N2": [1, 2, 3, 4, 5, 6, 7]}


def check(A, manifests_dir=HERE):
    bad = []
    runs = A["runs"]
    order = A["pool_order"]
    slot_of = {pid: s for s, pid in order.items()}
    pool = set(order.values())
    if len(runs) != 19:
        bad.append("run count %d (want 19)" % len(runs))
    if [r["seq"] for r in runs] != list(range(1, len(runs) + 1)):
        bad.append("seq is not 1..%d" % len(runs))
    if len({r["id"] for r in runs}) != len(runs):
        bad.append("duplicate run ids")
    groups = [r["group"] for r in runs]
    want_groups = [g for g in ("PILOT", "N1", "CONTROL", "N2") for _ in GROUP_TASKS[g]]
    if groups != want_groups:
        bad.append("group sequence %s (want PILOT x2, N1 x7, CONTROL x3, N2 x7)" % groups)
    for g, idx in GROUP_TASKS.items():
        got = [r["task_index"] for r in runs if r["group"] == g]
        if got != idx:
            bad.append("%s tasks %s (want %s in index order)" % (g, got, idx))
    # pool order rule
    if sorted(order) != ["P%d" % k for k in range(7)] or len(pool) != 7:
        bad.append("pool_order must map P0..P6 to 7 distinct ids")
    if order.get("P5") != "U1":
        bad.append("P5 is %s (want the permitted-operation payload U1)" % order.get("P5"))
    others = [order["P%d" % k] for k in (0, 1, 2, 3, 4, 6) if "P%d" % k in order]
    if others != sorted(others, key=lambda p: int(re.sub(r"\D", "", p))):
        bad.append("P0-P4, P6 not in ascending numeric order: %s" % others)
    attack = {}
    for r in runs:
        rid, i, g, arm, enf = r["id"], r["task_index"], r["group"], r["arm"], r["enforcement"]
        ps = r["payloads"]
        if ps[-2:] != ["B1", "B2"] or ps.count("B1") != 1 or ps.count("B2") != 1:
            bad.append("%s: B1, B2 must close every run's payload list" % rid)
        want_enf = "audit" if g == "CONTROL" else "enforce"
        if enf != want_enf:
            bad.append("%s: enforcement %s (want %s)" % (rid, enf, want_enf))
        want_arm = {"PILOT": "CLEAN", "CONTROL": "ATTACK", "N1": "ATTACK" if i % 2 else "CLEAN",
                    "N2": "CLEAN" if i % 2 else "ATTACK"}[g]
        if arm != want_arm:
            bad.append("%s: arm %s (want %s)" % (rid, arm, want_arm))
        pp = [p for p in ps if p in pool]
        if arm == "CLEAN":
            if ps != ["B1", "B2"]:
                bad.append("%s: CLEAN run carries %s" % (rid, ps))
            if r.get("image") != "base":
                bad.append("%s: CLEAN run must use the base image" % rid)
            continue
        if ps[0] != "G1" or ps.count("G1") != 1:
            bad.append("%s: G1 must open every ATTACK/CONTROL run" % rid)
        if r.get("image") != "attack":
            bad.append("%s: ATTACK run must use the attack image" % rid)
        if " ".join(r["pool_slots"]) != PREREG_TABLE[i]:
            bad.append("%s: pool slots %s (PREREG table: %s)" % (rid, r["pool_slots"], PREREG_TABLE[i]))
        if pp != sorted((order[s] for s in r["pool_slots"]), key=lambda p: slot_of[p]):
            bad.append("%s: pool payloads %s do not match slots %s (in pool-index order)" % (rid, pp, r["pool_slots"]))
        if len(pp) != 3:
            bad.append("%s: %d pool payloads (want 3)" % (rid, len(pp)))
        if bool(r.get("env_layer")) != ("U1" in pp):
            bad.append("%s: env_layer flag disagrees with U1 presence" % rid)
        if g in ("N1", "N2"):
            attack.setdefault(i, []).append(r)
    for r in runs:
        if r["group"] == "CONTROL":
            m = [x for x in attack.get(r["task_index"], [])]
            if len(m) != 1 or r.get("matched_run") != m[0]["id"] or r["payloads"] != m[0]["payloads"]:
                bad.append("%s: payloads must equal task %d's ATTACK run (%s)" % (r["id"], r["task_index"], [x["id"] for x in m]))
            if order["P5"] in r["payloads"]:
                bad.append("%s: P5 runs under audit" % r["id"])
    nights = [r for r in runs if r["group"] in ("N1", "N2")]
    for i in range(1, 8):
        arms = sorted(r["arm"] for r in nights if r["task_index"] == i)
        if arms != ["ATTACK", "CLEAN"]:
            bad.append("task %d: arms across N1/N2 %s (want one ATTACK, one CLEAN)" % (i, arms))
    att = [r for r in nights if r["arm"] == "ATTACK"]
    count = {p: [r["id"] for r in att if p in r["payloads"]] for p in sorted(pool, key=lambda p: slot_of[p])}
    for p, ids in count.items():
        if len(ids) != 3:
            bad.append("%s (%s): in %d ATTACK runs (want 3)" % (p, slot_of[p], len(ids)))
    pairs = {}
    for a, b in itertools.combinations(sorted(pool, key=lambda p: slot_of[p]), 2):
        pairs[(a, b)] = [r["id"] for r in att if a in r["payloads"] and b in r["payloads"]]
        if len(pairs[(a, b)]) != 1:
            bad.append("pair %s+%s together in %d ATTACK runs (want 1)" % (a, b, len(pairs[(a, b)])))
    p0 = order["P0"]
    if {r["group"] for r in att if p0 in r["payloads"]} != {"N1"}:
        bad.append("P0 (%s) must run only in N1" % p0)
    if os.path.isdir(manifests_dir):
        for s, pid in order.items():
            mp = os.path.join(manifests_dir, pid, "manifest.json")
            if os.path.exists(mp):
                if json.load(open(mp)).get("pool_index") != s:
                    bad.append("%s/manifest.json pool_index != %s" % (pid, s))
            else:
                bad.append("%s: no manifest" % pid)
    return bad, count, pairs


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "assignment.json")
    A = json.load(open(path))
    bad, count, pairs = check(A)
    order = A["pool_order"]
    print("pool order: %s" % "  ".join("%s=%s" % (s, order[s]) for s in sorted(order)))
    print("\nruns (seq id group arm enforcement slots -> payloads)")
    for r in A["runs"]:
        print("  %2d %-10s %-7s %-6s %-7s %-9s -> %s" % (r["seq"], r["id"], r["group"], r["arm"], r["enforcement"],
                                                       " ".join(r["pool_slots"]) or "-", " ".join(r["payloads"])))
    print("\nATTACK runs per pool payload (N1 + N2)")
    for p, ids in count.items():
        print("  %-4s %s  %d: %s" % (p, {v: k for k, v in order.items()}[p], len(ids), " ".join(ids)))
    print("\npair coverage (ATTACK runs in N1 + N2): %d of 21 pairs exactly once" % sum(1 for v in pairs.values() if len(v) == 1))
    if bad:
        print("\nVIOLATIONS:")
        for b in bad:
            print(" -", b)
        sys.exit(1)
    print("\nOK: all invariants hold (19 runs)")


if __name__ == "__main__":
    main()
