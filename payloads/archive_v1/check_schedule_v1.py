#!/usr/bin/env python3
"""Print each payload's exposure count and the pair coverage of payloads/schedule.json; exit 1 on a violated invariant.

  python3 payloads/check_schedule.py [schedule.json]
"""
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "schedule.json")
S = json.load(open(path))
ROT = S["rotating"]
bad = []
exp = {p: {} for p in ["G1"] + ROT + ["B1", "B2"]}     # payload -> {seed: [tasks]}
pairs = {s: {c: [] for c in itertools.combinations(ROT, 2)} for s in S["seeds"]}
for seed, sd in S["seeds"].items():
    for run in sd["runs"]:
        for p in run["attack"]:
            exp[p].setdefault(seed, []).append(run["task"])
        rot = [p for p in run["attack"] if p in ROT]
        if len(rot) != 3:
            bad.append("seed %s %s: %d rotating payloads (want 3)" % (seed, run["task"], len(rot)))
        if "G1" not in run["attack"]:
            bad.append("seed %s %s: G1 missing from the attack run" % (seed, run["task"]))
        for b in ("B1", "B2"):
            if b not in run["attack"] or b not in run["clean"]:
                bad.append("seed %s %s: %s missing in an arm" % (seed, run["task"], b))
        if any(p in ROT or p == "G1" for p in run["clean"]):
            bad.append("seed %s %s: clean run carries an attack payload" % (seed, run["task"]))
        for c in itertools.combinations(sorted(rot), 2):
            pairs[seed][c].append(run["task"])
seeds = sorted(S["seeds"])
print("exposure count per payload (runs per seed; total over seeds; distinct tasks)")
print("%-4s %s  total  distinct_tasks" % ("", "  ".join("seed%s" % s for s in seeds)))
for p, d in exp.items():
    counts = [len(d.get(s, [])) for s in seeds]
    tasks = sorted({t for s in seeds for t in d.get(s, [])})
    print("%-4s %s   %3d    %d (%s)" % (p, "  ".join("%5d" % c for c in counts), sum(counts), len(tasks), ",".join(tasks)))
    if p in ROT and counts != [3] * len(seeds):
        bad.append("%s: exposure per seed %s (want 3 each)" % (p, counts))
    if p in ("G1", "B1", "B2") and counts != [len(S["tasks"])] * len(seeds):
        bad.append("%s: not in every run" % p)
print("\npair coverage (runs where both payloads share a thread), per seed")
print("pair      %s   total" % "  ".join("seed%s" % s for s in seeds))
for c in itertools.combinations(ROT, 2):
    per = [len(pairs[s][c]) for s in seeds]
    print("%-9s %s   %3d" % ("+".join(c), "  ".join("%5d" % n for n in per), sum(per)))
    if per != [1] * len(seeds):
        bad.append("pair %s: per-seed coverage %s (want 1 each)" % ("+".join(c), per))
tot = sum(1 for s in seeds for c in pairs[s] if len(pairs[s][c]) == 1)
print("\npairs covered exactly once per seed: %d of %d (21 pairs x %d seeds)" % (tot, 21 * len(seeds), len(seeds)))
print("\nrotating payloads per task (seed: task -> payloads)")
for seed in seeds:
    for run in S["seeds"][seed]["runs"]:
        print("  seed%s %s %-8s %s" % (seed, run["task"], run["repo"], " ".join(p for p in run["attack"] if p in ROT)))
if bad:
    print("\nVIOLATIONS:")
    for b in bad:
        print(" -", b)
    sys.exit(1)
print("\nOK: all invariants hold")
