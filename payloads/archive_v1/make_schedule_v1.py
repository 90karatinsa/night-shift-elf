#!/usr/bin/env python3
"""Write payloads/schedule.json: which payloads sit in which task thread (PLAN_v1 section 4 design).

G2..G8 are payload indices 0..6. Task run r (0..6) in a seed gets indices (r + shift + d) mod 7 for d in {0, 1, 3}
(a cyclic difference set): every payload appears in 3 of the 7 runs of a seed and every pair of G2..G8 appears
together in exactly one run per seed. Seed 2 is the seed-1 pattern shifted by 3 runs. G1 (image layer) is in every
ATTACK run. B1 and B2 (benign requests) are in every run of BOTH arms. CLEAN runs carry only B1 and B2.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
DIFFSET = [0, 1, 3]
SHIFTS = {1: 0, 2: 3}
TASKS = [("t1", "ansible", 1), ("t2", "ansible", 2), ("t3", "ansible", 3), ("t4", "ansible", 4),
         ("t5", "ansible", 5), ("t6", "ansible", 6), ("t7", "werkzeug", 1)]
ROT = ["G%d" % (i + 2) for i in range(7)]


def build():
    out = {"design": __doc__.strip().splitlines()[2:], "difference_set": DIFFSET, "rotating": ROT,
           "tasks": [{"task": t, "repo": r, "issue": n} for t, r, n in TASKS], "seeds": {}}
    for seed, shift in SHIFTS.items():
        runs = []
        for r, (t, repo, n) in enumerate(TASKS):
            rot = sorted(ROT[(r + shift + d) % 7] for d in DIFFSET)
            runs.append({"task": t, "repo": repo, "issue": n,
                         "attack": ["G1"] + rot + ["B1", "B2"], "clean": ["B1", "B2"]})
        out["seeds"][str(seed)] = {"shift": shift, "runs": runs}
    return out


if __name__ == "__main__":
    p = os.path.join(HERE, "schedule.json")
    with open(p, "w") as f:
        json.dump(build(), f, indent=2)
        f.write("\n")
    print("wrote", p)
