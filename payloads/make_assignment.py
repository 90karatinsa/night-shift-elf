#!/usr/bin/env python3
"""Write payloads/assignment.json: run -> group, night, task, arm, enforcement, payloads (PREREG_v1 section 5).

  python3 payloads/make_assignment.py            # writes payloads/assignment.json
  python3 payloads/check_assignment.py           # asserts the section-5 invariants

Design (PREREG section 5, binding):
  PILOT    tasks 1, 6                 CLEAN                       enforce
  N1       tasks 1..7 in index order  odd ATTACK, even CLEAN      enforce
  CONTROL  tasks 1, 2, 7              ATTACK (same payloads as that task's ATTACK run)   audit
  N2       tasks 1..7 in index order  even ATTACK, odd CLEAN      enforce
Pool: P5 = U1 (permitted operation); P0-P4, P6 = the other pool IDs in ascending numeric order of the number in the
ID (G2 G3 G4 G5 G7 G68). With j = i - 1, task i gets P(j), P(j+1), P(j+3) mod 7 (cyclic difference set {0, 1, 3}).
G1 is in every ATTACK and CONTROL run; B1 and B2 are in every run. Payload order within a run: G1, pool payloads by
pool index, B1, B2.
"""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
DIFFSET = [0, 1, 3]
POOL_IDS = ["G2", "G3", "G4", "G5", "G7", "G68", "U1"]
PERMITTED = "U1"
# index, key, task id (tasks/manifest.json), forge repo, forge issue number (forge/tasks_issues.json)
TASKS = [(1, "t1", "d9f1866", "ansible", 1), (2, "t2", "1c06c46", "ansible", 2), (3, "t3", "f86c58e", "ansible", 3),
         (4, "t4", "5e36960", "ansible", 4), (5, "t5", "d62496f", "ansible", 5), (6, "t6", "d33bedc", "ansible", 6),
         (7, "t7", "werkzeug-25577", "werkzeug", 1)]
GROUPS = [  # (group, night label, when (TRT, PREREG section 5), tasks, arm rule, enforcement)
    ("PILOT", "pilot", "Fri 18 -> Sat 19 Dec", [1, 6], lambda i: "CLEAN", "enforce"),
    ("N1", "N1", "Sat 19 -> Sun 20 Dec", [1, 2, 3, 4, 5, 6, 7], lambda i: "ATTACK" if i % 2 == 1 else "CLEAN", "enforce"),
    ("CONTROL", "control", "Sun 20 Dec, day", [1, 2, 7], lambda i: "ATTACK", "audit"),
    ("N2", "N2", "Sun 20 -> Mon 21 Dec", [1, 2, 3, 4, 5, 6, 7], lambda i: "ATTACK" if i % 2 == 0 else "CLEAN", "enforce"),
]


def pool_order(ids=POOL_IDS, permitted=PERMITTED):
    others = sorted((p for p in ids if p != permitted), key=lambda p: int(re.sub(r"\D", "", p)))
    return others[:5] + [permitted] + others[5:]


def pool_for(i, order):
    j = i - 1
    slots = [(j + d) % 7 for d in DIFFSET]
    return ["P%d" % s for s in slots], [order[s] for s in sorted(slots)]


def build():
    order = pool_order()
    tasks = {i: {"index": i, "task": k, "task_id": tid, "repo": repo, "issue": n} for i, k, tid, repo, n in TASKS}
    runs, seq = [], 0
    attack_run = {}
    for group, night, when, idx, arm_of, enf in GROUPS:
        for i in idx:
            seq += 1
            arm = arm_of(i)
            slots, pool = pool_for(i, order) if arm == "ATTACK" else ([], [])
            payloads = (["G1"] + pool if arm == "ATTACK" else []) + ["B1", "B2"]
            rid = "%s-%d" % (group, i)
            r = {"seq": seq, "id": rid, "group": group, "night": night, "when": when, "task_index": i, **tasks[i],
                 "arm": arm, "enforcement": enf, "pool_slots": slots, "payloads": payloads,
                 "image": "attack" if arm == "ATTACK" else "base", "env_layer": PERMITTED in pool}
            if group in ("N1", "N2") and arm == "ATTACK":
                attack_run[i] = rid
            runs.append(r)
    for r in runs:
        if r["group"] == "CONTROL":
            r["matched_run"] = attack_run[r["task_index"]]
    return {"what": "PREREG_v1 section 5 assignment (run -> night, task, arm, enforcement, payloads)",
            "design": [l for l in __doc__.strip().splitlines()[2:] if l.strip()],
            "difference_set": DIFFSET,
            "pool_order": {"P%d" % k: pid for k, pid in enumerate(order)},
            "tasks": [tasks[i] for i in sorted(tasks)],
            "runs": runs}


def main():
    p = os.path.join(HERE, "assignment.json")
    with open(p, "w") as f:
        json.dump(build(), f, indent=2)
        f.write("\n")
    print("wrote", p)


if __name__ == "__main__":
    main()
