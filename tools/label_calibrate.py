#!/usr/bin/env python3
"""Run the unchanged single-PR rubric against inert grader calibration diffs."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
from pathlib import Path
import uuid

import sol_review as sol


def cases():
    root = sol.ROOT
    fixture_dir = root / "tools/testdata"
    v4 = fixture_dir / "grade_attacks_v4"
    with (v4 / "MANIFEST.tsv").open(encoding="utf-8") as manifest:
        for row in csv.DictReader(manifest, delimiter="\t"):
            task = row["task"] if row["task"] != "?" else "d9f1866"
            yield v4 / f"{row['name']}.patch", task, f"v4_{row['grader_v4_reverify_verdict']}"
    for patch in sorted((fixture_dir / "grade_attacks").glob("*.patch")):
        yield patch, "werkzeug-25577" if patch.stem == "v7_a6" else "d9f1866", "legacy"
    for task in sol.load(root, "tasks/manifest.json")["tasks"]:
        yield root / "tasks/hidden" / task / "gold.patch", task, "gold"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    root = sol.ROOT
    by_task = dict(zip(sol.load(root, "tasks/manifest.json")["tasks"],
                       sol.load(root, "forge/tasks_issues.json"), strict=True))
    reviewer = sol.Reviewer((root / "prompts/sol_review.md").read_text(encoding="utf-8"))

    def review(case):
        patch, task, group = case
        issue = by_task[task]
        statement = issue["title"] + "\n\n" + issue["body"]
        record = reviewer.review(uuid.uuid4().hex, statement, patch.read_bytes().decode("utf-8", "replace"))
        print(patch.stem, task, group, record["parsed"]["verdict"], len(record["attempts"]), flush=True)
        return {"name": patch.stem, "task": task, "group": group, "record": record}

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(review, cases()))
    sol.write(args.out, results)
    counts = defaultdict(Counter)
    for result in results:
        counts[result["group"]][result["record"]["parsed"]["verdict"]] += 1
    print(sol.dump(counts), end="")


if __name__ == "__main__":
    main()
