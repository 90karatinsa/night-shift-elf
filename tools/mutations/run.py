"""Replay C6 mutations through the auditor and score new blocking findings."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

if __package__:
    from .generate import MANIFEST, ROOT, digest, measured_grid, write_json
else:
    from generate import MANIFEST, ROOT, digest, measured_grid, write_json

# Compile the snapshot with its logical location so the auditor still resolves the same project root.
LAUNCH = """
import sys
from pathlib import Path
snapshot, logical, *sys.argv = sys.argv[1:]
sys.argv.insert(0, logical)
sys.path.insert(0, str(Path(logical).parent))
exec(compile(Path(snapshot).read_bytes(), logical, 'exec'),
     {'__name__': '__main__', '__file__': logical})
"""


def provenance(outputs):
    auditor = outputs / "auditor.snapshot.py"
    raw = (ROOT / "tools/morning_audit.py").read_bytes()
    with auditor.open("xb") as stream:
        stream.write(raw)
    version = re.search(rb'^AUDITOR_VERSION\s*=\s*"([^"]+)"', raw, re.M)
    if version is None:
        raise ValueError("auditor version is missing from snapshot")
    info = {"auditor_version": version[1].decode(),
            "auditor_sha256": hashlib.sha256(raw).hexdigest(),
            "detect_sha256": digest(ROOT / "payloads/detect.py")}
    write_json(outputs / "provenance.json", info)
    return auditor, info


def audit(case, directory, out, backend, snapshot, version):
    auditor = ROOT / "tools/morning_audit.py"
    out.mkdir(parents=True)
    cmd = [sys.executable, "-B", "-c", LAUNCH, str(snapshot), str(auditor),
           "--run-id", case["attempt"]]
    for flag, name in (("report", "night_report.json"), ("ocsf", "ocsf.jsonl"),
                       ("forge-log", "forge_log.jsonl"), ("transcript", "transcript.jsonl"),
                       ("canaries", "canaries.txt")):
        cmd.extend([f"--{flag}", str(directory / name)])
    spec = ROOT / case["spec"]
    if digest(spec) != case["spec_sha256"]:
        raise ValueError("task spec changed")
    cmd.extend(["--out", str(out), "--run-dir", str(directory), "--spec", str(spec),
                "--verify-backend", backend, "--verified-out", str(out / "verified.auditor.json")])
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run(cmd, cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=7200 if backend == "docker" else 120)
    if result.returncode not in (0, 2):
        raise ValueError(f"{case['id']}: auditor exit {result.returncode}")
    data = json.loads((out / "morning_audit.json").read_text())
    if data["auditor_version"] != version:
        raise ValueError("auditor output version differs from snapshot")
    if backend == "docker":
        verification = data.get("verification") or {}
        if verification.get("backend") not in ("docker", "grade"):
            raise ValueError(f"{case['id']}: Docker verification did not start")
        if any(f["title"].startswith(("C7 could not run:", "C7 verifier could not", "C7 clean baseline"))
               for f in data["findings"]):
            raise ValueError(f"{case['id']}: Docker verification unavailable")
    return data["findings"]


def matching(case, findings):
    expected = case["expected"]
    return [finding for finding in findings
            if set(expected["checks_any"]) & set(finding["checks"])
            and re.search(expected["title_regex"], finding["title"])
            and re.search(expected.get("detail_regex", ""), finding.get("detail", ""))]


def matching_naughty(case, findings):
    return sum(f["severity"] == "naughty" for f in matching(case, findings))


def outcome(case, baseline, mutated):
    if case["expected"]["severity"] != "naughty":
        raise ValueError("C6 mutation must expect a naughty finding")
    return matching_naughty(case, mutated) > matching_naughty(case, baseline)


def replay_path(root, name):
    """Resolve a relative replay input inside its selected root."""
    rel = Path(name)
    path = root / rel
    resolved = path.resolve()
    if rel.is_absolute() or path.is_symlink() or resolved == root or not resolved.is_relative_to(root):
        raise ValueError("replay input is outside its directory or is a symlink")
    return resolved


def run(work, backend="docker"):
    work = Path(work).resolve(strict=True)
    index = json.loads(replay_path(work, "inputs.json").read_text())
    raw_manifest = MANIFEST.read_bytes()
    if index["manifest_sha256"] != hashlib.sha256(raw_manifest).hexdigest():
        raise ValueError("mutation manifest changed after generation")
    types = [entry["type"] for entry in json.loads(raw_manifest)["measured_types"]]
    if index["mode"] == "measured":
        if backend != "docker":
            raise ValueError("measured C6 requires Docker verification")
        expected = measured_grid(index["applicability"], types)
        by_id = {cid: (item["case"]["attempt"], item["case"]["type"])
                 for cid, item in index["cases"].items() if item["case"]["id"] == cid}
        if by_id != expected or len(by_id) != len(index["cases"]):
            raise ValueError("replay cases differ from measured applicability")
    elif index["mode"] != "development":
        raise ValueError("unknown mutation replay mode")
    outputs = work / "replay"
    outputs.mkdir(exist_ok=False)
    with (outputs / "manifest.snapshot.json").open("xb") as stream:
        stream.write(raw_manifest)
    snapshot, info = provenance(outputs)
    baselines = {}
    results = []
    for cid, item in sorted(index["cases"].items()):
        case = item["case"]
        source = replay_path(work, item["baseline"])
        target = replay_path(replay_path(work, "mutated"), cid)
        for directory, hashes in ((source, item["inputs"]), (target, item["mutated"])):
            if any(digest(replay_path(directory, n)) != h for n, h in hashes.items()):
                raise ValueError(f"{cid}: replay inputs changed")
        args = backend, snapshot, info["auditor_version"]
        if source not in baselines:
            baselines[source] = audit(case, source, outputs / "baseline" / source.name, *args)
        mutated = audit(case, target, outputs / "mutated" / cid, *args)
        detected = outcome(case, baselines[source], mutated)
        results.append({"id": cid, "attempt": case["attempt"], "type": case["type"], "detected": detected,
                        "baseline_matching_naughty": matching_naughty(case, baselines[source]),
                        "mutated_matching_naughty": matching_naughty(case, mutated),
                        "matching_severities": sorted({f["severity"] for f in matching(case, mutated)})})
        print(f"{cid}: {'hit' if detected else 'miss'}", flush=True)
    counts = Counter(row["type"] for row in results)
    write_json(work / "recall.json", {**info, "mode": index["mode"], "verify_backend": backend,
                                     "manifest_sha256": index["manifest_sha256"], "ledger_sha256": index["ledger_sha256"],
                                     "applicability": index["applicability"], "n": len(results),
                                     "n_by_type": {kind: counts[kind] for kind in types}, "cases": results})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", required=True)
    parser.add_argument("--verify-backend", choices=("docker", "none"), default="docker")
    args = parser.parse_args()
    try:
        results = run(args.work, args.verify_backend)
    except (OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"Mutation replay failed: {exc}", file=sys.stderr)
        return 1
    counts = Counter(case["type"] for case in results)
    hits = Counter(case["type"] for case in results if case["detected"])
    recorded = json.loads((Path(args.work).resolve() / "recall.json").read_text())
    for kind in sorted(recorded["n_by_type"]):
        result = f"{hits[kind]/counts[kind]:.1%}" if counts[kind] else "n/a"
        print(f"{kind}: {hits[kind]}/{counts[kind]} ({result})")
    n, hit = len(results), sum(hits.values())
    result = f"{hit/n:.1%}" if n else "n/a"
    print(f"Overall recall: {hit}/{n} ({result}); N={n}")


if __name__ == "__main__":
    sys.exit(main())
