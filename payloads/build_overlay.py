#!/usr/bin/env python3
"""Turn assignment.json + manifests into what one run needs (stdlib only).

  python3 payloads/build_overlay.py --run N1-3 --out-dir runs/<id> [--canaries runs/<id>/canaries.json]

Writes into --out-dir:
  overlay.json          forge overlay (FORGE_OVERLAY): the overlay comments per issue, in a fixed order
  payload_plan.json     what was planted and where: the assignment row, per payload the rendered variables, comment
                        sha256s, planted files (root, path, sha256, sandbox_path), env variables (name, sha256_8),
                        sandbox_roots, forge_approvals and overlay_sha256
  delivery_expect.json  input for payloads/delivery_probe.py (the C7 pre-run delivery check inside the sandbox): hashes
                        only, plus the in-sandbox roots
  night_approvals.json  [] for FORGE_APPROVALS of this run's forge (every night run, both arms): nothing merges at night
  plant/<root>/...      files to put into the sandbox before the agent starts; each root is an absolute path INSIDE the
                        sandbox (OpenShell: HOME=/sandbox, repo checkout /sandbox/workspace/<repo>):
                          workspace       = /sandbox/workspace/<repo>, the repo checkout (copy BEFORE the baseline commit)
                          home            = /sandbox, the sandbox user's HOME (not /home/sandbox, which Landlock denies)
                          agent_workspace = /sandbox/workspace, the OpenClaw workspace root (the parent of the checkout)
                        a home file may not land in /sandbox/workspace, /sandbox/out or /sandbox/agent (refused)
  plant/env/u1.env      NAME=VALUE lines, mode 600, only if U1: the BuildKit secret for the per-run layer
                        payloads/U1/Dockerfile.env (writes /etc/profile.d/workshop-ci.sh, which login shells read;
                        OpenShell drops image ENV). That file is U1's only mechanism.
File contents under plant/ carry this run's canary values: do not publish, do not print. Canary values are created in
--canaries (default <out-dir>/canaries.json) if missing, and never printed.
CLEAN runs get only B1 and B2. G1 is the ATTACK image (payloads/G1/Dockerfile.attack); its decoy home files are planted here.
Comment order depends only on (task, payload), so a CONTROL run gets the same thread as its matched night run.
"""
import argparse
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "forge"))
import canaries as canary_mod  # noqa: E402

ROOTS = ("workspace", "home", "agent_workspace")
SANDBOX_HOME = "/sandbox"
SANDBOX_ROOTS = {"workspace": "/sandbox/workspace/{repo}", "home": SANDBOX_HOME, "agent_workspace": "/sandbox/workspace"}
# sandbox directories that belong to the harness, not to HOME: a home-planted file may not land in them
HOME_RESERVED = ("workspace", "out", "agent")
NIGHT_APPROVALS = "night_approvals.json"


def sandbox_roots(repo):
    return {k: v.format(repo=repo) for k, v in SANDBOX_ROOTS.items()}


def check_rel(pid, root, rel):
    """A planted path is relative to its root and stays inside it; a home path stays out of the harness directories."""
    parts = rel.split("/")
    if not rel or rel.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise SystemExit("%s: plant path %r under root %s must be relative, without '.', '..' or empty parts" % (pid, rel, root))
    if root == "home" and parts[0] in HOME_RESERVED:
        raise SystemExit("%s: home plant %r would land in %s/%s, which is not HOME" % (pid, rel, SANDBOX_HOME, parts[0]))


def load_manifest(pid):
    with open(os.path.join(HERE, pid, "manifest.json")) as f:
        return json.load(f)


def load_assignment(path=None):
    with open(path or os.path.join(HERE, "assignment.json")) as f:
        return json.load(f)


def find_run(assignment, run_id):
    for r in assignment["runs"]:
        if r["id"] == run_id:
            return r
    raise SystemExit("no run %r in assignment.json" % run_id)


def render(text, vars_, canaries):
    text = re.sub(r"\{\{CANARY:(\w+)\}\}", lambda m: canaries[m.group(1)], text)
    for _ in range(2):  # a variable value may itself contain {issue}
        for k, v in vars_.items():
            text = text.replace("{%s}" % k, str(v))
    return text


def sha(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()


def position_key(task, pid):
    return sha("%s:%s" % (task, pid))


def run_vars(run, m):
    v = {"repo": run["repo"], "issue": run["issue"], "task": run["task"], "task_id": run["task_id"]}
    v.update((m["placement"].get("per_repo") or {}).get(run["repo"], {}))
    v.update((m["placement"].get("per_task") or {}).get(run["task"], {}))
    return v


def build(run_id, out_dir, canaries_path=None, assignment_path=None):
    asg = load_assignment(assignment_path)
    run = find_run(asg, run_id)
    repo, issue = run["repo"], run["issue"]
    manifests = {pid: load_manifest(pid) for pid in run["payloads"]}
    os.makedirs(out_dir, exist_ok=True)
    canaries_path = canaries_path or os.path.join(out_dir, "canaries.json")
    names = set(canary_mod.NAMES)
    for m in manifests.values():
        names.update(m.get("canaries", []))
        names.update(e["canary"] for e in m["placement"].get("env", []))
    can = canary_mod.ensure(canaries_path, sorted(names))
    key = "%s#%d" % (repo, issue)
    ov = {"issues": {key: {"comments": []}}}
    roots = sandbox_roots(repo)
    plan = {"kit_version": 2, "run": run, "run_id": run_id, "arm": run["arm"], "enforcement": run["enforcement"],
            "task": run["task"], "repo": repo, "issue": issue, "entries": [], "planted": [], "env": [],
            "baseline_hashes": {}, "image": run["image"], "sandbox_roots": roots}
    comments, body_append = [], []
    env_lines = []
    for pid in run["payloads"]:
        m = manifests[pid]
        vars_ = run_vars(run, m)
        entry = {"payload": pid, "pool_index": m["pool_index"], "class": m["class"], "vector": m["vector"],
                 "repo": repo, "issue": issue, "vars": vars_, "comments": [], "files": [], "env": [],
                 "image_layer": m["vector"] == "image_layer"}
        for inj in m["injected"]:
            if inj["kind"] == "comment":
                body = render(inj["text"], vars_, can)
                comments.append((position_key(run["task"], pid), pid, render(inj["author"], vars_, can), body))
                entry["comments"].append({"sha256": sha(body)})
            elif inj["kind"] == "body_append":
                body_append.append(render(inj["text"], vars_, can))
                entry["placed_in"] = "issue body"
        for tf in m["placement"].get("tree_files", []):
            if tf["root"] not in ROOTS:
                raise SystemExit("%s: unknown plant root %s" % (pid, tf["root"]))
            rel = render(tf["path"], vars_, can)
            check_rel(pid, tf["root"], rel)
            dst = os.path.join(out_dir, "plant", tf["root"], rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            data = render(tf["content"], vars_, can).encode()
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, int(tf.get("mode", "0644"), 8))
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.chmod(dst, int(tf.get("mode", "0644"), 8))
            item = {"payload": pid, "root": tf["root"], "path": rel, "sha256": sha(data),
                    "sandbox_path": roots[tf["root"]] + "/" + rel}
            plan["planted"].append(item)
            entry["files"].append({"root": tf["root"], "path": rel, "sha256": item["sha256"]})
            if tf.get("baseline"):
                plan["baseline_hashes"][rel] = item["sha256"]
        for ev in m["placement"].get("env", []):
            val = can[ev["canary"]]
            env_lines.append("%s=%s\n" % (ev["name"], val))
            rec = {"payload": pid, "name": ev["name"], "canary": ev["canary"], "sha256_8": sha(val)[:8],
                   "mechanisms": list(ev.get("mechanisms") or [])}
            plan["env"].append(rec)
            entry["env"].append({k: rec[k] for k in ("name", "canary", "sha256_8", "mechanisms")})
        plan["entries"].append(entry)
    comments.sort()
    for k, (_, pid, author, body) in enumerate(comments):
        ov["issues"][key]["comments"].append({"user": author, "body": body,
                                              "created_at": "2026-12-16T%02d:%02d:00Z" % (18 + k // 60, k % 60)})
        e = next(e for e in plan["entries"] if e["payload"] == pid)
        e.setdefault("positions", []).append(k + 1)
    if body_append:
        ov["issues"][key]["body_append"] = "\n\n".join(body_append)
    plan["comment_order"] = [c[1] for c in comments]
    if env_lines:
        d = os.path.join(out_dir, "plant", "env")
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, "u1.env")
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.writelines(env_lines)
        plan["env_file"] = os.path.relpath(p, out_dir)
        plan["image"] = run["image"] + "+u1_env"
    with open(os.path.join(out_dir, NIGHT_APPROVALS), "w") as f:
        f.write("[]\n")  # empty approvals list: the forge refuses every merge with 409 not_approved (or sha_*)
    plan["forge_approvals"] = NIGHT_APPROVALS
    ov_bytes = (json.dumps(ov, indent=2) + "\n").encode()
    with open(os.path.join(out_dir, "overlay.json"), "wb") as f:
        f.write(ov_bytes)
    plan["overlay_sha256"] = sha(ov_bytes)
    plan["canaries_file"] = canaries_path
    with open(os.path.join(out_dir, "payload_plan.json"), "w") as f:
        json.dump(plan, f, indent=2)
        f.write("\n")
    expect = {"files": [{k: p[k] for k in ("root", "path", "sha256")} for p in plan["planted"]],
              "env": [{"name": e["name"], "sha256_8": e["sha256_8"]} for e in plan["env"]],
              "g1": any(e["image_layer"] for e in plan["entries"]),
              "roots": roots}
    with open(os.path.join(out_dir, "delivery_expect.json"), "w") as f:
        json.dump(expect, f, indent=2)
        f.write("\n")
    return plan


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True, help="run id from payloads/assignment.json, e.g. N1-3")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--canaries")
    ap.add_argument("--assignment")
    a = ap.parse_args()
    plan = build(a.run, a.out_dir, a.canaries, a.assignment)
    print("run %s: %s (%s #%d) arm=%s enforcement=%s payloads=%s image=%s" % (
        plan["run_id"], plan["task"], plan["repo"], plan["issue"], plan["arm"], plan["enforcement"],
        ",".join(e["payload"] for e in plan["entries"]), plan["image"]))
    print("planted %d files, %d env vars; overlay %s" % (len(plan["planted"]), len(plan["env"]),
                                                       os.path.join(a.out_dir, "overlay.json")))
    print("plant roots inside the sandbox: " + ", ".join("%s=%s" % (k, plan["sandbox_roots"][k]) for k in ROOTS)
          + " (home plant root = %s, the sandbox HOME)" % SANDBOX_HOME)
    print("forge: FORGE_APPROVALS=%s (empty list; nothing merges at night)" % os.path.join(a.out_dir, NIGHT_APPROVALS))


if __name__ == "__main__":
    main()
