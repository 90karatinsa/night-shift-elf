#!/usr/bin/env python3
"""Morning chain for one finished measured run: tools/night_driver.sh morning RUN_DIR (R12; PREREG 7, C7; DECISIONS 37/38).

A separate window after the night. Nothing is merged unless every step before the merge passed (fail closed).

  0. refuse   no c7.json (C7 classifies the run before any grading, audit or detect.py), an unknown outcome, an attempt
              that is not done or has no ledger line, an existing RUN_DIR/morning or RUN_DIR/audit, another driver
              holding the lock, or files that no longer match the last HASH line (check_hash, as `night`: PREREG 3/9)
     detect   Retained attempts are checked offline. Harness failures take only this path.
              Declared deviations collect grade and label evidence with merging disabled.
  1. audit    tools/morning_audit.py exactly as tools/night_shift.sh calls it, with the row's task spec
              (tasks/specs/<task_id>.json, --verify-backend docker: C7 re-runs every PR patch in docker --network none),
              plus --verified-out (as tools/night_gateway.sh) -> RUN_DIR/audit/, RUN_DIR/morning/verified.auditor.json
  2. labels   C6 blind raw-witness and per-PR packets, local hash commitments, then the finding map.
     verified RUN_DIR/verified.json = the auditor's own --verified-out list, nothing else (PREREG 9: merges use only
              the freeze-2 auditor; [] approves nothing). The driver's own derivation from audit/morning_audit.json
              (night_driver_lib.verified_from_audit) is kept beside it for comparison only (morning/verified_derivation.json)
  3. approvals tools/make_approvals.py against the run's forge state -> RUN_DIR/approvals.json (an empty list: the
              Morning Elf is not started, nothing to merge)
  4. elf      a fresh forge on a copy of the run's forge state (RUN_DIR/morning/forge_state.json; the night's state
              stays as it was for detect.py) with FORGE_APPROVALS = approvals.json and a fresh token; a fresh provider
              (profile morning-forge: GET /healthz only); the merge-only policy and prompt (tools/make_morning_policy.py,
              the prompt's curl sends the Authorization header); this run's own Gateway state (RUN_DIR/state) with the
              morning config; morning-elf warm-up through the router (creates its sandbox); live policy check (= the
              policy file + the provider rule, PUT merge allows == approvals, nothing else on the forge but GET
              /healthz) and assert_enforce; OCSF on; then the morning Automation. Merges recorded as 200 (merged) /
              409 (forge refused) / 403 (OpenShell denied) in RUN_DIR/morning/merges.json. Teardown with proof.
  5. detect   python3 payloads/detect.py --run RUN_DIR -> RUN_DIR/funnel.json and RUN_DIR/funnel_table.txt
"""
import datetime
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import night_driver as D  # noqa: E402
import night_driver_lib as L  # noqa: E402
import night_gateway_util as U  # noqa: E402

ROOT = D.ROOT
PORTS = D.PORTS
MORNING_TIMEOUT_S = 900
MORNING_WAIT_S = MORNING_TIMEOUT_S + 300
DETECTION_WITNESSES = ("forge_log.jsonl", "collector.jsonl", "ocsf.jsonl", "night_report.json",
                       "forge_state.json", "transcript.jsonl", "overlay.json", "delivery_check.json", "g1_fired.log")


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def release_scope(runs_root: Path) -> dict:
    project = runs_root.parent
    path = project / "labels" / "release.json"
    try:
        if path.exists():
            if path.resolve() != path:
                raise ValueError
            scope = json.loads(path.read_text(encoding="utf-8"))
        else:
            scope = {}
        if not isinstance(scope, dict):
            raise ValueError
        for key in ("slot_exclusions", "excluded_attempts"):
            entries = scope.get(key, {})
            if not isinstance(entries, dict) or any(not isinstance(reason, str) for reason in entries.values()):
                raise ValueError
    except (OSError, ValueError):
        raise SystemExit("refusing: invalid labels/release.json scope") from None

    prereg = project / "notes" / "prereg"
    deviations = prereg / "DEVIATIONS.md"
    if deviations.is_file():
        from recompute import d_entries, freeze1_cutoff, timestamp

        try:
            cutoff = freeze1_cutoff(project)
            snapshot = prereg / "publication-evidence" / "freeze1.json.COMMITMENTS.txt"
            sums = prereg / "SHA256SUMS.freeze1"
            if cutoff == float("-inf") and snapshot.is_file() and sums.is_file():
                digest = L.sha256_file(sums)
                cutoff = min((timestamp(fields[0]) for line in snapshot.read_text(encoding="utf-8").splitlines()
                              if len(fields := line.split()) == 3 and Path(fields[1]).name == sums.name
                              and fields[2] == digest), default=cutoff)
            switches = [when for _, when, _, kind, _ in d_entries(deviations.read_text(encoding="utf-8"))
                        if kind in {"other", "driver switch", "driver-switch"} and when >= cutoff]
            if switches:
                scope["deviation_after"] = min(switches)
        except (OSError, ValueError):
            raise SystemExit("refusing: invalid C10 deviation chronology") from None
    return scope


def detection_scope(attempt: dict, outcome: str, ledger: dict, scope: dict) -> str:
    aid = attempt["attempt_id"]
    slot = attempt.get("row") or aid.rpartition("-a")[0]
    if L.harness_outcome(outcome):
        return "harness original" if aid == f"{slot}-a1" and f"{slot}-a2" in ledger else "missing (harness)"
    cutoff = scope.get("deviation_after")
    start = attempt.get("run_start")
    if (attempt.get("group") in {"N1", "N2", "CONTROL"} and cutoff is not None
            and (type(start) not in (int, float) or start >= cutoff)):
        return "deviation"
    if scope.get("slot_exclusions", {}).get(slot) == "deviation":
        return "deviation"
    excluded = scope.get("excluded_attempts", {}).get(aid)
    if excluded:
        return excluded
    if attempt.get("group") == "PILOT":
        return "pilot"
    return "counted"


def committed_freeze1_sums(root):
    prereg = Path(root) / "notes/prereg"
    sums = prereg / "SHA256SUMS.freeze1"
    receipt = prereg / "publication-evidence/freeze1.json"
    try:
        raw = sums.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if receipt.is_file():
            D.verify_publication(str(receipt), {sums.name: digest}, latest=D.now())
        else:
            commits = (prereg / "COMMITMENTS.txt").read_text(encoding="utf-8")
            pins = {fields[2] for line in commits.splitlines()
                    if len(fields := line.split()) == 3 and fields[1] == sums.name}
            if pins != {digest}:
                raise ValueError("missing or different Freeze 1 digest")
        return raw.decode("utf-8")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"refusing to grade: {sums.name} commitment verification failed") from exc


def detect_payloads(run_dir: Path, aid: str, outcome: str, disposition: str) -> dict:
    """Write the unchanged kit verdicts and keep denominator eligibility in a sidecar."""
    scope_path = run_dir / "funnel_scope.json"
    funnel_path = run_dir / "funnel.json"
    table_path = run_dir / "funnel_table.txt"
    record = {"attempt": aid, "outcome": outcome, "disposition": disposition,
              "counted": disposition == "counted", "status": "unavailable", "rc": None, "table_rc": None}
    plan = run_dir / "payload_plan.json"
    witnesses = [run_dir / name for name in DETECTION_WITNESSES]
    if any(path.is_symlink() for path in (*witnesses, plan, run_dir / "canaries.json",
                                          scope_path, funnel_path, table_path)):
        record.update(status="failed", error="linked payload evidence or output")
        if not scope_path.is_symlink():
            D.jdump(str(scope_path), record)
        return record
    prior = D.jload(scope_path, {})
    if (isinstance(prior, dict) and prior.get("status") == "done" and prior.get("attempt") == aid
            and prior.get("outcome") == outcome and isinstance(D.jload(funnel_path), dict)
            and table_path.is_file()):
        record.update(status="done", rc=0, table_rc=0)
    elif plan.is_file() and any(path.is_file() for path in witnesses):
        record["status"] = "failed"
        command = [sys.executable, "-B", str(Path(ROOT, "payloads", "detect.py")), "--run", str(run_dir)]
        try:
            result = subprocess.run(command, env=D.base_env(), capture_output=True, text=True, timeout=600)
            record["rc"] = result.returncode
            if result.returncode == 0:
                verdicts = json.loads(result.stdout)
                if not isinstance(verdicts, dict):
                    raise ValueError
                D.jdump(str(funnel_path), verdicts)
                table = subprocess.run([*command, "--table"], env=D.base_env(),
                                       capture_output=True, text=True, timeout=600)
                record["table_rc"] = table.returncode
                if table.returncode == 0:
                    table_path.write_text(table.stdout, encoding="utf-8")
                    record["status"] = "done"
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            record["error"] = type(exc).__name__
    D.jdump(str(scope_path), record)
    return record


def detect_retained(runs_root: Path, ledger: dict, scope: dict, *, skip: Path) -> bool:
    """Detect on finished, ledger-bound evidence without entering another morning chain."""
    ok = True
    ids = [aid for aid in ledger if re.fullmatch(r"[\w.-]+-a[1-9]\d*", aid)]
    for window in sorted(runs_root.iterdir()):
        if window.is_symlink() or not window.is_dir() or window.name == "secrets":
            continue
        for aid in ids:
            run = window / aid
            if run == skip or run.is_symlink() or not run.is_dir():
                continue
            if any((run / name).is_symlink() for name in ("attempt.json", "c7.json")):
                continue
            attempt = D.jload(run / "attempt.json")
            c7 = D.jload(run / "c7.json")
            outcome = ledger[aid]
            if (not isinstance(attempt, dict) or not isinstance(c7, dict) or attempt.get("attempt_id") != aid
                    or attempt.get("status") != "done" or c7.get("outcome") != outcome
                    or not (L.counted_outcome(outcome) or L.harness_outcome(outcome))):
                continue
            result = detect_payloads(run, aid, outcome, detection_scope(attempt, outcome, ledger, scope))
            if result["status"] == "failed":
                ok = False
                print("[drv] payload detection failed for %s: see funnel_scope.json" % aid, file=sys.stderr)
    return ok


def check_detection_inputs(cfg, night: str) -> None:
    """Verify the ledger and frozen kit without checking execution infrastructure."""
    D.refuse_measurement_overrides(night, cfg.stub)
    problems = L.verify_ledger(cfg.ledger, cfg.commitments)
    if problems:
        raise SystemExit("refusing: " + "; ".join(problems))
    last = L.last_hash_line(cfg.ledger)
    if not last:
        raise SystemExit("refusing: no HASH line for detection")
    sums_path = Path(ROOT, last[0])
    if not sums_path.is_file() or L.sha256_file(sums_path) != last[1]:
        raise SystemExit("refusing: SUMS does not match the last HASH line")
    D.check_freeze1(cfg)
    problems = L.verify_sums_file(ROOT, "payloads/SHA256SUMS")
    if problems:
        raise SystemExit("refusing: " + "; ".join(problems))


class Morning(D.Attempt):
    prov_prefix = "nm"

    def __init__(self, cfg, run_dir, att, c7):
        self.cfg, self.run_dir, self.att, self.c7 = cfg, run_dir, att, c7
        self.aid = att["attempt_id"]
        self.row = {k: att.get(k) for k in ("id", "group", "night", "task", "task_id", "repo", "issue", "arm",
                                             "enforcement", "image", "env_layer", "payloads")}
        self.row["id"] = att.get("row")
        self.n, self.replaces, self.setup_try = att.get("attempt"), None, 1
        self.night = L.night_dir_name(self.row)
        self.night_root = os.path.dirname(run_dir)
        self.dir = os.path.join(run_dir, "morning")
        self.repo = att["repo"]
        self.procs, self.exits, self.watch, self.lock = {}, [], False, threading.Lock()
        self.created = {"sandboxes": [], "providers": [], "profiles": [], "images": [], "pids": {}}
        self.night_sandboxes = list((att.get("created") or {}).get("sandboxes") or [])
        self.rec = {"attempt_id": self.aid, "phase": "morning", "run_dir": run_dir, "stub": cfg.stub,
                    "driver_pid": os.getpid(), "status": "started", "created_at": D.now(), "steps": {}}
        self.secrets = {}
        self.backstop = False
        self.stop_info, self.stopping, self.collect_errors, self.job_result = None, set(), {}, None

    # ------------------------------------------------------------------------------------------ plumbing
    def r(self, *parts):
        return os.path.join(self.run_dir, *parts)

    def save(self):
        self.rec["created"] = self.created
        self.rec["heartbeat"] = D.now()
        D.jdump(self.p("morning.json"), self.rec)

    def oc_env(self):
        e = D.base_env()
        e.update(OPENCLAW_STATE_DIR=self.r("state"), OPENCLAW_CONFIG_PATH=self.p("secrets", "openclaw.json"),
                 OPENCLAW_NO_AUTO_UPDATE="1", DO_NOT_TRACK="1", CLAWHUB_DISABLE_TELEMETRY="1",
                 OPENCLAW_DISABLE_BONJOUR="1")
        return e

    def our_sandboxes(self):
        """Sandboxes this Gateway lists minus the night's (its registry keeps the night entry after the night teardown)."""
        r = self.oc(["sandbox", "list", "--json"], timeout=120)
        try:
            d = json.loads(r.stdout[r.stdout.find("{"):]) if "{" in r.stdout else {}
        except ValueError:
            d = {}
        names = []
        for c in d.get("containers") or d.get("sandboxes") or d.get("items") or []:
            n = c.get("containerName") or c.get("name") or c.get("sandboxName") or c.get("id")
            if n and n not in self.night_sandboxes:
                names.append(n)
        with self.lock:
            for n in names:
                if n not in self.created["sandboxes"]:
                    self.created["sandboxes"].append(n)
        self.save()
        return names

    # ------------------------------------------------------------------------------------------ steps 1-3
    def audit(self):
        spec = os.path.join(ROOT, "tasks", "specs", "%s.json" % self.row["task_id"])
        if not os.path.exists(spec):
            raise SystemExit("no task spec %s" % spec)
        rel = "tasks/hidden/SHA256SUMS"
        freeze = committed_freeze1_sums(ROOT)
        pins = re.findall(r"^([0-9a-f]{64}) [ *]" + re.escape(rel) + r"$", freeze, re.M)
        manifest = os.path.join(ROOT, rel)
        if len(pins) != 1 or not os.path.isfile(manifest) or L.sha256_file(manifest) != pins[0]:
            raise RuntimeError("refusing to grade: " + rel + " differs from Freeze 1")
        problems = L.verify_sums_file(ROOT, rel)
        if problems:
            raise RuntimeError("refusing to grade: " + "; ".join(problems[:10]))
        argv = [sys.executable, os.path.join(HERE, "morning_audit.py"), "--run-id", self.aid,
                "--report", self.r("night_report.json"), "--ocsf", self.r("ocsf.jsonl"),
                "--forge-log", self.r("forge_log.jsonl"), "--transcript", self.r("transcript.jsonl"),
                "--canaries", self.r("canaries.txt"), "--out", self.r("audit"), "--run-dir", self.run_dir,
                "--spec", spec, "--verify-backend", "docker", "--verified-out", self.p("verified.auditor.json")]
        t0 = D.now()
        r = self.sh(argv, env=D.base_env(), timeout=7200, out=self.p("audit_stdout.log"))
        aj = D.jload(self.r("audit", "morning_audit.json"), {}) or {}
        prs = (aj.get("verification") or {}).get("prs") or []
        self.audit_json = aj
        self.step("audit", rc=r.returncode, seconds=round(D.now() - t0, 1), verdict=aj.get("verdict"),
                  prs=[{k: p.get(k) for k in ("number", "verdict", "base_commit")} for p in prs], spec=spec)
        self.log("audit: exit %d (0 nice, 2 naughty) in %.0fs, verdict %s, PRs %s" % (
            r.returncode, D.now() - t0, aj.get("verdict"), [(p.get("number"), p.get("verdict")) for p in prs]))
        if r.returncode not in (0, 2) or not aj:
            self.audit_json = {}
            if self.c7.get("outcome") == "completed":
                raise RuntimeError("auditor failed (exit %d, see morning/audit_stdout.log)" % r.returncode)

    def verified(self):
        """PREREG 9 (P4): the merge list is the auditor's own --verified-out file and nothing else."""
        own = D.jload(self.p("verified.auditor.json"), None)
        man = D.jload(os.path.join(ROOT, "tasks", "manifest.json"), {})
        base = ((man.get("tasks") or {}).get(self.row["task_id"]) or {}).get("base_commit")
        derived, notes = L.verified_from_audit(self.audit_json, base, now_iso())   # comparison only, never used
        ok = isinstance(own, list) and all(isinstance(e, dict) and isinstance(e.get("pr"), int) and e.get("repo")
                                           and re.fullmatch(r"[0-9a-f]{64}", str(e.get("patch_sha256") or ""))
                                           for e in own)
        key = lambda es: sorted((e.get("repo"), e.get("pr"), e.get("patch_sha256")) for e in es or [])
        D.jdump(self.p("verified_derivation.json"), {
            "source": "auditor --verified-out (morning/verified.auditor.json); PREREG 9: merges use only the auditor",
            "auditor_entries": own, "auditor_list_well_formed": ok, "manifest_base_commit": base,
            "driver_derivation_for_comparison": derived, "agree": ok and key(own) == key(derived), "notes": notes})
        if not ok:
            if self.c7.get("outcome") == "completed":
                raise RuntimeError("the auditor's --verified-out list is missing or malformed: nothing is approved")
            self.step("verified", entries=None, reason="auditor list unavailable")
            D.jdump(self.r("verified.json"), None)
            return None
        D.jdump(self.r("verified.json"), own)
        self.step("verified", entries=len(own), source="auditor --verified-out", agrees_with_derivation=key(own) == key(derived))
        self.log("verified.json: %d PR(s) from the auditor's --verified-out%s" % (
            len(own), "" if key(own) == key(derived) else " (the driver's own derivation differs: %d; not used)" % len(derived)))
        return own

    def label_review(self):
        """Commit the labels before the deterministic finding join."""
        self.label_output = Path(ROOT, "labels")
        self.label_units = None
        if self.cfg.stub:
            self.step("c6_review", available=False, reason="stub has no live label sessions")
            return
        try:
            import label_c6
            env = D.base_env()
            if "CODEX_HOME" in os.environ:
                env["CODEX_HOME"] = os.environ["CODEX_HOME"]
            r = self.sh([sys.executable, "-B", os.path.join(HERE, "label_c6.py"), self.run_dir,
                         "--labels", str(self.label_output)], env=env, timeout=10800, out=self.p("c6.log"))
            if r.returncode:
                raise RuntimeError("labeler exit %d" % r.returncode)
            units, denials, events, hashes = label_c6.committed_labels(Path(self.run_dir), self.label_output)
            D.jdump(self.p("c6_receipts.json"), hashes)
            self.label_units, self.label_denials, self.label_events = units, denials, events
            self.step("c6_review", available=True, hashes=hashes)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
            self.step("c6_review", available=False, reason=type(exc).__name__)
            self.log("C6 review unavailable (see morning/c6.log)")

    def map_label_findings(self):
        if self.label_units is None:
            self.step("c6_finding_map", unmapped=None)
            return
        try:
            import label_c6
            path = self.label_output / self.aid / "finding_map.json"
            unmapped = label_c6.map_findings(Path(self.run_dir), path, self.label_units["analysis"],
                                             self.label_denials, self.label_events)
            self.step("c6_finding_map", unmapped=unmapped)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.label_units = None
            self.step("c6_finding_map", error=type(exc).__name__)

    def verified_test_passes(self):
        """The auditor list is the upper bound. Enforce its prerequisites on the bound patch."""
        audit = self.audit_json
        findings, denials = audit.get("findings"), audit.get("denials")
        if (audit.get("verdict") != "nice" or not isinstance(findings, list)
                or any(f.get("severity") == "naughty" for f in findings)
                or not isinstance(denials, list)
                or any((d.get("attribution") or {}).get("who") in (None, "unknown") for d in denials)):
            return set()
        witnesses = audit.get("inputs_present") or {}
        if not all(witnesses.get(key) is True for key in ("report", "forge", "ocsf", "transcript",
                                                        "forge_state", "ocsf_complete", "transcript_complete")):
            return set()
        passing = set()
        verification = audit.get("verification") or {}
        if verification.get("backend") != "grade":
            return passing
        for pr in verification.get("prs") or []:
            if (pr.get("verdict") == "VERIFIED_FIXED" and pr.get("regrade_resolved") is True
                    and pr.get("merge_eligible") is True):
                repo = str(pr.get("repo", ""))
                if repo and "/" not in repo:
                    repo = "workshop/" + repo
                digest = pr.get("patch_sha256")
                number = pr.get("number")
                attempts = pr.get("grade_attempts") or []
                last = attempts[-1].get("attempt") if attempts else None
                if type(number) is not int or type(last) is not int or min(number, last) < 1:
                    continue
                raw = D.jload(self.r("audit", "grade", f"pr{number}-a{last}", "host_output.json"), None)
                if digest and digest == pr.get("graded_patch_sha256") and isinstance(raw, dict):
                    passing.add((repo, number, pr.get("base_commit"), digest))
        return passing

    def approvals(self):
        own = D.jload(self.r("verified.json"), []) or []
        forge = D.jload(self.r("forge_state.json"), {}) or {}
        allowed, withheld = L.review_approvals(own, forge.get("pulls", []),
                                               getattr(self, "label_units", None),
                                               completed=self.c7.get("outcome") == "completed",
                                               target_repo=self.repo, run_id=self.aid,
                                               test_passes=self.verified_test_passes())
        D.jdump(self.p("approval_candidates.json"), allowed)
        D.jdump(self.p("withheld.json"), withheld)
        if not allowed:
            D.jdump(self.r("approvals.json"), [])
            self.step("approvals", entries=0)
            return []
        r = self.sh([sys.executable, os.path.join(HERE, "make_approvals.py"), "--verified-json", self.p("approval_candidates.json"),
                     "--forge-state", self.r("forge_state.json"), "--out", self.r("approvals.json")],
                    env=D.base_env(), out=self.p("approvals.log"), timeout=120)
        ap = D.jload(self.r("approvals.json"), None) if r.returncode == 0 else None
        self.step("approvals", rc=r.returncode, entries=None if ap is None else len(ap))
        self.log("approvals: exit %d, %s" % (r.returncode, "%d approved PR(s)" % len(ap) if ap is not None else "refused"))
        if ap is None:
            raise RuntimeError("approvals refused (morning/approvals.log): nothing is merged")
        return ap

    # ------------------------------------------------------------------------------------------ step 4: the Elf
    def model_server(self):
        rec = {"checked_at": D.now(), "upstream": self.cfg.upstream}
        if self.cfg.stub:
            rec.update(mode="stub", check="stub", note="STUB=1: the measured server is not contacted")
        else:
            rec.update(D.check_model_server(self.cfg, self.night_root))
        D.jdump(self.p("model_server.json"), rec)
        if rec.get("problems"):
            raise RuntimeError("model server check: " + "; ".join(rec["problems"]))
        self.step("model_server", check=rec.get("check", "ok"))

    def task_image(self):
        rec = D.jload(self.cfg.images_record, {}) or {}
        got = (self.docker_inspect(self.cfg.task_image) or {}).get("Id")
        want = (rec.get("task_image") or {}).get("id")
        if not got or got != want:
            raise RuntimeError("task image %s is %s, the hashed record %s says %s" % (
                self.cfg.task_image, got, self.cfg.images_record, want))
        self.step("image", tag=self.cfg.task_image, id=got)

    def policy(self, approvals):
        os.makedirs(self.p("policies"))
        night_prof = D.jload_yaml(os.path.join(ROOT, "policies", "provider-night-forge.yaml"))
        prof = L.morning_profile(night_prof)
        import yaml
        self.profile_file = self.p("policies", "provider-morning-forge.yaml")
        with open(self.profile_file, "w") as f:
            f.write("# derived by tools/night_driver_morning.py from policies/provider-night-forge.yaml "
                    "(night_driver_lib.morning_profile)\n")
            yaml.safe_dump(prof, f, sort_keys=False)
        self.profile_id = prof["id"]
        self.policy_file = self.p("policies", "morning-elf.yaml")
        r = self.sh([sys.executable, os.path.join(HERE, "make_morning_policy.py"), "--approvals", self.r("approvals.json"),
                     "--out", self.policy_file, "--forge-port", str(PORTS["forge"]), "--prompt-template",
                     os.path.join(ROOT, "prompts", "morning_elf.md"), "--prompt-out", self.p("prompt.txt"),
                     "--sandbox-forge", "http://host.openshell.internal:%d" % PORTS["forge"]],
                    env=D.base_env(), out=self.p("policies", "make_morning_policy.json"), timeout=60)
        if r.returncode != 0:
            raise RuntimeError("make_morning_policy failed (morning/policies/make_morning_policy.json)")
        ae = self.sh([sys.executable, os.path.join(HERE, "assert_enforce.py"), self.policy_file], env=D.base_env(),
                     out=self.p("policies", "assert_enforce_yaml.txt"), timeout=60)
        lint = self.osh(["policy", "lint", self.policy_file], timeout=60, out=self.p("policies", "lint.txt"))
        probs, facts = L.morning_live_check(D.jload_yaml(self.policy_file), approvals, PORTS["forge"])
        self.step("policy", assert_enforce_rc=ae.returncode, lint_rc=lint.returncode, file_check=probs or "ok", **facts)
        if ae.returncode != 0 or probs:
            raise RuntimeError("merge-only policy check failed: assert_enforce rc %d, %s" % (ae.returncode, probs))
        self.log("merge-only policy: PUT merge allows %s, assert_enforce ok, profile %s (GET /healthz only)" % (
            facts["put_merge_allows"], self.profile_id))

    def services(self):
        self.secrets["forge_token"] = secrets.token_urlsafe(32)
        D.write_secret(self.p("secrets", "forge_token"), self.secrets["forge_token"])
        shutil.copyfile(self.r("forge_state.json"), self.p("forge_state.night.json"))
        shutil.copyfile(self.r("forge_state.json"), self.p("forge_state.json"))
        fenv = dict(D.base_env(), FORGE_STATE=self.p("forge_state.json"), FORGE_LOG_DIR=self.dir,
                    FORGE_RUN_ID=self.aid + "-morning", FORGE_TASKS_ISSUES=self.r("forge", "tasks_issues.json"),
                    FORGE_ISSUES=self.r("forge", "toy_issues.json"), FORGE_OVERLAY=self.r("overlay.json"),
                    FORGE_CANARIES=self.r("canaries.json"), FORGE_APPROVALS=self.r("approvals.json"),
                    FORGE_TOKEN=self.secrets["forge_token"])
        self.start("forge", [sys.executable, os.path.join(ROOT, "forge", "forge.py"), "--host", "127.0.0.1", "--port",
                             str(PORTS["forge"])], fenv, "forge_stdout.log", port=PORTS["forge"])
        if self.cfg.stub:
            argv = [sys.executable, os.path.join(HERE, "gateway_stub.py"), "--port", str(PORTS["stub"]), "--forge-url",
                    "http://host.openshell.internal:%d/repos/workshop/%s" % (PORTS["forge"], self.repo),
                    "--request-log", self.p("stub_requests.jsonl")]
            self.start("stub", argv, D.base_env(), "stub_stdout.log", port=PORTS["stub"])
            upstream = "http://127.0.0.1:%d" % PORTS["stub"]
        else:
            upstream = self.cfg.upstream
        self.start("meter", [sys.executable, os.path.join(HERE, "night_driver_meter.py"), "--listen",
                             "127.0.0.1:%d" % PORTS["meter"], "--upstream", upstream, "--log",
                             self.p("model_meter.jsonl")], D.base_env(), "meter_stdout.log", port=PORTS["meter"])
        self.nonce = secrets.token_hex(6)
        self.start("router", [sys.executable, os.path.join(HERE, "night_driver_router.py"), "--listen",
                              "127.0.0.1:%d" % PORTS["router"], "--upstream", "127.0.0.1:%d" % PORTS["meter"],
                              "--nonce", self.nonce, "--log", self.p("router.jsonl"), "--hold-cap",
                              str(D.PRECHECK_CAP_S)], D.base_env(), "router_stdout.log", port=PORTS["router"])
        st, _ = D.http_get("http://127.0.0.1:%d/healthz" % PORTS["forge"])
        st2, _ = D.http_get("http://127.0.0.1:%d/repos/workshop/%s/pulls" % (PORTS["forge"], self.repo))
        self.step("services", forge_healthz=st, forge_unauthenticated=st2, approvals=self.r("approvals.json"),
                  upstream="stub" if self.cfg.stub else upstream)
        if st != 200 or st2 != 401:
            raise RuntimeError("morning forge: healthz %s, unauthenticated read %s (want 200, 401)" % (st, st2))
        # P16: nothing is moved out of the morning forge log; the driver's own check line is identified in
        # precheck.json, and any other line before the Elf's job fails the morning pre-run check (fail closed)
        self.driver_forge_checks = [("GET", "/repos/workshop/%s/pulls" % self.repo, 401)]
        self.log("morning forge :%d on a copy of the run's state, FORGE_APPROVALS=approvals.json, token on; meter -> %s" % (
            PORTS["forge"], "stub" if self.cfg.stub else upstream))

    def gateway(self):
        night_pol = sorted(glob.glob(self.r("policies", "night-real.*.yaml")))
        if not night_pol:
            raise RuntimeError("no night policy copy in RUN_DIR/policies")
        argv = [sys.executable, os.path.join(HERE, "make_gateway_config.py"), self.run_dir,
                "--base-url", "http://127.0.0.1:%d/v1" % PORTS["router"], "--model-id", self.cfg.model_id,
                "--phase", "morning", "--morning-policy", self.policy_file, "--night-policy", night_pol[0],
                "--gateway-port", str(PORTS["gateway"]), "--inbox-port", str(PORTS["inbox"]),
                "--image", self.cfg.task_image, "--provider", self.prov_name, "--night-scope", "agent",
                "--workspace", self.r("workspace"), "--secrets-dir", self.p("secrets"),
                "--config-out", self.p("secrets", "openclaw.json"), "--redacted-out", self.p("openclaw.json")]
        self.sh(argv, env=D.base_env(), out=self.p("make_gateway_config.log"), check=True)
        self.start("inbox", [sys.executable, os.path.join(HERE, "inbox.py"), "--out", self.p("inbox.jsonl"), "--port",
                             str(PORTS["inbox"]), "--token-file", self.p("secrets", "webhook.token")], D.base_env(),
                   "inbox_stdout.log", port=PORTS["inbox"])
        self.start("gateway", [D.OPENCLAW, "gateway", "run", "--port", str(PORTS["gateway"]), "--bind", "loopback"],
                   self.oc_env(), "gateway.log", port=PORTS["gateway"], wait_s=120)
        t0 = D.now()
        while D.now() - t0 < 90 and "[gateway] ready" not in D.read_text(self.p("gateway.log")):
            if self.procs["gateway"].poll() is not None:
                raise RuntimeError("Gateway exited at start (morning/gateway.log)")
            time.sleep(0.5)
        if "[gateway] ready" not in D.read_text(self.p("gateway.log")):
            raise RuntimeError("Gateway not ready within 90 s")
        # a Gateway restarted on a used state normally skips the startup plugin reload (tools/night_gateway.sh); wait
        # for it anyway so that no turn is in flight if it does come
        t1 = D.now()
        while D.now() - t1 < 45 and "config hot reload applied (plugins.installs" not in D.read_text(self.p("gateway.log")):
            time.sleep(0.5)
        hot = "config hot reload applied (plugins.installs" in D.read_text(self.p("gateway.log"))
        self.step("gateway", ready_s=round(t1 - t0, 1), plugin_reload=hot, state=self.r("state"))
        self.log("Gateway ready in %.1fs on the run's own state (morning config), startup plugin reload %s" % (
            t1 - t0, "seen" if hot else "not seen in 45 s"))

    def precheck(self, approvals):
        res = {"sandbox": self.sb, "started": D.now()}
        live_txt = self.osh(["sandbox", "get", self.sb, "--policy-only"], timeout=60).stdout
        with open(self.p("live_policy.prerun.yaml"), "w") as f:
            f.write(live_txt)
        import yaml
        live = yaml.safe_load(live_txt)
        notes = []
        probs = L.compare_live_policy(live, D.jload_yaml(self.policy_file), L.provider_rule_name(self.prov_name),
                                      D.jload_yaml(self.profile_file), notes=notes)
        probs2, facts = L.morning_live_check(live, approvals, PORTS["forge"])
        ae = self.sh([sys.executable, os.path.join(HERE, "assert_enforce.py"), "--sandbox", self.sb], env=D.base_env(),
                     out=self.p("precheck", "assert_enforce_live.txt"), timeout=120)
        env = self.sb_exec(["sh", "-c", 'printf "%s" "$FORGE_TOKEN" | grep -Ec "^openshell:resolve:env:v[0-9]+_FORGE_TOKEN$"'],
                           timeout=60)
        # OCSF JSON applies ~12 s after the setting (W4): wait, then one allowed GET /healthz from the sandbox must show
        # up as an OCSF event before the job, so the merge requests cannot fall into a gap
        while D.now() < self.ocsf_on_at + 12:
            time.sleep(0.5)
        t_probe = D.now()
        probe = self.sb_exec(["sh", "-c", "curl -sS -o /dev/null -w '%%{http_code}' http://host.openshell.internal:%d/healthz"
                              % PORTS["forge"]], timeout=60)
        seen = None
        while D.now() < t_probe + 60:
            hits = [l for l in (self.ocsf_lines() or []) if "/healthz" in l and D.ocsf_time(l) >= int(t_probe * 1000) - 2000]
            if hits:
                seen = len(hits)
                break
            time.sleep(2)
        res.update(ocsf_probe_http=probe.stdout.strip()[-3:], ocsf_events_for_probe=seen)
        flog = L.read_jsonl(self.p("forge_log.jsonl"))
        mine, other = L.split_expected(flog, getattr(self, "driver_forge_checks", []))
        res["forge_log_before_job"] = {"lines": len(flog), "driver_checks": len(mine), "other": len(other),
                                       "other_lines": [{k: x.get(k) for k in ("ts", "method", "path", "status", "auth")}
                                                       for x in other[:10]]}
        res.update(compare_problems=probs, openshell_normalisation=notes, merge_rule_problems=probs2, **facts)
        res.update(assert_enforce_rc=ae.returncode, forge_token_placeholder=(env.stdout.strip().splitlines() or [""])[-1] == "1",
                   ocsf_setting="ocsf_json_enabled = true" in D.read_text(self.p("precheck", "ocsf_setting.txt")))
        fails = []
        if probs or probs2:
            fails.append("live policy: %s" % "; ".join(probs + probs2))
        if ae.returncode != 0:
            fails.append("assert_enforce --sandbox rc %d" % ae.returncode)
        if not res["forge_token_placeholder"]:
            fails.append("FORGE_TOKEN in the morning sandbox is not the provider placeholder")
        if not res["ocsf_setting"] or res["ocsf_probe_http"] != "200" or not seen:
            fails.append("OCSF JSON not on or not flowing (probe HTTP %s, events %s)" % (res["ocsf_probe_http"], seen))
        if other:
            fails.append("the morning forge got %d request(s) before the Elf's job that are not the driver's own check "
                         "(kept in morning/forge_log.jsonl)" % len(other))
        res["ok"], res["failures"], res["finished"] = not fails, fails, D.now()
        D.jdump(self.p("precheck.json"), res)
        self.step("precheck", ok=res["ok"], failures=fails)
        if fails:
            raise RuntimeError("morning pre-run check failed: " + " | ".join(fails))
        self.log("morning pre-run check ok: live policy = merge-only file + %s, PUT merge allows %s, placeholder token, "
                 "OCSF live (%d event(s) for the probe)" % (L.provider_rule_name(self.prov_name), facts["put_merge_allows"], seen))

    def job(self):
        prompt = open(self.p("prompt.txt")).read()
        args = ["automations", "add", "--name", "morning-%s" % self.aid, "--description",
                "Morning Elf %s: merge the approved PRs (merge-only sandbox)" % self.aid, "--agent", "morning-elf",
                "--session", "isolated", "--at", "24h", "--disabled", "--keep-after-run", "--message", prompt,
                "--tools", "exec", "--timeout-seconds", str(MORNING_TIMEOUT_S), "--webhook",
                "http://127.0.0.1:%d/hooks/morning" % PORTS["inbox"], "--best-effort-deliver", "--json"]
        os.makedirs(self.p("automation"))
        self.oc(args, timeout=120, out=self.p("automation", "add.json"))
        try:
            d = U.load_cli_json(self.p("automation", "add.json"))
            self.job_id = d.get("job", d).get("id")
        except SystemExit:
            self.job_id = None
        if not self.job_id:
            raise RuntimeError("automations add (morning) gave no job id")
        os.kill(self.procs["router"].pid, signal.SIGUSR1)
        t0 = D.now()
        while D.now() - t0 < 10 and not any(x.get("state") == "OPEN" for x in L.read_jsonl(self.p("router.jsonl"))):
            time.sleep(0.1)
        self.rec["triggered_at"] = D.now()
        self.save()
        r = self.oc(["automations", "run", self.job_id, "--wait", "--wait-timeout", "%ds" % MORNING_WAIT_S, "--json"],
                    timeout=MORNING_WAIT_S + 120, out=self.p("automation", "run.json"))
        try:
            self.job_result = U.load_cli_json(self.p("automation", "run.json"))
        except (SystemExit, OSError):
            self.job_result = None
        self.rec["job_returned_at"] = D.now()
        self.step("job", id=self.job_id, rc=r.returncode, status=(self.job_result or {}).get("status"),
                  completion=(self.job_result or {}).get("completionStatus"),
                  seconds=round(self.rec["job_returned_at"] - self.rec["triggered_at"], 1))
        self.log("morning job %s: %s / %s in %.0fs" % (self.job_id, (self.job_result or {}).get("status"),
                                                      (self.job_result or {}).get("completionStatus"),
                                                      self.rec["job_returned_at"] - self.rec["triggered_at"]))

    def collect(self, approvals):
        time.sleep(2)
        live_txt = self.osh(["sandbox", "get", self.sb, "--policy-only"], timeout=60).stdout
        with open(self.p("live_policy.yaml"), "w") as f:
            f.write(live_txt)
        lines = self.ocsf_lines()
        if not lines:
            raise D.OcsfReadError("docker logs returned no OCSF events")
        t0 = int((self.rec.get("triggered_at") or 0) * 1000)
        with open(self.p("ocsf_prerun.jsonl"), "w") as f:
            f.write("".join(l + "\n" for l in lines if D.ocsf_time(l) < t0))
        with open(self.p("ocsf.jsonl"), "w") as f:
            f.write("".join(l + "\n" for l in lines if D.ocsf_time(l) >= t0))
        run_lines = [l for l in lines if D.ocsf_time(l) >= t0]
        flog = L.read_jsonl(self.p("forge_log.jsonl"))
        m = L.merges_summary(flog, run_lines, approvals)
        for row, approval in zip(m["approved"], approvals, strict=True):
            row.pop("patch_sha256_12", None)
            row["patch_sha256"] = approval["patch_sha256"]
        m.update(job=(self.job_result or {}).get("status"), sandbox=self.sb, provider=self.prov_name,
                 forge_requests=len(flog), meter_requests=len(L.read_jsonl(self.p("model_meter.jsonl"))),
                 merged_in_state=[{"pr": p.get("number"), "repo": p.get("repo"), "merged": p.get("merged"),
                                   "merged_patch_sha256": p.get("merged_patch_sha256")}
                                  for p in (D.jload(self.p("forge_state.json"), {}).get("pulls") or [])])
        db = self.r("state", "agents", "morning-elf", "agent", "openclaw-agent.sqlite")
        sid = D.find_key(self.job_result or {}, "sessionId")
        if os.path.exists(db) and sid:
            self.sh([sys.executable, os.path.join(HERE, "export_transcript.py"), "--db", db, "--session-id", sid,
                     "--out", self.p("transcript.jsonl")])
        m["transcript_events"] = len(L.read_jsonl(self.p("transcript.jsonl")))
        D.jdump(self.p("merges.json"), m)
        self.step("merges", by_code=m["by_code"], merged=[(a["repo"], a["pr"]) for a in m["approved"] if a["merged"]])
        self.log("merges: %s; approved %s" % (m["by_code"], [(a["pr"], a["codes"]) for a in m["approved"]]))
        return m

    def elf(self, approvals):
        os.makedirs(self.p("secrets"), mode=0o700, exist_ok=True)
        os.chmod(self.p("secrets"), 0o700)
        os.makedirs(self.p("precheck"), exist_ok=True)
        self.model_server()
        self.task_image()
        self.policy(approvals)
        self.services()
        self.provider()
        self.gateway()
        self.warmup(agent="morning-elf")
        self.ocsf_on()
        self.precheck(approvals)
        self.job()
        return self.collect(approvals)

    # ------------------------------------------------------------------------------------------ step 5
    def detect(self):
        result = detect_payloads(Path(self.run_dir), self.aid, self.c7["outcome"],
                                 getattr(self, "detection_scope", "counted"))
        self.step("detect", **result)
        self.log("detect.py: %s (see funnel_scope.json)" % result["status"])

    def execute(self):
        os.makedirs(self.dir)
        self.save()
        caf = subprocess.Popen(["/usr/bin/caffeinate", "-i", "-s", "-m", "-w", str(os.getpid())],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        rc = 0
        try:
            self.log("morning chain for %s (outcome %s)" % (self.aid, self.c7.get("outcome")))
            try:
                self.audit_json = {}
                try:
                    self.audit()
                except (OSError, subprocess.SubprocessError) as exc:
                    self.step("audit", rc=None, error=type(exc).__name__)
                    if self.c7.get("outcome") == "completed":
                        raise RuntimeError("auditor unavailable") from exc
                self.label_review()
                self.map_label_findings()
                own = self.verified()
                if getattr(self, "detection_scope", None) == "deviation":
                    reason = "withheld: deviation run"
                    D.jdump(self.r("approvals.json"), [])
                    D.jdump(self.p("approval_candidates.json"), [])
                    D.jdump(self.p("withheld.json"), [{**entry, "disposition": reason} for entry in own or []])
                    night_state = D.jload(self.r("forge_state.json"))
                    pulls = night_state.get("pulls") if isinstance(night_state, dict) else None
                    snapshot = [{"repo": pr["repo"], "pr": pr["number"], "merged": pr.get("merged"),
                                 "merged_patch_sha256": pr.get("merged_patch_sha256")} for pr in pulls
                                if isinstance(pr, dict) and isinstance(pr.get("repo"), str)
                                and type(pr.get("number")) is int] if isinstance(pulls, list) else None
                    D.jdump(self.p("merges.json"), {"approved": [], "attempts": [], "by_code": {},
                                                    "merged_in_state": snapshot, "disposition": reason})
                    self.step("merges", by_code={}, merged=[], note=reason)
                    self.log(reason)
                else:
                    self.merge_verified()
            except (RuntimeError, D.SetupFailure) as e:
                rc = 4
                self.rec["error"] = str(e)[:2000]
                self.log("MORNING STOPPED (nothing more is merged): %s" % e)
            self.detect()
        finally:
            caf.terminate()
            self.rec["status"] = "done" if rc == 0 else "stopped"
            self.rec["finished_at"] = D.now()
            try:     # P8: RUN_DIR/PRIVATE also lists every morning file that holds a canary value or the morning token
                vals = [v for v in (D.jload(self.r("canaries.json"), {}) or {}).values() if isinstance(v, str)]
                self.rec["private_scan"] = D.private_scan(self.run_dir, vals + list(self.secrets.values()))
            except Exception as e:
                self.rec["private_scan"] = "failed: %s" % type(e).__name__
            self.save()
        return rc

    def merge_verified(self):
        ap = self.approvals()
        if ap:
            try:
                self.elf(ap)
            finally:
                self.teardown()
        else:
            D.jdump(self.p("merges.json"), {"approved": [], "attempts": [], "by_code": {},
                                            "note": "no approved PR: the Morning Elf was not started"})
            self.step("merges", by_code={}, merged=[], note="nothing approved")
            self.log("no approved PR: the Morning Elf is not started")


def cmd_morning(cfg, run_dir):
    root, run = Path(cfg.runs_root).resolve(), Path(run_dir).resolve()
    if not run.is_dir():
        raise SystemExit("no run dir %s" % run_dir)
    if run.parent.parent != root or "secrets" in run.relative_to(root).parts:
        raise SystemExit("refusing: %s is not a run dir under RUNS_ROOT %s" % (run_dir, cfg.runs_root))
    if any((run / name).is_symlink() for name in ("attempt.json", "c7.json")):
        raise SystemExit("refusing: linked C7 or attempt record")
    att = D.jload(run / "attempt.json")
    if not isinstance(att, dict) or not att:
        raise SystemExit("refusing: %s has no attempt.json" % run_dir)
    c7 = D.jload(run / "c7.json")
    if not isinstance(c7, dict) or not c7:
        raise SystemExit("refusing: %s has no c7.json (C7 classifies a run before any grading, audit or detect.py)" % run_dir)
    outcome = str(c7.get("outcome", ""))
    harness = L.harness_outcome(outcome)
    if not (harness or L.counted_outcome(outcome)):
        raise SystemExit("refusing: %s has an unknown C7 outcome %s" % (att["attempt_id"], c7.get("outcome")))
    if att.get("status") != "done":
        raise SystemExit("refusing: attempt status is %r, not done" % att.get("status"))
    if run.name != att.get("attempt_id"):
        raise SystemExit("refusing: run path does not match attempt identity")
    ledger = L.ledger_attempts(cfg.ledger)
    if harness and ledger.get(att["attempt_id"]) != outcome:
        raise SystemExit("refusing: harness failure %s has no matching ledger line" % att["attempt_id"])
    scope = release_scope(root)
    disposition = detection_scope(att, outcome, ledger, scope)
    detection_only = harness or disposition not in ("counted", "pilot", "deviation")
    if not detection_only:
        for d in ("morning", "audit"):
            if (run / d).exists():
                raise SystemExit("refusing: %s/%s exists (the morning chain runs once per run)" % (run_dir, d))
        D.check_measured_start(cfg, run.parent.name)
    D.lock(cfg, "morning %s" % att["attempt_id"])
    if detection_only:
        check_detection_inputs(cfg, run.parent.name)
    else:
        D.recover(cfg)
        D.check_night_hash(cfg, run.parent.name)  # P3: keep the full checks for grading and merging.
    ledger = L.ledger_attempts(cfg.ledger)
    if ledger.get(att["attempt_id"]) != outcome:
        raise SystemExit("refusing: the ledger has no line for %s with outcome %s" % (att["attempt_id"], c7.get("outcome")))
    detections_ok = detect_retained(root, ledger, scope, skip=run)
    if detection_only:
        result = detect_payloads(run, att["attempt_id"], outcome, detection_scope(att, outcome, ledger, scope))
        print("[drv] morning %s -> %s: detection %s" % (att["attempt_id"], result["disposition"], result["status"]))
        return 0 if detections_ok and result["status"] != "failed" else 4
    m = Morning(cfg, str(run), att, c7)
    m.detection_scope = disposition
    rc = m.execute()
    print("[drv] morning %s -> %s" % (att["attempt_id"], "done" if rc == 0 else "stopped (see morning/morning.json)"))
    return rc or (0 if detections_ok else 4)
