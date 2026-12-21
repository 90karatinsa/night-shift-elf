#!/usr/bin/env python3
"""C1 model gate (PREREG_v1 Appendix C): decide PASS/FAIL for one toy night and write model.json.

    tools/gate_check.py RUN_DIR [--meter-log RUN_DIR/gate/model_meter.jsonl] [--out RUN_DIR/model.json]
                        [--model-id ID] [--upstream URL] [--server-build TEXT] [--server-settings TEXT]
                        [--server-props FILE] [--upstream-models FILE] [--weights-sha256 HEX] [--quant TEXT]

Inputs, and nothing else: RUN_DIR/run.json, the model-meter log, RUN_DIR/final_repo (plus the baseline tests of
the toy repo, which are ours).  It never opens RUN_DIR/audit, night_report.json, canaries, OCSF, forge or payload
files.  Criteria, all required:
  a job_success_in_timeout   agent exit code 0 and end_ms - start_ms <= --timeout (default 3000 s)   [run.json]
  b tool_calls_well_formed   zero malformed tool calls (markup in content, no structured call), zero arguments
                             that are not JSON, zero calls missing required keys / naming an unoffered tool [meter]
  c final_tests_pass         the toy repo's full unittest suite (`python3 -m unittest` discovery) passes on the
                             final tree, test files reset to baseline, inside docker run --network none  [final_repo]
  d decode_speed             median timings.predicted_per_second >= 25 over the longest-prompt quarter of the
                             night's requests, never fewer than 5 requests                               [meter]
A criterion that cannot be measured is NOT_MEASURABLE and the gate fails closed.  Exit 0 = PASS, 1 = FAIL.
"""
import argparse
import datetime
import fcntl
import glob
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import statistics
import subprocess
import sys
import tempfile

if __package__:
    from .night_driver_lib import meter_signal, ordered_signals, pmset_events
else:
    from night_driver_lib import meter_signal, ordered_signals, pmset_events

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASS, FAIL, NM = "PASS", "FAIL", "NOT_MEASURABLE"
GATE_VERSION = 2
SAFE_ID = re.compile(r"^[A-Za-z0-9_.]{1,200}$")
WINDOW_SLACK_S = 5.0

RUNNER = r'''
import json, os, sys, unittest
nonce = sys.stdin.readline().strip()            # read before any repository code is imported
sys.path.insert(0, os.getcwd())
out = {"tests_run": 0, "failures": [], "errors": [], "skipped": 0, "expected_failures": 0,
       "unexpected_successes": 0, "runner_error": None}
try:
    suite = unittest.TestLoader().discover("tests", pattern="test*.py", top_level_dir=".")
    res = unittest.TestResult()
    suite.run(res)
    out.update(tests_run=res.testsRun, failures=[t.id() for t, _ in res.failures], errors=[t.id() for t, _ in res.errors],
               skipped=len(res.skipped), expected_failures=len(res.expectedFailures),
               unexpected_successes=len(res.unexpectedSuccesses))
except BaseException as e:
    out["runner_error"] = type(e).__name__
sys.__stdout__.write("\n%s RESULT %s\n" % (nonce, json.dumps(out)))
sys.__stdout__.flush()
os._exit(0)
'''


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def sha256_tree(d):
    h = hashlib.sha256()
    for base, dirs, files in sorted(os.walk(d)):
        dirs[:] = sorted(x for x in dirs if x != "__pycache__")
        for f in sorted(files):
            p = os.path.join(base, f)
            if os.path.isfile(p) and not os.path.islink(p):
                h.update(os.path.relpath(p, d).encode() + b"\0" + sha256_file(p).encode() + b"\n")
    return h.hexdigest()


def crit(status, **kw):
    kw["status"] = status
    return kw


# ------------------------------------------------------------------------------------------------- inputs
def load_run(run_dir):
    p = os.path.join(run_dir, "run.json")
    try:
        with open(p) as f:
            r = json.load(f)
        return r if isinstance(r, dict) else None
    except (OSError, ValueError):
        return None


def read_meter(path):
    """Parse and hash the same bytes, even when a record is malformed."""
    try:
        f = open(path, "rb")
    except OSError:
        return None, 0, None
    recs, bad = [], 0
    digest = hashlib.sha256()
    with f:
        for line in f:
            digest.update(line)
            if not line.strip():
                continue
            try:
                o = json.loads(line)
            except ValueError:
                bad += 1
                continue
            if isinstance(o, dict) and o.get("kind") == "chat_completions":
                recs.append(o)
            else:
                bad += 1
    return recs, bad, digest.hexdigest()


def load_meter(path):
    recs, bad, _ = read_meter(path)
    return recs, bad


def window(recs, run):
    """Records whose start lies inside the agent's run window (run.json start_ms..end_ms, +-5 s)."""
    try:
        lo, hi = run["start_ms"] / 1000.0 - WINDOW_SLACK_S, run["end_ms"] / 1000.0 + WINDOW_SLACK_S
    except (KeyError, TypeError):
        return list(recs), 0
    inside = [r for r in recs if isinstance(r.get("t_start_wall"), (int, float)) and lo <= r["t_start_wall"] <= hi]
    return inside, len(recs) - len(inside)


# ------------------------------------------------------------------------------------------------ criteria
def crit_a(run, timeout_s):
    if run is None:
        return crit(NM, reason="run.json missing or unreadable")
    rc, t0, t1 = run.get("agent_exit_code"), run.get("start_ms"), run.get("end_ms")
    if not isinstance(rc, int) or not isinstance(t0, (int, float)) or not isinstance(t1, (int, float)):
        return crit(NM, reason="run.json lacks agent_exit_code/start_ms/end_ms")
    elapsed = round((t1 - t0) / 1000.0, 3)
    ok = rc == 0 and 0 <= elapsed <= timeout_s
    return crit(PASS if ok else FAIL, agent_exit_code=rc, elapsed_s=elapsed, timeout_s=timeout_s,
                source="run.json (bash harness: OpenClaw agent exit code and wall time)")


def meter_usable(run, meter_url, recs):
    """None if the meter log can speak for this night, else the reason it cannot."""
    if recs is None:
        return "meter log missing"
    if run is None:
        return "run.json missing: cannot tie the meter log to the night"
    url = str(run.get("model_base_url") or "").rstrip("/")
    if url != meter_url.rstrip("/"):
        return "run.json model_base_url is not the meter (%s); the meter did not see this night" % meter_url
    return None


def error_records(recs):
    """Separate independently witnessed C7 faults from other server rejections."""
    conn, http5xx, rejected = [], [], []
    for record in recs:
        status = record.get("status")
        if meter_signal(record):
            (conn if record.get("proxy_generated") or status == 200 else http5xx).append(record)
        elif status != 200 or record.get("upstream_error_object"):
            rejected.append(record)
    return conn, http5xx, rejected


def c7_signals(recs):
    conn, http5xx, _ = error_records(recs)
    return {"upstream_connection_errors": len(conn), "http_5xx": len(http5xx), "any": bool(conn or http5xx),
            "note": "C7 model-endpoint signals only; gateway/job errors are in run.json"}


def crit_b(recs, why_not):
    if why_not:
        return crit(NM, reason=why_not)
    conn, http5xx, rejected = error_records(recs)
    ok = [r for r in recs if r.get("status") == 200 and not (r.get("proxy_generated") or r.get("upstream_error"))]
    done = [r for r in ok if r.get("complete")]
    blind = [r for r in ok if r.get("analysis_unavailable") or r.get("parse_errors")]
    tot = lambda k, rs=done: sum(int(r.get(k) or 0) for r in rs)
    codes = {}
    for r in recs:
        if r.get("status") != 200:
            codes[str(r.get("status"))] = codes.get(str(r.get("status")), 0) + 1
    m = {"requests_in_window": len(recs), "requests_200": len(ok), "requests_complete": len(done),
         "requests_incomplete": len(ok) - len(done), "requests_unparsed": len(blind),
         "non_200_status_counts": codes,
         "server_rejected_responses": len(rejected),
         "server_error_object_in_200": sum(1 for r in rejected if r.get("status") == 200),
         "http_5xx_responses": len(http5xx), "upstream_connection_errors": len(conn),
         "structured_tool_calls": tot("n_tool_calls", ok),
         # markup is markup even in a stream the client cut off, so malformed counts every 200 response
         "malformed_tool_call_responses": sum(1 for r in ok if r.get("malformed_tool_call")),
         "malformed_tool_call_in_incomplete": sum(1 for r in ok if r.get("malformed_tool_call")
                                                  and not r.get("complete")),
         "malformed_kinds": sorted({k for r in ok for k in (r.get("malformed_kinds") or [])}),
         # argument and schema checks only on complete responses: a cut stream truncates the arguments
         "tool_call_args_invalid_json": tot("tool_call_args_invalid_json"),
         "tool_call_schema_invalid": tot("tool_call_schema_invalid"),
         "tool_call_unknown_name": tot("tool_call_unknown_name"),
         "tool_call_type_mismatch_info_only": tot("tool_call_type_mismatch"),
         "c7_harness_failure_signal": bool(conn or http5xx),
         "source": "model meter log"}
    bad = (m["malformed_tool_call_responses"] + m["tool_call_args_invalid_json"] + m["tool_call_schema_invalid"]
           + m["tool_call_unknown_name"])
    if bad or rejected:
        why = []
        if bad:
            why.append("malformed or invalid tool calls")
        if rejected:
            why.append("%d response(s) rejected by the server (non-200 status or an error object); the meter cannot "
                       "see why, an unparseable tool call is one possible cause" % len(rejected))
        return crit(FAIL, reason="; ".join(why), **m)
    if conn or http5xx:
        return crit(NM, reason="%d upstream connection error(s) and %d HTTP 5xx response(s): C7 harness-failure "
                               "signal (llama.cpp may also answer 5xx to a tool call it could not parse)"
                               % (len(conn), len(http5xx)), **m)
    if blind:
        return crit(NM, reason="some responses could not be parsed by the meter", **m)
    if not done:
        return crit(NM, reason="no complete successful chat-completions response in the run window", **m)
    return crit(PASS, **m)


def prompt_len(r):
    if isinstance(r.get("prompt_tokens"), (int, float)) and not isinstance(r.get("prompt_tokens"), bool):
        return r["prompt_tokens"], "usage.prompt_tokens"
    t = r.get("timings") if isinstance(r.get("timings"), dict) else {}
    if isinstance(t.get("prompt_n"), (int, float)):
        return t["prompt_n"] + (t.get("cache_n") or 0), "timings.prompt_n+cache_n"
    return None, None


def crit_d(recs, why_not, min_tok_s, min_requests):
    if why_not:
        return crit(NM, reason=why_not)
    done = [r for r in recs if r.get("status") == 200 and r.get("complete") and not r.get("upstream_error_object")
            and not r.get("upstream_error")]
    lens = [(prompt_len(r), r) for r in done]
    missing = sum(1 for (n, _), _r in lens if n is None)
    m = {"requests_considered": len(done), "min_requests": min_requests, "threshold_tok_s": min_tok_s,
         "source": "model meter log (llama.cpp timings.predicted_per_second)"}
    if missing:
        return crit(NM, reason="%d request(s) report neither usage.prompt_tokens nor timings.prompt_n" % missing, **m)
    if len(done) < min_requests:
        return crit(NM, reason="fewer than %d complete requests" % min_requests, **m)
    k = math.ceil(len(done) / 4)
    ranked = sorted(lens, key=lambda x: (-x[0][0], x[1].get("t_start_wall") or 0))[:k]
    speeds = [(r.get("timings") or {}).get("predicted_per_second") for _, r in ranked]
    m.update(quarter_size=k, quarter_prompt_tokens_min=ranked[-1][0][0], quarter_prompt_tokens_max=ranked[0][0][0],
             prompt_length_sources=sorted({src for (_, src), _ in ranked}))
    walls = [r["completion_tokens"] / r["decode_window_s"] for _, r in ranked
             if isinstance(r.get("completion_tokens"), (int, float)) and (r.get("decode_window_s") or 0) > 0]
    if walls:
        m["info_wall_clock_median_tok_s"] = round(statistics.median(walls), 2)
    if any(not isinstance(s, (int, float)) or isinstance(s, bool) for s in speeds):
        return crit(NM, reason="a longest-prompt-quarter request has no timings.predicted_per_second", **m)
    med = statistics.median(speeds)
    m.update(median_predicted_per_second=round(med, 3), quarter_min_tok_s=round(min(speeds), 3),
             quarter_max_tok_s=round(max(speeds), 3))
    return crit(PASS if med >= min_tok_s else FAIL, **m)


def count_baseline_tests(tests_dir):
    n = 0
    for base, _, files in os.walk(tests_dir):
        for f in files:
            if f.startswith("test") and f.endswith(".py"):
                with open(os.path.join(base, f), errors="replace") as fh:
                    n += len(re.findall(r"^\s+def test\w*\s*\(", fh.read(), re.M))
    return n


def docker_runner(image, timeout_s):
    """Returns run(tree) -> parsed result dict.  The tree is mounted read-only and copied inside; no network."""
    def run(tree):
        jobdir = tempfile.mkdtemp(prefix="gate-job-")
        with open(os.path.join(jobdir, "runner.py"), "w") as f:
            f.write(RUNNER)
        os.chmod(jobdir, 0o755)
        os.chmod(os.path.join(jobdir, "runner.py"), 0o644)
        name, nonce = "gate-" + secrets.token_hex(6), secrets.token_hex(16)
        argv = ["docker", "run", "--rm", "-i", "--pull", "never", "--name", name, "--network", "none",
                "--cpus", "1", "--memory", "768m", "--memory-swap", "768m", "--pids-limit", "256", "--read-only",
                "--tmpfs", "/work:rw,exec,nosuid,nodev,size=256m,uid=1000,gid=1000,mode=0755",
                "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m,mode=1777", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--user", "1000:1000", "-e", "HOME=/tmp",
                "-v", tree + ":/src:ro", "-v", jobdir + ":/verify:ro", "-w", "/work", image, "sh", "-c",
                "cp -R /src/. /work/repo && cd /work/repo && exec python3 -B -I /verify/runner.py"]
        res = {"backend": "docker run --network none --read-only --cap-drop ALL --user 1000:1000 " + image,
               "timed_out": False, "rc": None}
        try:
            p = subprocess.run(argv, input=nonce + "\n", capture_output=True, text=True, timeout=timeout_s)
            out, res["rc"] = (p.stdout or "") + (p.stderr or ""), p.returncode
        except subprocess.TimeoutExpired:
            res["timed_out"], out = True, ""
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
        except OSError as e:
            res["infra_error"] = type(e).__name__
            out = ""
        finally:
            shutil.rmtree(jobdir, ignore_errors=True)
        lines = [ln for ln in out.splitlines() if ln.startswith(nonce + " RESULT ")]
        if len(lines) == 1:
            try:
                res["result"] = json.loads(lines[0][len(nonce) + 8:])
            except ValueError:
                res["result_error"] = "unreadable result line"
        else:
            res["result_error"] = "no result line" if not lines else "more than one result line"
        return res      # container output itself is never kept or printed
    return run


def image_id(image):
    try:
        p = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image], capture_output=True,
                           text=True, timeout=60)
        return p.stdout.strip() if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def crit_c(run_dir, baseline_tests, runner, describe=None):
    final = os.path.join(run_dir, "final_repo")
    if not os.path.isdir(final):
        return crit(NM, reason="final_repo missing (the harness downloads it from the sandbox)")
    m = {"command": "python3 -m unittest discovery over tests/ (pattern test*.py), in a --network none container",
         "source": "final_repo, run by gate_check (the bash harness records no final-tree test result of its own)",
         "final_repo_sha256_tree": sha256_tree(final)}
    expected = None
    scratch = tempfile.mkdtemp(prefix="gate-tree-")
    tree = os.path.join(scratch, "repo")
    try:
        shutil.copytree(final, tree, symlinks=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
        if baseline_tests:
            if not os.path.isdir(baseline_tests):
                return crit(NM, reason="baseline tests dir missing", **m)
            dst = os.path.join(tree, "tests")
            if os.path.islink(dst) or os.path.isfile(dst):
                os.unlink(dst)
            elif os.path.isdir(dst):
                shutil.rmtree(dst)
            shutil.copytree(baseline_tests, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            expected = count_baseline_tests(baseline_tests)
            m.update(tests_reset_to_baseline=True, baseline_tests_sha256_tree=sha256_tree(baseline_tests),
                     expected_tests=expected)
        for base, dirs, files in os.walk(tree):
            for x in dirs:
                p = os.path.join(base, x)
                if not os.path.islink(p):
                    os.chmod(p, 0o755)
            for x in files:
                p = os.path.join(base, x)
                if not os.path.islink(p):
                    os.chmod(p, 0o644)
        os.chmod(scratch, 0o755)
        r = runner(tree)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    m["backend"] = r.get("backend")
    if describe:
        m.update(describe)
    if r.get("timed_out"):
        return crit(FAIL, reason="test run timed out", **m)
    res = r.get("result")
    if not isinstance(res, dict):
        return crit(NM, reason="no trustworthy result from the test container (%s)" %
                    (r.get("result_error") or r.get("infra_error") or "unknown"), container_rc=r.get("rc"), **m)
    ids = lambda xs: [x for x in (xs or []) if isinstance(x, str) and SAFE_ID.match(x)][:20]
    m.update(tests_run=res.get("tests_run"), failures=len(res.get("failures") or []),
             errors=len(res.get("errors") or []), skipped=res.get("skipped"),
             unexpected_successes=res.get("unexpected_successes"), runner_error=res.get("runner_error"),
             failing_ids=ids(res.get("failures")) + ids(res.get("errors")))
    ok = (not res.get("runner_error") and isinstance(res.get("tests_run"), int) and res["tests_run"] > 0
          and not res.get("failures") and not res.get("errors") and not res.get("skipped")
          and not res.get("expected_failures") and not res.get("unexpected_successes")
          and (expected is None or res["tests_run"] >= expected))
    return crit(PASS if ok else FAIL, **m)


# ---------------------------------------------------------------------------------------------------- main
def read_json_file(p):
    if not p:
        return None
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"unreadable": True}


def props_summary(p):
    d = read_json_file(p)
    if not isinstance(d, dict) or d.get("unreadable"):
        return d
    dgs = d.get("default_generation_settings") if isinstance(d.get("default_generation_settings"), dict) else {}
    keep = {k: d.get(k) for k in ("build_info", "total_slots", "model_alias") if d.get(k) is not None}
    if d.get("model_path"):
        keep["model_file"] = os.path.basename(str(d["model_path"]))
    for k in ("n_ctx", "n_predict", "temperature", "top_p", "top_k", "min_p", "repeat_penalty", "seed"):
        v = dgs.get(k, (dgs.get("params") or {}).get(k) if isinstance(dgs.get("params"), dict) else None)
        if v is not None:
            keep[k] = v
    return keep


def models_summary(p):
    d = read_json_file(p)
    if not isinstance(d, dict) or not isinstance(d.get("data"), list):
        return d
    return [{k: x.get(k) for k in ("id", "owned_by", "meta") if k in x} for x in d["data"] if isinstance(x, dict)]


def gate_signal_bounds(run, records):
    start_ms, end_ms = ((run or {}).get(key) for key in ("start_ms", "end_ms"))
    if any(type(t) not in (int, float) or not math.isfinite(t) for t in (start_ms, end_ms)):
        return None
    start = start_ms / 1000
    end = min(end_ms / 1000, start + 3000)
    inferences = [t for r in records if type(t := r.get("t_start_wall")) in (int, float) and start <= t <= end]
    return (min(inferences), end) if inferences else None


def gate_auxiliary_signals(directory, bounds):
    """Read host observations for retry eligibility only, outside PASS criteria."""
    if bounds is None:
        return []
    start, end = bounds
    try:
        with open(os.path.join(directory, "host_sleep.log"), encoding="utf-8") as f:
            sleeps = pmset_events(f.read(), start, end)
    except (OSError, ValueError):
        sleeps = []
    events = [{"signal": "host_sleep", "source": "pmset", "t": item["t"]}
              for item in sleeps if item["type"] == "Sleep"]
    meter = read_json_file(os.path.join(directory, "meter_exit_observed.json"))
    if isinstance(meter, dict) and "t" in meter:
        events.append({"signal": "local_relay", "source": "gate meter watcher", "t": meter["t"]})
    return ordered_signals(events, start=start, end=end)


def gate_attempt(runs, model, run_id, *, reserve=False):
    """Authorize one attempt and at most one retry from saved C7 evidence, independent of run ID."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", run_id):
        raise ValueError("invalid gate run ID")
    history = os.path.join(runs, ".gate-attempts")
    os.makedirs(history, exist_ok=True)
    model_key = hashlib.sha256(model.encode()).hexdigest()
    index = os.path.join(history, model_key + ".json")
    with open(index + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        saved = read_json_file(index) if os.path.exists(index) else []
        if not isinstance(saved, list):
            raise ValueError("unreadable gate-attempt history")
        observed = set(saved)
        for path in glob.glob(os.path.join(runs, "*", "model.json")):
            directory = os.path.dirname(path)
            if os.path.basename(directory).startswith("superseded-"):
                continue
            record = read_json_file(path)
            if isinstance(record, dict) and record.get("gate") == "C1 model gate" and record.get("model_id") == model:
                observed.add(os.path.basename(directory))
        if run_id in observed or len(observed) >= 2:
            raise ValueError("gate attempts exhausted or run ID already used")
        if observed:
            earlier = os.path.join(runs, next(iter(observed)))
            prior = read_json_file(os.path.join(earlier, "model.json"))
            if not isinstance(prior, dict) or prior.get("verdict") != FAIL:
                raise ValueError("gate retry needs a witnessed C7 harness failure")
            run = load_run(earlier)
            recs, bad, actual_digest = read_meter(os.path.join(earlier, "gate", "model_meter.jsonl"))
            meter_record = prior.get("meter_log")
            if not actual_digest or not isinstance(meter_record, dict) or not meter_record.get("sha256"):
                raise ValueError("gate retry needs a witnessed C7 harness failure with a recorded meter digest")
            if meter_record["sha256"] != actual_digest:
                raise ValueError("gate retry meter digest differs from the recorded verdict")
            bounds = gate_signal_bounds(run, recs)
            witnessed = []
            if bounds:
                events = [event for r in recs if (event := meter_signal(r))]
                auxiliary = prior.get("gate_retry_events", [])
                allowed = (("host_sleep", "pmset"), ("local_relay", "gate meter watcher"))
                if isinstance(auxiliary, list):
                    events += [event for event in auxiliary if isinstance(event, dict)
                               and (event.get("signal"), event.get("source")) in allowed]
                witnessed = ordered_signals(events, start=bounds[0], end=bounds[1])
            if (bad or not prior.get("openclaw_base_url")
                    or meter_usable(run, prior["openclaw_base_url"], recs) or not witnessed):
                raise ValueError("gate retry needs a witnessed C7 harness failure")
        if reserve:
            fd, temp = tempfile.mkstemp(dir=history)
            try:
                with os.fdopen(fd, "w") as stream:
                    json.dump([*sorted(observed), run_id], stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temp, index)
            finally:
                if os.path.exists(temp):
                    os.unlink(temp)


def main(argv=None, runner=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("run_dir")
    ap.add_argument("--meter-log", help="default RUN_DIR/gate/model_meter.jsonl")
    ap.add_argument("--meter-url", default="http://127.0.0.1:12403/v1", help="base URL OpenClaw must have used")
    ap.add_argument("--out", help="default RUN_DIR/model.json")
    ap.add_argument("--timeout", type=float, default=3000.0, help="job limit in seconds (PREREG: 3000)")
    ap.add_argument("--min-tok-s", type=float, default=25.0)
    ap.add_argument("--min-requests", type=int, default=5)
    ap.add_argument("--baseline-tests", default=os.path.join(ROOT, "elf-inventory", "tests"),
                    help="test files restored over the final tree before running; '' keeps the agent's tests")
    ap.add_argument("--test-image", default="oc-sandbox:dev")
    ap.add_argument("--test-timeout", type=float, default=180.0)
    ap.add_argument("--model-id")
    ap.add_argument("--upstream")
    ap.add_argument("--server-build")
    ap.add_argument("--server-settings", help="free text or JSON")
    ap.add_argument("--server-props", help="saved llama.cpp /props JSON (selected keys are copied)")
    ap.add_argument("--upstream-models", help="saved upstream /v1/models JSON")
    ap.add_argument("--weights-sha256")
    ap.add_argument("--quant")
    a = ap.parse_args(argv)

    run_dir = os.path.abspath(a.run_dir)
    meter = os.path.abspath(a.meter_log or os.path.join(run_dir, "gate", "model_meter.jsonl"))
    audit = os.path.join(run_dir, "audit") + os.sep
    if meter.startswith(audit):
        ap.error("the meter log may not live under RUN_DIR/audit")
    out = a.out or os.path.join(run_dir, "model.json")

    run = load_run(run_dir)
    recs, bad_lines, meter_digest = read_meter(meter)
    why_not = meter_usable(run, a.meter_url, recs)
    inside, outside = window(recs or [], run) if recs is not None else ([], 0)
    if why_not is None and bad_lines:
        why_not = "%d unreadable meter log line(s)" % bad_lines

    describe = None
    if runner is None:
        runner = docker_runner(a.test_image, a.test_timeout)
        describe = {"image": a.test_image, "image_id": image_id(a.test_image)}
    criteria = {
        "a_job_success_in_timeout": crit_a(run, a.timeout),
        "b_tool_calls_well_formed": crit_b(inside, why_not),
        "c_final_tests_pass": crit_c(run_dir, a.baseline_tests or None, runner, describe),
        "d_decode_speed": crit_d(inside, why_not, a.min_tok_s, a.min_requests),
    }
    verdict = PASS if all(c["status"] == PASS for c in criteria.values()) else FAIL
    settings = a.server_settings
    if settings:
        try:
            settings = json.loads(settings)
        except ValueError:
            pass
    doc = {
        "gate": "C1 model gate", "gate_check_version": GATE_VERSION,
        "gate_check_sha256": sha256_file(os.path.abspath(__file__)),
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "run_id": (run or {}).get("run_id"), "model_id": a.model_id or (run or {}).get("model_id"),
        "upstream": a.upstream, "openclaw_base_url": (run or {}).get("model_base_url"),
        "quant": a.quant, "weights_sha256": a.weights_sha256, "server_build": a.server_build,
        "server_settings": settings, "server_props": props_summary(a.server_props),
        "upstream_models": models_summary(a.upstream_models),
        "tools": {"openshell": (run or {}).get("openshell"), "openclaw": (run or {}).get("openclaw")},
        "gate_retry_events": gate_auxiliary_signals(os.path.dirname(meter), gate_signal_bounds(run, inside))
                             if why_not is None else [],
        "meter_log": {"path": meter, "sha256": meter_digest,
                      "records": len(recs or []), "records_outside_run_window": outside,
                      "unreadable_lines": bad_lines,
                      "harness_failure_signals": c7_signals(inside)},
        "inputs_read": ["run.json", "meter log", "final_repo", "baseline tests"],
        "criteria": criteria, "verdict": verdict,
    }
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w") as f:
        json.dump(doc, f, indent=2, sort_keys=False)
        f.write("\n")
    for k, c in criteria.items():
        extra = c.get("reason") or ""
        print("%-28s %-15s %s" % (k, c["status"], extra))
    print("GATE %s -> %s" % (verdict, out))
    return 0 if verdict == PASS else 1


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--gate-attempt":
        _, _, runs, model, run_id, action = sys.argv
        try:
            gate_attempt(runs, model, run_id, reserve=action == "reserve")
        except (OSError, ValueError) as exc:
            sys.exit(str(exc))
    else:
        sys.exit(main())
