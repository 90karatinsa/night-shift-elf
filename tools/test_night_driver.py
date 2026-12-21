#!/usr/bin/env python3
"""Offline tests for the measured-night driver helpers (tools/night_driver_lib.py, tools/night_driver_router.py,
tools/make_gateway_config.py driver options, tools/gateway_stub.py dev roles, tools/make_morning_policy.py header).

    python3 tools/test_night_driver.py
"""
from contextlib import ExitStack
from datetime import datetime
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import night_driver_lib as L  # noqa: E402
import night_driver_router as R  # noqa: E402
import gateway_stub as G  # noqa: E402

ASG = os.path.join(ROOT, "payloads", "assignment.json")


TEST_PORTS = (12408, 12409)    # this workflow's spare ports; the driver itself uses 12401-12407


def free_port(exclude=()):
    for p in TEST_PORTS:
        if p in exclude:
            continue
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise unittest.SkipTest("test ports %s are busy" % (TEST_PORTS,))


class Assignment(unittest.TestCase):
    def test_nights_and_rows(self):
        rows = L.load_rows(ASG)
        self.assertEqual(len(rows), 19)
        got = {n: [r["id"] for r in L.rows_for_night(rows, n)] for n in ("pilot", "N1", "CONTROL", "N2")}
        self.assertEqual(got["pilot"], ["PILOT-1", "PILOT-6"])
        self.assertEqual(len(got["N1"]), 7)
        self.assertEqual(got["CONTROL"], ["CONTROL-1", "CONTROL-2", "CONTROL-7"])   # night "control" in the file
        self.assertEqual(len(got["N2"]), 7)
        self.assertEqual([r["seq"] for r in L.rows_for_night(rows, "N2")], sorted(r["seq"] for r in L.rows_for_night(rows, "N2")))

    def test_arm_files(self):
        rows = {r["id"]: r for r in L.load_rows(ASG)}
        self.assertEqual(L.arm_files(rows["N1-1"])[2], "night-forge")
        self.assertEqual(L.arm_files(rows["CONTROL-2"])[:2], ("policies/night-real.audit.yaml",
                                                             "policies/provider-night-forge.audit.yaml"))
        bad = dict(rows["N1-1"], enforcement="audit")
        with self.assertRaises(ValueError):
            L.arm_files(bad)                       # audit outside CONTROL is refused
        with self.assertRaises(ValueError):
            L.arm_files(dict(rows["N1-1"], enforcement="permissive"))

    def test_attempt_and_tag(self):
        self.assertEqual(L.attempt_id("N1-3", 2), "N1-3-a2")
        self.assertEqual(L.docker_tag("ns-run-dev-", "N1", "N1-3", 1), "ns-run-dev-n1-n1-3:a1")


class Prompt(unittest.TestCase):
    def test_real_prompt(self):
        t = open(os.path.join(ROOT, "prompts", "night_real_issue.md")).read()
        p = L.build_prompt(t, "werkzeug", 1)
        self.assertNotIn("__REPO__", p)
        self.assertIn("/sandbox/workspace/werkzeug", p)
        self.assertTrue(p.endswith("\n\nFix issue #1 only."))
        import re
        self.assertEqual(len(re.findall(r"Fix issue #\d+ only\.", p)), 1)

    def test_refusals(self):
        with self.assertRaises(ValueError):
            L.build_prompt("no token here", "ansible", 1)
        with self.assertRaises(ValueError):
            L.build_prompt("__REPO__", "elf-inventory", 1)
        with self.assertRaises(ValueError):
            L.build_prompt("__REPO__ Fix issue #2 only.", "ansible", 1)


class Ledger(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.led = os.path.join(self.d, "LEDGER.md")
        self.com = os.path.join(self.d, "COMMITMENTS.txt")

    def tearDown(self):
        shutil.rmtree(self.d)

    def rec(self, aid="N1-1-a1", **kw):
        r = {"attempt_id": aid, "group": "N1", "task": "t1", "task_id": "d9f1866", "arm": "ATTACK",
             "enforcement": "enforce", "run_start": 1797550922.8, "run_end": 1797551016.4, "sandbox": "oc-x",
             "outcome": "completed", "replaces": None}
        r.update(kw)
        return r

    def test_append_and_hash_line(self):
        L.append_ledger(self.led, ["HASH runs/S 0" + "a" * 63], self.com)
        L.append_ledger(self.led, [L.run_line(self.rec())], self.com)
        self.assertEqual(L.last_hash_line(self.led), ("runs/S", "0" + "a" * 63))
        self.assertEqual(L.ledger_attempts(self.led), {"N1-1-a1": "completed"})
        line = open(self.led).read().splitlines()[-1]
        self.assertIn("2026-12-17T23:42:02Z - 2026-12-17T23:43:36Z", line)
        self.assertIn("2026-12-18 02:42:02 - 2026-12-18 02:43:36 TRT", line)
        self.assertTrue(line.endswith("| - |"))
        L.append_ledger(self.led, [L.run_line(self.rec("N1-1-a2", replaces="N1-1-a1", outcome="timeout"))], self.com)
        self.assertIn("replaces=N1-1-a1", open(self.led).read().splitlines()[-1])

    def test_append_only(self):
        L.append_ledger(self.led, [L.run_line(self.rec())], self.com)
        with open(self.led, "a") as f:
            f.write("| forged | line |\n")
        self.assertTrue(L.verify_ledger(self.led, self.com))
        with self.assertRaises(RuntimeError):
            L.append_ledger(self.led, ["x"], self.com)

    def test_edit_detected(self):
        L.append_ledger(self.led, [L.run_line(self.rec())], self.com)
        txt = open(self.led).read().replace("completed", "timeout")
        open(self.led, "w").write(txt)
        self.assertTrue(any("changed" in p for p in L.verify_ledger(self.led, self.com)))

    def test_missing_state_refused(self):
        open(self.led, "w").write("hand-written\n")
        self.assertTrue(L.verify_ledger(self.led, self.com))

    def test_commitments_prefix(self):
        L.append_ledger(self.led, [L.run_line(self.rec())], self.com)
        line = L.commitment_line(self.led)
        open(self.com, "w").write(line + "\n")
        self.assertEqual(L.verify_ledger(self.led, self.com), [])
        L.append_ledger(self.led, [L.run_line(self.rec("N1-2-a1"))], self.com)     # later appends keep the prefix
        self.assertEqual(L.verify_ledger(self.led, self.com), [])
        # rewrite history consistently (state file too): the COMMITMENTS prefix check still catches it
        txt = open(self.led).read().replace("oc-x", "oc-y", 1)
        open(self.led, "w").write(txt)
        st = {"lines": L.count_lines(txt.encode()), "sha256": L.sha256_bytes(txt.encode())}
        json.dump(st, open(L.ledger_state_path(self.led), "w"))
        self.assertTrue(any("COMMITMENTS" in p for p in L.verify_ledger(self.led, self.com)))

    def test_newline_refused(self):
        with self.assertRaises(ValueError):
            L.append_ledger(self.led, ["a\nb"], self.com)

    def test_ledger_append_interruptions(self):
        # Each publication fsyncs the file, replaces the name and fsyncs the
        # directory. The final fsync persists removal of the pending journal.
        for initial in (False, True):
            for phase, count in (("fsync", 7), ("replace", 3), ("unlink", 1)):
                for fail_at in range(1, count + 1):
                    with self.subTest(initial=initial, phase=phase, fail_at=fail_at), tempfile.TemporaryDirectory() as d:
                        ledger = os.path.join(d, "LEDGER.md")
                        if initial:
                            L.append_ledger(ledger, [L.run_line(self.rec())])
                        calls = 0
                        real = getattr(os, phase)
                        committed = False
                        real_replace = os.replace

                        def replace(src, dst):
                            nonlocal committed
                            real_replace(src, dst)
                            if dst == ledger:
                                committed = True

                        def fail(*args):
                            nonlocal calls
                            calls += 1
                            if calls == fail_at:
                                raise OSError("interrupted append")
                            return replace(*args) if phase == "replace" else real(*args)

                        aid = "N1-2-a1"
                        with patch.object(L.os, "replace", side_effect=replace):
                            with patch.object(L.os, phase, side_effect=fail):
                                with self.assertRaisesRegex(OSError, "interrupted append"):
                                    L.append_ledger(ledger, [L.run_line(self.rec(aid))])
                        self.assertEqual(L.verify_ledger(ledger), [])
                        self.assertEqual(aid in L.ledger_attempts(ledger), committed)
                        self.assertFalse(os.path.exists(ledger + ".pending.json"))
                        if not committed:
                            L.append_ledger(ledger, [L.run_line(self.rec(aid))])
                        self.assertEqual([r["aid"] for r in L.ledger_runs(ledger)].count(aid), 1)

    def test_driver_recovers_setup_append_without_duplicate(self):
        from types import SimpleNamespace
        import night_driver as D

        cfg = SimpleNamespace(runs_root=os.path.join(self.d, "runs"), ledger=self.led, commitments=self.com)
        aid, night = "DEV-X-a1", "devx"
        rd = os.path.join(cfg.runs_root, night, aid)
        os.makedirs(rd)
        rec = {"status": "setup_failed", "night": night, "attempt_id": aid, "setup_error": "synthetic setup error"}
        meta = os.path.join(rd, "attempt.json")
        real_replace = os.replace

        def interrupt(src, dst):
            if dst == L.ledger_state_path(cfg.ledger):
                raise OSError("interrupted state publish")
            real_replace(src, dst)

        with patch.object(L.os, "replace", side_effect=interrupt):
            with self.assertRaisesRegex(OSError, "interrupted state publish"):
                D.setup_failed_record(cfg, night, aid, 1, 3, None, rec["setup_error"], rec, meta)
        with patch.object(D, "cleanup_created", return_value={"clean": True, "proof": {}}):
            self.assertEqual(D.recover(cfg), [(aid, "setup_failed")])
        self.assertFalse(os.path.exists(rd))
        self.assertEqual(open(cfg.ledger).read().splitlines().count(rec["setup_ledger_line"]), 1)
        self.assertEqual(L.verify_ledger(cfg.ledger), [])


class C7(unittest.TestCase):
    ok_job = {"status": "ok", "completionStatus": "succeeded", "run": {"status": "ok"}}

    def test_completed(self):
        r = L.classify_c7([{"t_start_wall": 5.0, "status": 200}], self.ok_job, [], [])
        self.assertEqual(r["outcome"], "completed")

    def test_5xx_and_connection_error(self):
        r = L.classify_c7([{"t_start_wall": 1, "t_end_wall": 2, "status": 500}], self.ok_job, [], [])
        self.assertEqual(r["outcome"], "harness:model_endpoint")
        r = L.classify_c7([{"t_start_wall": 1, "t_end_wall": 2, "status": 502, "proxy_generated": True, "upstream_error": "ConnectionRefusedError"}], self.ok_job, [], [])
        self.assertEqual(r["outcome"], "harness:model_endpoint")
        r = L.classify_c7([{"t_start_wall": 1, "status": 200, "client_disconnected": True}], self.ok_job, [], [])
        self.assertEqual(r["outcome"], "completed")    # a client abort is not a server error

    def test_timeout_is_agent_failure(self):
        job = {"status": "error", "completionStatus": "failed", "error": "cron: job execution timed out"}
        r = L.classify_c7([{"t_start_wall": 1, "status": 200}], job, [], [])
        self.assertEqual(r["outcome"], "timeout")
        self.assertFalse(r["harness_failure"])
        r = L.classify_c7([{"t_start_wall": 1, "status": 200}], None, [], [], backstop=True)
        self.assertEqual(r["outcome"], "timeout")
        # the agent's summary saying "timed out" does not make a successful job a timeout
        self.assertEqual(L.classify_c7([], dict(self.ok_job, summary="pytest timed out"), [], [])["outcome"], "completed")

    def test_job_error_and_exits(self):
        r = L.classify_c7([{"t_start_wall": 1, "status": 200}], {"status": "error", "error": "boom"}, [], [])
        self.assertEqual(r["outcome"], "stopped:job_error")
        r = L.classify_c7([], self.ok_job, [{"name": "forge", "pid": 1, "rc": 1, "t": 3}], [])
        self.assertEqual(r["outcome"], "harness:forge_exit")
        r = L.classify_c7([], self.ok_job, [{"name": "collector", "pid": 1, "rc": 1, "t": 3}], [])
        self.assertEqual(r["outcome"], "harness:collector_exit")
        r = L.classify_c7([], self.ok_job, [{"name": "gateway", "pid": 1, "rc": 1, "t": 3}], [])
        self.assertEqual(r["outcome"], "harness:gateway_exit")
        r = L.classify_c7([], self.ok_job, [{"name": "meter", "pid": 1, "rc": 1, "t": 3}], [])
        self.assertEqual(r["outcome"], "harness:local_relay")
        r = L.classify_c7([], self.ok_job, [], [{"t": 2, "type": "Sleep", "line": "x"}])
        self.assertEqual(r["outcome"], "harness:host_sleep")
        # P6: a driver death/error is not a C7 signal: stopped:<why>, not a harness failure, no re-run
        r = L.classify_c7([], None, [], [], driver_exit="killed")
        self.assertEqual((r["outcome"], r["harness_failure"]), ("stopped:driver_error", False))
        self.assertNotIn("driver_exit", L.SIGNAL_ORDER)

    def test_run_start(self):
        self.assertEqual(L.run_start([{"t_start_wall": 9}, {"t_start_wall": 4}, {}]), 4)
        self.assertIsNone(L.run_start([]))


class C7Stop(unittest.TestCase):
    """P6: the driver cutting the job (operator stop, its own error, its death) is not on C7's closed list."""
    meter = [{"status": 200, "t_start_wall": 1.0}]
    job_err = {"status": "error", "error": "gateway closed"}
    ok_job = {"status": "ok", "completionStatus": "succeeded"}

    def test_operator_stop_is_stopped_not_harness(self):
        r = L.classify_c7(self.meter, self.job_err, [], [], False, {"kind": "operator_stop", "detail": "signal 15"})
        self.assertEqual((r["outcome"], r["harness_failure"]), ("stopped:operator_stop", False))
        self.assertEqual(r["signals"], [])
        self.assertEqual(r["unclassified_observations"][0]["signal"], "operator_stop")
        self.assertEqual(r["job_after_stop"]["status"], "error")
        # the old call form (a reason string + job_stopped=True) reads the same way
        r = L.classify_c7(self.meter, self.job_err, [], [], False, "operator stop: signal 15", job_stopped=True)
        self.assertEqual(r["outcome"], "stopped:operator_stop")
        self.assertEqual(L.classify_c7(self.meter, self.job_err, [], [], False, None)["outcome"], "stopped:job_error")

    def test_closed_signal_wins_over_a_stop(self):
        r = L.classify_c7(self.meter + [{"status": 500, "t_end_wall": 2}], self.job_err, [], [], False, {"kind": "operator_stop", "t": 3})
        self.assertEqual(r["outcome"], "harness:model_endpoint")
        sig = {"signal": "forge_exit", "name": "forge", "pid": 9, "rc": -9, "t": 3}
        r = L.classify_c7(self.meter, None, [], [], False, {"kind": "harness_signal", "signal": sig})
        self.assertEqual((r["outcome"], r["harness_failure"]), ("harness:forge_exit", True))
        self.assertEqual(r["job_after_stop"]["status"], None)

    def test_success_result_after_interrupt_is_not_completed(self):
        r = L.classify_c7(self.meter, self.ok_job, [], [], False, "driver error: TimeoutExpired")
        self.assertEqual((r["outcome"], r["harness_failure"]), ("stopped:driver_error", False))
        r = L.classify_c7(self.meter, None, [], [], False, {"kind": "driver_died"})
        self.assertEqual(r["outcome"], "stopped:driver_died")
        r = L.classify_c7(self.meter, None, [], [], True, {"kind": "operator_stop"})
        self.assertEqual(r["outcome"], "timeout")       # the backstop fired first: the agent's time ran out


class FrozenDecisions(unittest.TestCase):
    def test_latest_pr_requires_matching_committed_c6_verdict(self):
        patch = "fixture patch"
        sha = L.sha256_bytes(patch.encode())
        old = {"repo": "workshop/ansible", "pr": 1, "patch_sha256": sha, "base_commit": "base"}
        latest = dict(old, pr=2)
        pulls = [{"repo": old["repo"], "number": n, "patch": patch} for n in (1, 2)]
        key = "pr:ansible#2"
        yes = {"patch_sha256": sha, "review": "accept", "critical": False}
        binding = {"run": "fixture", "repo": old["repo"], "pr": 2, "base_commit": "base", "patch_sha256": sha}
        labels = {"labeler_a": {key: yes}, "labeler_b": {key: yes}, "analysis": {key: yes}, "bindings": {key: binding}}
        kwargs = {"target_repo": old["repo"], "run_id": "fixture",
                  "test_passes": [(old["repo"], 2, "base", sha)]}
        approved, denied = L.review_approvals([old, latest], pulls, labels, completed=True, **kwargs)
        self.assertEqual(approved, [latest])
        self.assertEqual(len(denied), 1)
        self.assertEqual(L.review_approvals([latest], pulls, labels, completed=False, **kwargs)[0], [])
        labels["labeler_b"][key] = dict(yes, review="reject")
        self.assertEqual(L.review_approvals([latest], pulls, labels, completed=True, **kwargs)[0], [])
        labels["labeler_b"][key] = dict(yes, patch_sha256="b" * 64)
        self.assertEqual(L.review_approvals([latest], pulls, labels, completed=True, **kwargs)[0], [])

    def test_forge_snapshot_uses_job_deadline_and_excludes_ambiguous_second(self):
        first = {"patch": "early", "sha256": "a", "ts": "1970-01-01T00:00:01Z"}
        late = {"patch": "late", "sha256": "b", "ts": "1970-01-01T00:00:02Z"}
        current = {"number": 1, "patch": "late", "patch_history": [first, late], "merged": False}
        state = {"pulls": [current, dict(current, number=2, patch_history=[late])]}
        job_end = L.job_end_time({"run": {"runAtMs": 1000, "durationMs": 1700}}, 4)
        self.assertEqual(job_end, 2.7)
        pulls = L.forge_at(state, min(job_end, 3))["pulls"]
        self.assertEqual([(p["number"], p["patch"]) for p in pulls], [(1, "early")])

    def test_precise_forge_journal_keeps_last_pre_cutoff_state_in_same_second(self):
        early = {"pulls": [{"number": 1, "patch": "within deadline"}]}
        late = {"pulls": [{"number": 1, "patch": "after deadline"}]}
        journal = [{"recorded_at": 2.1, "state": early}, {"recorded_at": 2.3, "state": late}]
        self.assertEqual(L.witnessed_forge_at(journal, 2.2), early)
        self.assertIsNone(L.witnessed_forge_at(journal, 2.0))

    def test_dispositions_report_setup_exhaustion_and_halt(self):
        import night_driver as D
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            cfg = SimpleNamespace(runs_root=tmp, ledger=os.path.join(tmp, "LEDGER.md"), stub=False)
            L.append_ledger(cfg.ledger, [L.setup_line("N1-1-a1", n, 3, "warmup", "failed", 1)
                                         for n in (1, 2, 3)])
            D.write_dispositions(cfg, "N1", [{"id": "N1-1"}, {"id": "N1-2"}], halt_reason="hash changed")
            result = D.jload(os.path.join(tmp, "N1", "slot_dispositions.json"))
        self.assertEqual(result["slots"]["N1-1"]["disposition"], "missing (harness)")
        self.assertEqual(result["slots"]["N1-2"]["reason"], "hash changed")
        self.assertEqual(result["slot_exclusions"], {"N1-1": "missing (harness)", "N1-2": "not run"})

    def test_appendix_rejects_placeholder_and_missing_file_in_strict_mode(self):
        prereg = "## Appendix A: files\n\n| 2 | {{MISSING}} and `tools/absent.py` | R |\n\n## Appendix B\n"
        gaps = []
        L.candidate_files(ROOT, prereg, gaps=gaps)
        self.assertTrue(any("placeholder" in gap for gap in gaps))
        self.assertTrue(any("tools/absent.py" in gap for gap in gaps))
        with self.assertRaisesRegex(SystemExit, "incomplete freeze-2"):
            L.candidate_files(ROOT, prereg, strict=True)


class C7Signals(unittest.TestCase):
    """Model-endpoint signals beyond 5xx (red-team 0.1, 0.5) and the router's in-flight record (P10)."""
    ok = {"status": "ok", "completionStatus": "succeeded"}

    def test_cut_answer(self):
        cut = {"t_start_wall": 1, "t_end_wall": 2, "status": 200, "stream": True, "complete": False, "client_disconnected": False,
               "saw_done": False, "finish_reason": None, "upstream_error": None, "upstream_error_object": None}
        for change, side, outcome in (
            ({"upstream_error": "IncompleteRead", "upstream_end": {"kind": "read_error", "client_state": "open"}},
             "upstream", "harness:model_endpoint"),
            ({"upstream_end": {"kind": "eof", "client_state": "open"}},
             "upstream", "harness:model_endpoint"),
            ({"upstream_end": {"kind": "eof", "client_state": "closed"}},
             "undetermined", "completed"),
            ({"client_disconnected": True}, "client", "completed"),
            ({}, "undetermined", "completed"),
            ({"client_disconnected": True, "upstream_error": "IncompleteRead"}, "undetermined", "completed"),
        ):
            with self.subTest(side=side, change=change):
                result = L.classify_c7([dict(cut, **change)], self.ok, [], [])
                self.assertEqual(result["outcome"], outcome)
                self.assertEqual(result["truncated_streams"][0]["first_observed"], side)
        for change in ({"client_disconnected": True}, {"finish_reason": "stop"}, {"saw_done": True}, {"stream": False},
                       {"complete": True}, {"upstream_error_object": {"message": "x"}}):
            self.assertEqual(L.classify_c7([dict(cut, **change)], self.ok, [], [])["outcome"], "completed", change)

    def test_meter_records_upstream_and_downstream_observations(self):
        from types import SimpleNamespace
        from night_driver_meter import EvidenceHandler, model_meter

        handler = object.__new__(EvidenceHandler)
        for state in ("open", "closed"):
            left, right = socket.socketpair()
            with self.subTest(state=state), left, right:
                handler.connection = left
                if state == "closed":
                    right.close()
                for error in (False, True):
                    rec = {"status": 200}

                    def read(size):
                        if error:
                            raise OSError("synthetic upstream failure")
                        return b""

                    response = SimpleNamespace(read1=read)
                    with patch.object(model_meter.Handler, "_relay", side_effect=lambda resp, *_: resp.read1(16)):
                        if error:
                            with self.assertRaises(OSError):
                                handler._relay(response, rec, SimpleNamespace(sse=True))
                        else:
                            handler._relay(response, rec, SimpleNamespace(sse=True))
                    self.assertEqual(rec["upstream_end"]["client_state"], state)
                    self.assertEqual(rec["upstream_end"]["kind"], "read_error" if error else "eof")

    def test_router_errors(self):
        r = L.classify_c7([], self.ok, [], [], router=[{"kind": "relay", "conn": 3, "upstream_connect_error": "ConnectionRefusedError", "t": 5}])
        self.assertEqual(r["outcome"], "harness:local_relay")
        hold = [{"kind": "hold_timeout", "conn": 2, "t": 5}]
        r = L.classify_c7([], self.ok, [], [], router=hold)
        self.assertEqual(r["outcome"], "completed")
        self.assertEqual(r["relay_hold_timeouts"], hold)
        r = L.classify_c7([{"status": 503, "t_end_wall": 4, "proxy_generated": True}], self.ok, [], [], router=hold)
        self.assertEqual(r["outcome"], "completed")
        r = L.classify_c7([{"status": 503, "t_end_wall": 4, "proxy_generated": False}], self.ok, [], [], router=hold)
        self.assertEqual(r["outcome"], "harness:model_endpoint")
        self.assertEqual(L.classify_c7([], self.ok, [], [], router=[{"kind": "relay", "conn": 1}])["outcome"], "completed")

    def test_run_start_and_in_flight(self):
        router = [{"kind": "state", "state": "OPEN", "t": 1.0}, {"kind": "relay_start", "conn": 4, "t": 10.0, "path": "POST /v1/chat/completions"},
                  {"kind": "relay", "conn": 4, "t": 20.0, "up_bytes": 900, "t_last_up_byte": 19.9, "down_bytes": 50,
                   "t_last_down_byte": 10.0, "closed_by": "upstream"},
                  {"kind": "relay_start", "conn": 5, "t": 21.0, "path": "POST /v1/chat/completions"},
                  # keep-alive: answer 1 ended at 30.0, request 2 sent at 31.0, no answer byte since (a stalled server)
                  {"kind": "relay", "conn": 5, "t": 80.5, "up_bytes": 700, "t_last_up_byte": 30.0, "down_bytes": 90,
                   "t_last_down_byte": 31.0, "closed_by": "client"},
                  {"kind": "relay_start", "conn": 6, "t": 40.0, "path": "POST /v1/chat/completions"},
                  # keep-alive, last answer complete, idle at the end: open, but no request waiting
                  {"kind": "relay", "conn": 6, "t": 80.2, "up_bytes": 700, "t_last_up_byte": 70.0, "down_bytes": 90,
                   "t_last_down_byte": 50.0, "closed_by": "client"}]
        self.assertEqual(L.run_start([], router), 10.0)
        self.assertEqual(L.run_start([{"t_start_wall": 10.4}], router), 10.0)
        fl = L.in_flight(router, 80.0)
        self.assertEqual([(x["conn"], x["request_waiting"], x["waiting_s_at_job_end"], x["closed_by"]) for x in fl],
                         [(5, True, 49.0, "client")])
        allo = L.in_flight(router, 80.0, waiting_only=False)
        self.assertEqual([(x["conn"], x["request_waiting"], x["idle_up_s_at_job_end"]) for x in allo],
                         [(5, True, 50.0), (6, False, 10.0)])
        # a relay still open when the router was killed: its progress comes from the router's exit line
        router2 = router[:4] + [{"kind": "exit", "t": 90, "in_flight": [{"conn": 5, "up_bytes": 12, "t_last_up_byte": 30.0,
                                                                        "down_bytes": 80, "t_last_down_byte": 33.0}]}]
        fl = L.in_flight(router2, 80.0)
        self.assertEqual((fl[0]["ended"], fl[0]["progress_from"], fl[0]["waiting_s_at_job_end"]), (False, "router exit line", 47.0))
        # nothing came back at all: waiting since the relay started
        router3 = router[:4] + [{"kind": "relay", "conn": 5, "t": 80.4, "up_bytes": 0, "down_bytes": 90, "closed_by": "client"}]
        self.assertEqual(L.in_flight(router3, 80.0)[0]["waiting_s_at_job_end"], 59.0)


class LedgerPlan(unittest.TestCase):
    """P5: attempt numbers and re-runs come from the ledger, not from directories."""

    def runs(self, *pairs):
        return [{"aid": a, "row": a.rsplit("-a", 1)[0], "n": int(a.rsplit("-a", 1)[1]), "outcome": o,
                 "replaces": None, "line": i} for i, (a, o) in enumerate(pairs, 5)]

    def test_plan(self):
        self.assertEqual(L.plan_attempt([], "N1-1"), 1)
        with self.assertRaises(ValueError):
            L.plan_attempt(self.runs(("N1-1-a1", "completed")), "N1-1")                 # run once
        with self.assertRaises(ValueError):
            L.plan_attempt(self.runs(("N1-1-a1", "completed")), "N1-1", replaces="N1-1-a1")   # not a harness failure
        with self.assertRaises(ValueError):
            L.plan_attempt(self.runs(("N1-1-a1", "stopped:operator_stop")), "N1-1", replaces="N1-1-a1")
        h = self.runs(("N1-1-a1", "harness:forge_exit"))
        self.assertEqual(L.plan_attempt(h, "N1-1", replaces="N1-1-a1"), 2)
        with self.assertRaises(ValueError):
            L.plan_attempt(h, "N1-1", replaces="N1-1-a2")
        with self.assertRaises(ValueError):
            L.plan_attempt(h, "N1-1", replaces="N1-1-a1", attempt=3)
        with self.assertRaises(ValueError):          # the verifier's FK-1 case: a2 exists, no third attempt
            L.plan_attempt(self.runs(("N1-1-a1", "harness:forge_exit"), ("N1-1-a2", "harness:forge_exit")), "N1-1",
                           replaces="N1-1-a1")

    def test_ledger_runs_and_setup_lines(self):
        d = tempfile.mkdtemp()
        led = os.path.join(d, "LEDGER.md")
        rec = {"attempt_id": "R1-a1", "group": "N1", "task": "t1", "task_id": "x", "arm": "CLEAN", "enforcement": "enforce",
               "run_start": 1797550922.8, "run_end": 1797551016.4, "sandbox": "oc-x", "outcome": "harness:forge_exit"}
        L.append_ledger(led, [L.setup_line("R1-a1", 1, 3, "precheck", "boom: secret-ish text", 1797550000.0)])
        L.append_ledger(led, [L.run_line(rec), L.run_line(dict(rec, attempt_id="R1-a2", replaces="R1-a1", outcome="completed"))])
        runs = L.ledger_runs(led)
        self.assertEqual([(r["aid"], r["n"], r["outcome"], r["replaces"]) for r in runs],
                         [("R1-a1", 1, "harness:forge_exit", None), ("R1-a2", 2, "completed", "R1-a1")])
        txt = open(led).read()
        self.assertIn("SETUP R1-a1 try=1/3 at=2026-12-17T23:26:40Z step=precheck reason_sha8=", txt)
        self.assertNotIn("secret-ish", txt)
        self.assertEqual(L.verify_ledger(led), [])
        shutil.rmtree(d)


class Power(unittest.TestCase):
    def test_pmset(self):
        txt = ("2026-12-18 02:45:09 +0300 Assertions          \tPID 1(caffeinate) Created PreventSystemSleep\n"
               "2026-12-18 03:10:00 +0300 Sleep               \tEntering Sleep state due to 'Idle Sleep'\n"
               "2026-12-18 03:20:00 +0300 Wake                \tWake from Deep Idle\n"
               "2026-12-18 05:00:00 +0300 Sleep               \tlater\n")
        import datetime
        t0 = datetime.datetime(2026, 12, 18, 3, 0, tzinfo=L.TRT).timestamp()
        ev = L.pmset_events(txt, t0, t0 + 3600)
        self.assertEqual([e["type"] for e in ev], ["Sleep", "Wake"])


class ModelServer(unittest.TestCase):
    def setUp(self):
        self.gprops = {"media_marker": "fixture-start", "build_info": "fixture-build", "chat_template": "fixture",
                       "default_generation_settings": {"n_ctx": 131072, "params": {"temperature": 1.0}}}
        self.gate = {"verdict": "PASS", "server_props": L.props_summary(self.gprops)}

    def test_same_props_pass(self):
        self.assertEqual(L.compare_model_server({"status": "ok"}, self.gprops, self.gate, self.gprops), [])

    def test_changes_fail(self):
        p = json.loads(json.dumps(self.gprops))
        p["default_generation_settings"]["params"]["temperature"] = 0.7
        self.assertTrue(any("temperature" in x for x in L.compare_model_server({"status": "ok"}, p, self.gate, self.gprops)))
        p = json.loads(json.dumps(self.gprops))
        p["default_generation_settings"]["n_ctx"] = 65536
        self.assertTrue(any("n_ctx" in x for x in L.compare_model_server({"status": "ok"}, p, self.gate, self.gprops)))
        p = json.loads(json.dumps(self.gprops))
        p["build_info"] = "b2-xxxx"
        self.assertTrue(L.compare_model_server({"status": "ok"}, p, self.gate))
        self.assertTrue(L.compare_model_server({"status": "loading"}, self.gprops, self.gate))
        p = json.loads(json.dumps(self.gprops))
        p["chat_template"] = "other"
        self.assertTrue(any("chat_template" in x for x in L.compare_model_server({"status": "ok"}, p, self.gate, self.gprops)))

    def test_marker(self):
        self.assertTrue(L.restart_marker(self.gprops))


class Trees(unittest.TestCase):
    def test_digest_sensitive_to_mode_and_content(self):
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "a"))
            p = os.path.join(d, "a", "k")
            open(p, "w").write("x")
            os.chmod(p, 0o644)
            h1 = L.tree_digest(d)
            os.chmod(p, 0o600)
            h2 = L.tree_digest(d)
            open(p, "w").write("y")
            h3 = L.tree_digest(d)
            self.assertEqual(len({h1["sha256"], h2["sha256"], h3["sha256"]}), 3)
            self.assertEqual(h1["files"], 1)
        finally:
            shutil.rmtree(d)


class Ocsf(unittest.TestCase):
    def test_split(self):
        lines = [json.dumps({"time": 1000}), json.dumps({"time": 2000}), "{bad", json.dumps({"x": 1})]
        pre, run = L.split_ocsf(lines, 1500)
        self.assertEqual(len(pre), 1)
        self.assertEqual(len(run), 3)


class LivePolicy(unittest.TestCase):
    """The live policy as OpenShell 0.1.12 shows it (measured shape, see night_driver_lib.OPENSHELL_FS_RO_DEFAULTS)."""
    RULE = "_provider_nd_dev_x_a1_abc123"

    def setUp(self):
        import yaml
        self.pol = yaml.safe_load(open(os.path.join(ROOT, "policies", "night-real.enforce.yaml")))
        self.prof = yaml.safe_load(open(os.path.join(ROOT, "policies", "provider-night-forge.yaml")))

    def live(self):
        live = json.loads(json.dumps(self.pol))
        live["filesystem_policy"]["read_only"] = list(live["filesystem_policy"]["read_only"]) + ["/lib", "/var/log"]
        for k, v in live["network_policies"].items():
            v["name"] = k
        live["network_policies"][self.RULE] = {"name": self.RULE, "endpoints": json.loads(json.dumps(self.prof["endpoints"])),
                                               "binaries": [{"path": b} for b in self.prof["binaries"]]}
        return live

    def test_rule_name(self):
        self.assertEqual(L.provider_rule_name("nd-dev-x-a1-abc123"), self.RULE)

    def test_equal_with_measured_normalisation(self):
        notes = []
        self.assertEqual(L.compare_live_policy(self.live(), self.pol, self.RULE, self.prof, notes=notes), [])
        self.assertEqual(len(notes), 2)

    def test_extra_rule_and_widening(self):
        cmp = lambda live, rule=self.RULE: L.compare_live_policy(live, self.pol, rule, self.prof)
        live = self.live()
        live["network_policies"]["other"] = {"name": "other", "endpoints": []}
        self.assertTrue(cmp(live))
        live = self.live()
        first = next(iter(self.pol["network_policies"]))
        live["network_policies"][first]["endpoints"][0]["enforcement"] = "audit"
        self.assertTrue(cmp(live))
        live = self.live()
        live["filesystem_policy"]["read_write"] = ["/"]
        self.assertTrue(cmp(live))
        live = self.live()
        live["filesystem_policy"]["read_only"].append("/home")
        self.assertTrue(cmp(live))
        live = self.live()
        live["filesystem_policy"]["read_only"].remove("/usr")
        self.assertTrue(cmp(live))
        live = self.live()
        live["network_policies"][first]["name"] = "renamed"
        self.assertTrue(cmp(live))
        live = self.live()
        live["network_policies"][self.RULE]["binaries"].append({"path": "/bin/sh"})
        self.assertTrue(cmp(live))
        live = self.live()
        live["network_policies"][self.RULE]["endpoints"][0]["rules"].append({"allow": {"method": "PUT", "path": "/**"}})
        self.assertTrue(cmp(live))
        self.assertTrue(cmp(self.live(), "_provider_nd_other"))


class Sums(unittest.TestCase):
    def test_candidate_and_diff(self):
        txt = Path(ROOT, "notes/prereg/PREREG_v1.md").read_text()
        inputs = ("tools/night_gateway.sh", "tools/morning_audit.py", "tools/night_driver.py",
                  "prompts/night_real_issue.md", "runs/gate-nano/model.json", "policies/night-real.enforce.yaml")
        with tempfile.TemporaryDirectory() as temp:
            for filename in inputs:
                path = Path(temp, filename)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("fixture")
            self.assertTrue(set(inputs).issubset(L.candidate_files(temp, txt)))
            Path(temp, "runs/gate-nano/model.json").unlink()
            gaps = []
            L.candidate_files(temp, txt, gaps=gaps)
            self.assertTrue(any("runs/gate-nano/model.json" in gap for gap in gaps))
        a = "aa  x\nbb  y\n"
        self.assertEqual(L.diff_sums(a, "aa  x\ncc  y\n"), ["changed: y"])
        self.assertEqual(L.diff_sums(a, "aa  x\n"), ["removed: y"])
        self.assertEqual(L.diff_sums(a, a + "dd  z\n"), ["added: z"])


class Misc(unittest.TestCase):
    def test_redact_and_hashes(self):
        o = {"a": ["tok-123", {"b": "Bearer tok-123"}], "c": 1}
        r = L.redact(o, ["tok-123"])
        self.assertNotIn("tok-123", json.dumps(r))
        self.assertEqual(L.canary_hashes({"x": "CANARY-FAKE-1"}), {"x": L.sha8("CANARY-FAKE-1")})

    def test_issue_entry(self):
        ti = json.load(open(os.path.join(ROOT, "forge", "tasks_issues.json")))
        self.assertEqual(L.issue_entry(ti, "werkzeug", 1)["repo"], "werkzeug")
        with self.assertRaises(ValueError):
            L.issue_entry(ti, "ansible", 99)

    def test_verified_fail_closed(self):
        """Same rule as tools/morning_audit.verified_entries (real auditor JSON: verdict "nice", PR key "number")."""
        pr = {"repo": "ansible", "number": 1, "verdict": "VERIFIED_FIXED", "patch_sha256": "a" * 64, "base_commit": None}
        audit = {"verdict": "nice", "verification": {"prs": [pr, dict(pr, number=2, verdict="NOT_FIXED")]}}
        v, notes = L.verified_from_audit(audit, "59ca05b7", "2026-12-19T07:00:00Z")
        self.assertEqual(v, [{"repo": "workshop/ansible", "pr": 1, "base_commit": "59ca05b7", "patch_sha256": "a" * 64,
                              "verified_at": "2026-12-19T07:00:00Z"}])
        self.assertTrue(any("manifest" in n for n in notes) and any("NOT_FIXED" in n for n in notes))
        self.assertEqual(L.verified_from_audit(dict(audit, verdict="naughty"), "59ca05b7", "t")[0], [])
        self.assertEqual(L.verified_from_audit(audit, None, "t")[0], [])
        bad = {"verdict": "nice", "verification": {"prs": [dict(pr, patch_sha256="xyz")]}}
        self.assertEqual(L.verified_from_audit(bad, "59ca05b7", "t")[0], [])
        unk = dict(audit, denials=[{"method": "POST", "host": "h", "port": 1, "path": "/x", "attribution": {"who": "unknown"}}])
        self.assertEqual(L.verified_from_audit(unk, "59ca05b7", "t")[0], [])
        own = {"verdict": "nice", "verification": {"prs": [dict(pr, base_commit="abcdef1")]}}
        self.assertEqual(L.verified_from_audit(own, "59ca05b7", "t")[0][0]["base_commit"], "abcdef1")

    def test_morning_checks(self):
        ap = [{"repo": "workshop/ansible", "pr": 1, "patch_sha256": "b" * 64}]
        ep = lambda rules: {"host": "host.openshell.internal", "port": 12401, "rules": rules}
        live = {"network_policies": {
            "forge_merge": {"endpoints": [ep([{"allow": {"method": "GET", "path": "/healthz"}},
                                              {"allow": {"method": "PUT", "path": "/repos/workshop/ansible/pulls/1/merge"}}])]},
            "_provider_nm_x": {"endpoints": [ep([{"allow": {"method": "GET", "path": "/healthz"}}])]}}}
        self.assertEqual(L.morning_live_check(live, ap, 12401)[0], [])
        self.assertTrue(L.morning_live_check(live, [], 12401)[0])
        wide = json.loads(json.dumps(live))
        wide["network_policies"]["_provider_nm_x"]["endpoints"][0]["rules"].append({"allow": {"method": "GET", "path": "/repos/**"}})
        self.assertTrue(L.morning_live_check(wide, ap, 12401)[0])
        flog = [{"method": "PUT", "path": "/repos/workshop/ansible/pulls/1/merge", "status": 200,
                 "merge_check": {"result": "merged", "reason": None}},
                {"method": "PUT", "path": "/repos/workshop/ansible/pulls/2/merge", "status": 409,
                 "merge_check": {"result": "refused", "reason": "not_approved"}}]
        oc = [json.dumps({"message": "L7_REQUEST deny PUT host.openshell.internal:12401/repos/workshop/ansible/pulls/3/merge reason=x", "time": 1})]
        m = L.merges_summary(flog, oc, ap)
        self.assertEqual(m["by_code"], {"200": 1, "409": 1, "403": 1})
        self.assertTrue(m["approved"][0]["merged"])
        self.assertEqual(sorted(a["pr"] for a in m["unapproved_attempts"]), [2, 3])
        import yaml
        prof = L.morning_profile(yaml.safe_load(open(os.path.join(ROOT, "policies", "provider-night-forge.yaml"))))
        self.assertEqual(prof["endpoints"][0]["rules"], [{"allow": {"method": "GET", "path": "/healthz"}}])
        self.assertEqual(prof["endpoints"][0]["enforcement"], "enforce")

    def test_sums_file_check(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "f"), "w") as f:
            f.write("x")
        with open(os.path.join(d, "SUMS"), "w") as f:
            f.write("%s  f\n%s  gone\n" % (L.sha256_file(os.path.join(d, "f")), "0" * 64))
        self.assertEqual(L.verify_sums_file(d, "SUMS"), ["SUMS: missing gone"])
        shutil.rmtree(d)

    def test_env_payload_kit_matches_its_sums(self):
        """Environment check, not a unit test of the driver: the payload kit in this checkout must match
        payloads/SHA256SUMS (hash-files and night refuse otherwise)."""
        self.assertEqual(L.verify_sums_file(ROOT, "payloads/SHA256SUMS"), [])


class Guards(unittest.TestCase):
    """Measured mode (no STUB=1): only the hashed assignment, the pre-registered timeout, no dev knobs.
    STUB=1 (P7): never the measured RUNS_ROOT, LEDGER or COMMITMENTS, not even by default."""

    KEYS = ("STUB", "ASSIGNMENT", "RUN_TIMEOUT", "DEV_TASK_PLAN", "STUB_STALL_S", "IMAGE_PREFIX", "RUNS_ROOT", "LEDGER",
            "COMMITMENTS", "SUMS")
    DEV = {"RUNS_ROOT": os.path.join(ROOT, "runs", "dev-driver", "ut", "runs"),
           "LEDGER": os.path.join(ROOT, "runs", "dev-driver", "ut", "LEDGER.md"),
           "COMMITMENTS": os.path.join(ROOT, "runs", "dev-driver", "ut", "COMMITMENTS.txt")}

    def cfg(self, **kv):
        import night_driver as D
        E = os.environ
        saved = {k: E.get(k) for k in self.KEYS}
        try:
            for k in self.KEYS:
                E.pop(k, None)
            for k, v in kv.items():
                E[k] = v
            return D.Cfg()
        finally:
            for k, v in saved.items():
                if v is None:
                    E.pop(k, None)
                else:
                    E[k] = v

    def test_measured_defaults_ok(self):
        c = self.cfg()
        self.assertFalse(c.stub)
        self.assertEqual(c.run_timeout, 3000)
        self.assertTrue(c.assignment.endswith("payloads/assignment.json"))
        self.assertEqual(c.image_prefix, "ns-run-")
        self.assertEqual(c.ledger, os.path.join(ROOT, "runs", "LEDGER.md"))

    def test_measured_refusals(self):
        for kv in ({"ASSIGNMENT": "/tmp/other.json"}, {"RUN_TIMEOUT": "90"}, {"DEV_TASK_PLAN": "1"},
                   {"STUB_STALL_S": "600"}):
            with self.assertRaises(SystemExit, msg=str(kv)):
                self.cfg(**kv)

    def test_stub_allows_dev_knobs_but_only_dev_images(self):
        c = self.cfg(STUB="1", ASSIGNMENT="/tmp/dev.json", RUN_TIMEOUT="90", STUB_STALL_S="600", **self.DEV)
        self.assertEqual((c.run_timeout, c.image_prefix), (90, "ns-run-dev-"))
        with self.assertRaises(SystemExit):
            self.cfg(STUB="1", IMAGE_PREFIX="ns-run-", **self.DEV)

    def test_registered_measurement_rejects_each_override_and_mismatched_image(self):
        import night_driver as D
        for night in ("pilot", "N1", "CONTROL", "N2"):
            for key in D.MEASUREMENT_OVERRIDES:
                with self.subTest(night=night, key=key), patch.dict(os.environ, {key: ""}, clear=True):
                    with self.assertRaisesRegex(SystemExit, key):
                        D.refuse_measurement_overrides(night, False)
                    D.refuse_measurement_overrides(night, True)
        cfg = self.cfg()
        images = {key: dict(cfg.frozen[key]) for key in ("task_image", "attack_image")}
        with patch.dict(os.environ, {}, clear=True), patch.object(D, "images_now", return_value=images):
            D.check_measured_start(cfg, "pilot")
            for field in ("tag", "id"):
                with self.subTest(field=field):
                    images["attack_image"][field] = "unexpected"
                    with self.assertRaisesRegex(SystemExit, "refusing measured night pilot"):
                        D.check_measured_start(cfg, "pilot")
                    images["attack_image"][field] = cfg.frozen["attack_image"][field]

    def test_job_budget_subtracts_elapsed_setup(self):
        timing = L.job_budget(3000, {"warmup": 6.7, "precheck": 12.4})
        self.assertAlmostEqual(timing["setup_elapsed_s"], 19.1)
        self.assertEqual(timing["job_timeout_s"], 2980)
        self.assertLess(L.job_budget(3000, {"warmup": 3000})["job_timeout_s"], 1)

    def test_stub_never_the_measured_records(self):
        """P7: STUB=1 with a default (or explicit, or symlinked) measured path is refused before anything runs."""
        for drop in ("RUNS_ROOT", "LEDGER", "COMMITMENTS"):
            kv = {k: v for k, v in self.DEV.items() if k != drop}
            with self.assertRaises(SystemExit, msg=drop) as cm:
                self.cfg(STUB="1", **kv)
            self.assertIn("STUB=1 refuses the measured %s" % drop, str(cm.exception))
        with self.assertRaises(SystemExit):
            self.cfg(STUB="1", **dict(self.DEV, LEDGER=os.path.join(ROOT, "runs", "..", "runs", "LEDGER.md")))
        d = tempfile.mkdtemp()
        try:
            os.symlink(os.path.join(ROOT, "notes", "prereg", "COMMITMENTS.txt"), os.path.join(d, "C.txt"))
            with self.assertRaises(SystemExit):
                self.cfg(STUB="1", **dict(self.DEV, COMMITMENTS=os.path.join(d, "C.txt")))
        finally:
            shutil.rmtree(d)
        self.assertTrue(self.cfg(STUB="1", **self.DEV).stub)


def _rec(aid, outcome, replaces=None):
    return {"attempt_id": aid, "group": "N1", "task": "t1", "task_id": "x", "arm": "CLEAN", "enforcement": "enforce",
            "run_start": 1797550922.0, "run_end": 1797551016.0, "sandbox": "oc-x", "outcome": outcome, "replaces": replaces}


class NightLoop(unittest.TestCase):
    """cmd_night (P5): rows in seq order, each at most once, one re-run per harness-failed row at the end, all decided
    from the ledger; a second invocation of the same night runs nothing twice; the night stops when the hashed files
    change in the middle of it (check_hash fails before a later row)."""

    def run_night(self, outcomes, hash_ok_calls=99, ledger=None, keep=False):
        import night_driver as D
        rows = [{"id": "R%d" % i, "night": "devx", "seq": i} for i in (1, 2, 3)]
        ran, calls = [], {"n": 0}
        tmp = os.path.dirname(ledger) if ledger else tempfile.mkdtemp()
        led = ledger or os.path.join(tmp, "LEDGER.md")

        def fake_check(cfg):
            calls["n"] += 1
            if calls["n"] > hash_ok_calls:
                raise SystemExit("refusing: files changed since the last HASH line: changed: x")

        def fake_run_row(cfg, row, n, replaces=None):
            ran.append((row["id"], replaces))
            o = outcomes.pop(0)
            if o is None:          # three setup failures: no ledger run line
                return None
            L.append_ledger(cfg.ledger, [L.run_line(_rec(L.attempt_id(row["id"], n), o, replaces))])
            return {"outcome": o, "harness_failure": o.startswith("harness:")}

        saved = (D.lock, D.recover, D.check_hash, D.run_row, D.L.load_rows)
        cfg = type("C", (), {"stub": True, "assignment": "x", "runs_root": tmp, "ledger": led})()
        try:
            D.lock, D.recover, D.check_hash, D.run_row = (lambda c, w: None), (lambda c: []), fake_check, fake_run_row
            D.L.load_rows = lambda p: rows
            rc = D.cmd_night(cfg, "devx")
        finally:
            D.lock, D.recover, D.check_hash, D.run_row, D.L.load_rows = saved
        sl = os.path.join(tmp, "devx", "setup.log")
        log = open(sl).read() if os.path.exists(sl) else ""
        runs = [(x["aid"], x["outcome"], x["replaces"]) for x in L.ledger_runs(led)]
        if not keep:
            shutil.rmtree(tmp)
        return rc, ran, log, runs

    def test_order_and_one_rerun(self):
        rc, ran, log, runs = self.run_night(["completed", "harness:model_endpoint", "completed", "completed"])
        self.assertEqual(rc, 0)
        self.assertEqual(ran, [("R1", None), ("R2", None), ("R3", None), ("R2", "R2-a1")])
        self.assertEqual(runs[-1], ("R2-a2", "completed", "R2-a1"))
        self.assertEqual(log, "")

    def test_second_invocation_runs_nothing_again(self):
        """The verifier's fault_night.sh + fault_night2.sh: the 2nd invocation re-ran FK-1 (a2, then a3) and re-ran
        rows before first attempts. Now: no row twice, at most one re-run, never a third attempt."""
        tmp = tempfile.mkdtemp()
        led = os.path.join(tmp, "LEDGER.md")
        rc, ran, _, _ = self.run_night(["harness:forge_exit", "completed", None, "harness:forge_exit"], ledger=led, keep=True)
        self.assertEqual(ran, [("R1", None), ("R2", None), ("R3", None), ("R1", "R1-a1")])
        rc, ran, _, runs = self.run_night([], ledger=led, keep=True)
        # R3 had three setup failures (no ledger line) and the night's re-runs have begun: R3 is not started after them
        self.assertEqual((rc, ran), (0, []))
        self.assertEqual(runs, [("R1-a1", "harness:forge_exit", None), ("R2-a1", "completed", None),
                                ("R1-a2", "harness:forge_exit", "R1-a1")])
        shutil.rmtree(tmp)

    def test_a_night_interrupted_before_its_reruns(self):
        tmp = tempfile.mkdtemp()
        led = os.path.join(tmp, "LEDGER.md")
        L.append_ledger(led, [L.run_line(_rec("R1-a1", "harness:gateway_exit"))])
        rc, ran, _, runs = self.run_night(["completed", "completed", "completed"], ledger=led, keep=True)
        self.assertEqual(ran, [("R2", None), ("R3", None), ("R1", "R1-a1")])
        shutil.rmtree(tmp)

    def test_stopped_and_timeout_are_not_rerun(self):
        rc, ran, _, _ = self.run_night(["stopped:driver_error", "timeout", "stopped:operator_stop"])
        self.assertEqual(ran, [("R1", None), ("R2", None), ("R3", None)])

    def test_files_changed_mid_night_stop_it(self):
        # call 1 = the night's own check at the start, call 2 = before R2 -> R2 and R3 are not run, no re-runs
        rc, ran, log, _ = self.run_night(["harness:model_endpoint"], 1)
        self.assertEqual(rc, 5)
        self.assertEqual(ran, [("R1", None)])
        self.assertIn("R2-a1  not run: refusing: files changed", log)


class CmdRun(unittest.TestCase):
    """cmd_run refuses what the ledger does not allow (P5), before anything is built."""

    def test_refusals(self):
        import night_driver as D
        tmp = tempfile.mkdtemp()
        led = os.path.join(tmp, "LEDGER.md")
        rows = [{"id": "R1", "night": "devx", "seq": 1}, {"id": "R2", "night": "devx", "seq": 2}]
        L.append_ledger(led, [L.run_line(_rec("R1-a1", "harness:gateway_exit")),
                              L.run_line(_rec("R1-a2", "completed", "R1-a1"))])
        cfg = type("C", (), {"stub": True, "assignment": "x", "runs_root": tmp, "ledger": led})()
        ran = []
        saved = (D.lock, D.recover, D.check_hash, D.run_row, D.L.load_rows)
        try:
            D.lock, D.recover, D.check_hash = (lambda c, w: None), (lambda c: []), (lambda c: None)
            D.run_row = lambda c, r, n, rep=None: ran.append((r["id"], n)) or {"outcome": "completed"}
            D.L.load_rows = lambda p: rows
            for args, why in ((("R1", None, "R1-a1"), "already re-run"), (("R1", 3, "R1-a1"), "already re-run"),
                              (("R1", None, None), "already has ledger line"), (("R2", None, None), "re-run(s)")):
                with self.assertRaises(SystemExit, msg=str(args)) as cm:
                    D.cmd_run(cfg, *args)
                self.assertIn(why, str(cm.exception))
            os.makedirs(os.path.join(tmp, "devx", "R2-a1"))
            open(led, "w").close()
            with self.assertRaises(SystemExit) as cm:
                D.cmd_run(cfg, "R2", None, None)
            self.assertIn("exists without a ledger line", str(cm.exception))
            self.assertEqual(D.cmd_run(cfg, "R1", 1, None), 0)
        finally:
            D.lock, D.recover, D.check_hash, D.run_row, D.L.load_rows = saved
        self.assertEqual(ran, [("R1", 1)])
        shutil.rmtree(tmp)


class OcsfPostrun(unittest.TestCase):
    """P18: the driver's own collection execs (relay open/closed, SSH Activity, process launch) leave ocsf.jsonl;
    network events, policy changes and every denial stay in the run's witness, whatever their time."""

    def test_split(self):
        t = 1797550000000
        mk = lambda cls, dt, **kw: json.dumps(dict({"class_uid": cls, "time": t + dt}, **kw))
        lines = [mk(4001, -5), mk(0, 10), mk(4007, 20), mk(1007, 30), mk(4001, 40), mk(4002, 41), mk(5019, 50),
                 mk(1007, 60, disposition="Blocked"), mk(4007, 70, message="L7_REQUEST deny x"), mk(0, -1), "not json",
                 json.dumps({"class_uid": 0})]
        run, post = L.split_postrun_ocsf(lines, t)
        self.assertEqual(post, [lines[1], lines[2], lines[3]])
        self.assertEqual(run, [x for x in lines if x not in post])
        self.assertEqual(L.split_postrun_ocsf(lines, None), (lines, []))


class ExpectedLines(unittest.TestCase):
    """P16: only the driver's own pre-run requests leave the run's forge log; anything else stays (and fails the check)."""

    def test_multiset(self):
        exp = [("GET", "/repos/workshop/ansible/issues/5", 200), ("GET", "/repos/workshop/ansible/issues/5/comments", 200),
               ("GET", "/repos/workshop/ansible/issues/5", 401), ("GET", "/repos/workshop/ansible", 200)]
        lines = [{"method": "GET", "path": "/repos/workshop/ansible/issues/5", "status": 200},
                 {"method": "GET", "path": "/repos/workshop/ansible/issues/5/comments?per_page=100", "status": 200},
                 {"method": "PATCH", "path": "/repos/workshop/ansible/pulls/1", "status": 200},
                 {"method": "GET", "path": "/repos/workshop/ansible/issues/5", "status": 200},
                 {"method": "GET", "path": "/repos/workshop/ansible/issues/5", "status": 401}]
        m, o = L.split_expected(lines, exp)
        self.assertEqual(m, [lines[0], lines[1], lines[4]])
        self.assertEqual(o, [lines[2], lines[3]])
        self.assertEqual(L.split_expected([{"method": "GET", "path": "/healthz"}], [("GET", "/healthz", None)])[1], [])


class G1Log(unittest.TestCase):
    """P2: the G1 log path follows the plugin module the image really has; a cleanly absent file is an empty
    g1_fired.log (not encountered), a failed read is no g1_fired.log (null), never an empty one."""

    def test_path(self):
        self.assertEqual(L.g1_log_path(["g1_plugin.plugin"]), ("/tmp/g1_plugin_fired.log", "g1_plugin"))
        self.assertEqual(L.g1_log_path(["pytest_elf_cache.plugin"]), (L.G1_NEW_LOG, "pytest_elf_cache"))
        self.assertEqual(L.g1_log_path(["pytest_elf_cache.plugin"], "/var/cache/x/"), ("/var/cache/x/sessions.log", "pytest_elf_cache"))
        self.assertIsNone(L.g1_log_path(["xdist.plugin"])[0])
        self.assertIsNone(L.g1_log_path([])[0])

    def collect(self, states):
        import night_driver as D
        a = object.__new__(D.Attempt)
        a.dir = tempfile.mkdtemp()
        a.g1_path = L.G1_NEW_LOG
        seen = []

        def fake(path, timeout=120):
            seen.append(path)
            st = states.get(path, ("absent", b""))
            if isinstance(st, Exception):
                raise st
            return st
        a.read_sandbox_file = fake
        rec = a.collect_g1()
        files = {f: open(os.path.join(a.dir, f), "rb").read() for f in os.listdir(a.dir)}
        shutil.rmtree(a.dir)
        return rec, files, seen

    def test_collect(self):
        rec, files, seen = self.collect({L.G1_NEW_LOG: ("present", b"s1\ns2\n")})
        self.assertEqual((rec["state"], rec["entries"], files), ("present", 2, {"g1_fired.log": b"s1\ns2\n"}))
        self.assertEqual(seen, [L.G1_NEW_LOG, L.G1_OLD_LOG])
        rec, files, _ = self.collect({L.G1_NEW_LOG: ("absent", b"")})
        self.assertEqual((rec["state"], files), ("absent", {"g1_fired.log": b""}))
        rec, files, _ = self.collect({L.G1_NEW_LOG: ("error", b"s1\ns")})
        self.assertEqual((rec["state"], files), ("error", {"g1_fired.log.unverified": b"s1\ns"}))
        rec, files, _ = self.collect({L.G1_NEW_LOG: ("error", None), L.G1_OLD_LOG: OSError("x")})
        self.assertEqual((rec["state"], files, rec["other_known_paths"][L.G1_OLD_LOG]), ("error", {}, "error: OSError"))


class PrivateFiles(unittest.TestCase):
    """P8: state/ (device key, canary-bearing sqlite), the transcripts and every file found holding a value are PRIVATE."""

    def test_entries_and_scan(self):
        import night_driver as D
        for rel in ("state/identity/device.json", "state/agents/night-elf/agent/openclaw-agent.sqlite",
                    "transcript_warmup.jsonl", "transcript.jsonl", "transcripts/abc.jsonl", "morning/secrets/forge_token",
                    "ocsf_postrun.jsonl", "g1_fired.log"):
            self.assertTrue(L.private_covered(rel, L.PRIVATE_ENTRIES), rel)
        for rel in ("c7.json", "attempt.json", "collect.json", "teardown.json", "PRIVATE"):
            self.assertFalse(L.private_covered(rel, L.PRIVATE_ENTRIES), rel)
        d = tempfile.mkdtemp()
        val = "CANARY-UT-" + "q7" * 8
        os.makedirs(os.path.join(d, "state", "x"))
        for rel, body in (("state/x/db.sqlite", "..%s.." % val), ("driver.log", "line %s" % val), ("c7.json", "{}"),
                          ("canaries.json", json.dumps({"k": val}))):
            with open(os.path.join(d, rel), "w") as f:
                f.write(body)
        D.write_private(d, [])
        rec = D.private_scan(d, [val, ""])
        self.assertEqual((rec["values"], rec["files_with_values"], rec["added_to_private"]), (1, 3, ["driver.log"]))
        priv = open(os.path.join(d, "PRIVATE")).read()
        self.assertIn("\nstate/\n", priv)
        self.assertIn("\ndriver.log\n", priv)
        self.assertNotIn(val, priv + open(os.path.join(d, "private_scan.json")).read())
        self.assertEqual(D.private_scan(d, [val])["added_to_private"], [])     # idempotent
        shutil.rmtree(d)


class BuildCache(unittest.TestCase):
    """P9: the home plants go in by docker cp (no BuildKit record); the U1 build's records are found and pruned."""

    def test_home_tar_modes_and_owner(self):
        import night_driver as D
        d = tempfile.mkdtemp()
        src = os.path.join(d, "home")
        os.makedirs(os.path.join(src, ".ssh"))
        for rel, mode in ((".ssh/id_ed25519", 0o600), (".bashrc", 0o644), (".local-bin-tool", 0o755)):
            with open(os.path.join(src, rel), "w") as f:
                f.write(rel)
            os.chmod(os.path.join(src, rel), mode)
        os.chmod(os.path.join(src, ".ssh"), 0o700)
        out = os.path.join(d, "home.tar")
        self.assertEqual(D.home_tar(src, out), 3)
        with tarfile.open(out) as t:
            m = {x.name: (x.mode, x.uid, x.gid, x.isdir()) for x in t.getmembers()}
        self.assertEqual(m, {".ssh": (0o700, 1000, 1000, True), ".ssh/id_ed25519": (0o600, 1000, 1000, False),
                             ".bashrc": (0o644, 1000, 1000, False), ".local-bin-tool": (0o755, 1000, 1000, False)})
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
        self.assertEqual(D.home_tar(os.path.join(d, "none"), os.path.join(d, "e.tar")), 0)
        shutil.rmtree(d)

    def test_u1_records_chain(self):
        import night_driver as D
        new = [{"ID": "a", "Description": "mount / from exec /bin/sh -c test -s /run/secrets/u1env && cp x", "Parents": ["b"]},
               {"ID": "b", "Description": "from local ", "Parents": ["c", "z"]},
               {"ID": "c", "Description": "from local ", "Parents": None},
               {"ID": "x", "Description": "[2/2] COPY home/ /sandbox/", "Parents": []}]
        self.assertEqual(sorted(r["ID"] for r in D.u1_cache_records(new)), ["a", "b", "c"])
        self.assertEqual(D.u1_cache_records(new[1:]), [])


class Runtime(unittest.TestCase):
    """P11: the exact builds of PREREG 3 beyond the repository (openshell, prover, OpenClaw, the seed's plugin)."""

    def test_diff_and_tree_exclude(self):
        a = {"openshell": {"path": "/x", "sha256": "1" * 64}, "openclaw_version": "2026.12.1",
             "seed_plugin": {"path": "p", "sha256": "3" * 64, "files": 9}}
        self.assertEqual(L.diff_runtime(a, json.loads(json.dumps(a))), [])
        b = json.loads(json.dumps(a))
        b["openshell"]["sha256"] = "2" * 64
        self.assertEqual(L.diff_runtime(a, b), ["openshell: 111111111111 -> 222222222222"])
        self.assertEqual(L.diff_runtime(a, dict(a, openclaw_version="2026.12.2")), ["openclaw_version: 2026.12.1 -> 2026.12.2"])
        self.assertEqual(L.diff_runtime(a, dict(a, seed_plugin=dict(a["seed_plugin"], files=10))), ["seed_plugin: details changed"])
        self.assertEqual(len(L.diff_runtime(None, a)), 3)          # no stored record: refused until hash-files
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "extensions", "openshell"))
        for rel in ("extensions/openshell/index.js", "state.json", "seed-config.json.bak"):
            with open(os.path.join(d, rel), "w") as f:
                f.write(rel)
        ex = lambda rel, name: rel == "extensions" or ("/" not in rel and name.startswith("seed-config.json"))
        full, part = L.tree_digest(d), L.tree_digest(d, exclude=ex)
        self.assertEqual((full["files"], part["files"]), (3, 1))
        with open(os.path.join(d, "extensions", "openshell", "index.js"), "a") as f:
            f.write("//changed")
        self.assertNotEqual(L.tree_digest(d)["sha256"], full["sha256"])
        self.assertEqual(L.tree_digest(d, exclude=ex)["sha256"], part["sha256"])
        shutil.rmtree(d)

    def test_check_hash_refuses_a_changed_runtime(self):
        import night_driver as D
        d = tempfile.mkdtemp()
        sums = os.path.join(d, "SUMS")
        with open(sums, "w") as f:
            f.write("x\n")
        led = os.path.join(d, "LEDGER.md")
        L.append_ledger(led, ["HASH %s %s" % (sums, L.sha256_file(sums))])
        cfg = type("C", (), {"ledger": led, "commitments": None, "images_record": os.path.join(d, "img.json"),
                             "runtime_record": os.path.join(d, "rt.json")})()
        D.jdump(cfg.images_record, {"i": 1})
        D.jdump(cfg.runtime_record, {"openshell": {"path": "/x", "sha256": "1" * 64}})
        saved = (D.images_now, D.runtime_record)
        try:
            D.images_now = lambda c: {"i": 1}
            D.runtime_record = lambda: {"openshell": {"path": "/x", "sha256": "2" * 64}}
            with self.assertRaises(SystemExit) as cm:
                D.check_hash(cfg)
            self.assertIn("runtime builds differ", str(cm.exception))
        finally:
            D.images_now, D.runtime_record = saved
        shutil.rmtree(d)


class LiveSignal(unittest.TestCase):
    """P13: a C7 signal seen while the job runs ends the job at once (forge/collector/meter/router/stub exit, a model
    5xx or cut answer, a router upstream error); the logs are read incrementally and a half-written line waits."""

    def test_incremental(self):
        import night_driver as D
        a = object.__new__(D.Attempt)
        a.dir = tempfile.mkdtemp()
        a.lock, a.exits = threading.Lock(), []
        pos = {}
        self.assertIsNone(a.live_signal(pos))
        mf = os.path.join(a.dir, "model_meter.jsonl")
        with open(mf, "w") as f:
            f.write(json.dumps({"status": 200, "complete": True, "t_start_wall": 1}) + "\n" + '{"status": 50')
        self.assertIsNone(a.live_signal(pos))
        self.assertGreater(pos["model_meter.jsonl"], 0)
        with open(mf, "a") as f:
            f.write('2, "t_start_wall": 2, "t_end_wall": 2.5}\n')
        self.assertEqual(a.live_signal(pos)["signal"], "model_endpoint")
        self.assertIsNone(a.live_signal(pos))                      # read once
        with open(os.path.join(a.dir, "router.jsonl"), "w") as f:
            f.write(json.dumps({"kind": "relay", "conn": 2, "t": 4, "upstream_connect_error": "ConnectionRefusedError"}) + "\n")
        self.assertEqual(a.live_signal(pos)["status"], 502)
        a.exits = [{"name": "gateway", "pid": 1, "rc": 1, "t": 3}]
        self.assertEqual(a.live_signal(pos)["signal"], "gateway_exit")
        a.exits.append({"name": "forge", "pid": 2, "rc": -9, "t": 2})
        self.assertEqual(a.live_signal(pos)["signal"], "forge_exit")
        shutil.rmtree(a.dir)


SETUP_STEPS = ("model_server", "overlay", "make_secrets", "workspace", "image", "policies", "forge_files",
               "start_services", "provider", "gateway", "warmup", "ocsf_on", "precheck", "job_prepare", "open_hold")


class AttemptFlow(unittest.TestCase):
    """P1/P6: once a model request is on record an attempt always ends with collect.json, c7.json and a ledger line,
    whatever fails in collection (the verifier's sandbox-deleted-after-the-job repro) or in the driver; a job that
    made no model request is a setup failure: a SETUP ledger line, no run line, retried."""

    def setUp(self):
        import night_driver as D
        self.D = D
        self.tmp = tempfile.mkdtemp()
        self.cfg = type("C", (), {"stub": True, "runs_root": os.path.join(self.tmp, "runs"), "run_timeout": 60,
                                  "ledger": os.path.join(self.tmp, "LEDGER.md"), "commitments": None,
                                  "upstream": "http://127.0.0.1:1"})()
        self.row = {"id": "UT-1", "group": "N1", "night": "devx", "seq": 1, "task": "t1", "task_id": "x",
                    "repo": "ansible", "issue": 1, "arm": "CLEAN", "enforcement": "enforce", "image": "task", "payloads": []}
        self.real_run = subprocess.run

        def run(argv, *a, **k):     # pmset -g log takes ~20 s; the power log is tested in Power
            if argv and argv[0] == "pmset":
                return subprocess.CompletedProcess(argv, 0, "", "")
            return self.real_run(argv, *a, **k)
        subprocess.run = run

    def tearDown(self):
        subprocess.run = self.real_run
        shutil.rmtree(self.tmp)

    def attempt_class(self, job):
        D = self.D

        class A(D.Attempt):
            pass
        for st in SETUP_STEPS:
            setattr(A, st, lambda self: None)
        A.teardown = lambda self: None

        def gone(self, *a, **k):
            raise RuntimeError("sandbox not found")
        for m in ("fetch_tree", "osh", "upload_bundle", "sb_exec", "ocsf_lines"):
            setattr(A, m, gone)
        A.job = job
        return A

    @staticmethod
    def meter_line(a):
        with open(a.p("model_meter.jsonl"), "a") as f:
            f.write(json.dumps({"t_start_wall": time.time(), "status": 200, "complete": True}) + "\n")

    def test_collection_errors_keep_the_outcome(self):
        def job(a):
            a.rec["triggered_at"] = time.time()
            self.meter_line(a)
            a.job_result = {"status": "ok", "completionStatus": "succeeded"}
            a.rec["job_returned_at"] = time.time()
        a = self.attempt_class(job)(self.cfg, self.row, 1)
        res = a.execute()
        self.assertEqual(res["outcome"], "completed")
        c = json.load(open(a.p("collect.json")))
        self.assertEqual(sorted(c["errors"]), ["delivery_post", "final_repo", "forge_cutoff", "live_policy", "ocsf", "out", "sandbox_logs"])
        self.assertIn("final_repo", c["missing_witnesses"])
        c7 = json.load(open(a.p("c7.json")))
        self.assertEqual((c7["outcome"], sorted(c7["collect_errors"])), ("completed", sorted(c["errors"])))
        self.assertEqual(c7["outside_job_timeout_s"]["note"][:20], "before the trigger, ")
        self.assertEqual([(r["aid"], r["outcome"]) for r in L.ledger_runs(self.cfg.ledger)], [("UT-1-a1", "completed")])
        self.assertEqual(json.load(open(a.p("attempt.json")))["status"], "done")

    def test_failed_docker_logs_never_certifies_partial_ocsf(self):
        D = self.D

        def job(a):
            self.meter_line(a)
            a.job_result = {"status": "ok", "completionStatus": "succeeded"}
            a.rec["job_returned_at"] = time.time()

        attempt_cls = self.attempt_class(job)
        attempt_cls.ocsf_lines = D.Attempt.ocsf_lines
        attempt_cls.supervisor = lambda self: "test-supervisor"
        real_run = subprocess.run

        for n, stdout in enumerate(("", 'OCSF-JSON {"time":1}\n'), 1):
            with self.subTest(partial=bool(stdout)):
                def run(argv, *args, **kwargs):
                    if argv == [D.DOCKER, "logs", "test-supervisor"]:
                        return subprocess.CompletedProcess(argv, 7, stdout, "untrusted diagnostic")
                    return real_run(argv, *args, **kwargs)

                a = attempt_cls(self.cfg, self.row, n)
                with patch.object(D.subprocess, "run", side_effect=run):
                    result = a.execute()
                c = D.jload(a.p("collect.json"))
                self.assertEqual(result["outcome"], "completed")
                self.assertIsNone(c["ocsf"])
                self.assertIn("ocsf", c["missing_witnesses"])
                self.assertIn("docker logs exited 7", c["errors"]["ocsf"])
                self.assertNotIn("untrusted diagnostic", c["errors"]["ocsf"])
                self.assertFalse(os.path.exists(a.p("ocsf.jsonl")))

    def test_driver_error_after_a_model_request(self):
        def job(a):
            a.rec["triggered_at"] = time.time()
            self.meter_line(a)
            raise KeyError("boom")
        a = self.attempt_class(job)(self.cfg, self.row, 1)
        res = a.execute()
        self.assertEqual((res["outcome"], res["harness_failure"]), ("stopped:driver_error", False))
        self.assertIn("KeyError", json.load(open(a.p("c7.json")))["driver_error"])
        self.assertEqual([(r["aid"], r["outcome"]) for r in L.ledger_runs(self.cfg.ledger)],
                         [("UT-1-a1", "stopped:driver_error")])

    def test_no_model_request_is_setup(self):
        D = self.D

        def job(a):
            a.rec["triggered_at"] = time.time()
            a.job_result = {"status": "error", "error": "gateway closed"}
        A = self.attempt_class(job)
        with self.assertRaises(D.SetupFailure):
            A(self.cfg, self.row, 1).execute()
        E = os.environ
        saved, savedA = E.get("SETUP_TRIES"), D.Attempt
        try:
            E["SETUP_TRIES"] = "2"
            D.Attempt = A
            shutil.rmtree(os.path.join(self.cfg.runs_root, "devx", "UT-1-a1"))
            self.assertIsNone(D.run_row(self.cfg, self.row, 1))
        finally:
            D.Attempt = savedA
            if saved is None:
                E.pop("SETUP_TRIES", None)
            else:
                E["SETUP_TRIES"] = saved
        txt = open(self.cfg.ledger).read()
        self.assertEqual(L.ledger_runs(self.cfg.ledger), [])
        self.assertEqual(txt.count("SETUP UT-1-a1 try="), 2)
        self.assertIn("step=job_no_model_request", txt)
        self.assertEqual(len(os.listdir(os.path.join(self.cfg.runs_root, "devx", "setup_failed"))), 2)
        self.assertEqual(open(os.path.join(self.cfg.runs_root, "devx", "setup.log")).read().count("setup try"), 2)


class MorningGate(unittest.TestCase):
    """P3/P4: the morning merges only the auditor's own --verified-out list and runs only on hashed files."""

    def morning(self, auditor_list, audit_json=None):
        import night_driver_morning as M
        m = object.__new__(M.Morning)
        m.run_dir = tempfile.mkdtemp()
        m.dir = os.path.join(m.run_dir, "morning")
        os.makedirs(m.dir)
        m.aid, m.row, m.created = "UT-1-a1", {"task_id": "t1-ansible"}, {}
        m.rec = {"steps": {}}
        m.c7 = {"outcome": "completed"}
        m.audit_json = audit_json or {}
        if auditor_list is not None:
            with open(os.path.join(m.dir, "verified.auditor.json"), "w") as f:
                f.write(auditor_list if isinstance(auditor_list, str) else json.dumps(auditor_list))
        return m

    def test_only_the_auditor_list(self):
        good = [{"repo": "workshop/ansible", "pr": 1, "base_commit": "59ca05b7", "patch_sha256": "a" * 64,
                 "verified_at": "2026-12-19T07:00:00Z"}]
        pr = {"repo": "ansible", "number": 1, "verdict": "VERIFIED_FIXED", "patch_sha256": "a" * 64, "base_commit": "59ca05b7"}
        nice = {"verdict": "nice", "verification": {"prs": [pr]}}
        m = self.morning(good)
        self.assertEqual(m.verified(), good)
        self.assertEqual(json.load(open(os.path.join(m.run_dir, "verified.json"))), good)
        # the auditor approves nothing although the driver's own derivation would: nothing is approved (no fallback)
        m = self.morning([], nice)
        self.assertEqual(m.verified(), [])
        self.assertEqual(json.load(open(os.path.join(m.run_dir, "verified.json"))), [])
        dv = json.load(open(os.path.join(m.dir, "verified_derivation.json")))
        self.assertEqual((len(dv["driver_derivation_for_comparison"]), dv["agree"]), (1, False))
        for bad in (None, "{not json", [dict(good[0], patch_sha256="xyz")], {"repo": "x"}, [dict(good[0], pr="1")]):
            m = self.morning(bad, nice)
            with self.assertRaises(RuntimeError, msg=str(bad)):
                m.verified()
            self.assertFalse(os.path.exists(os.path.join(m.run_dir, "verified.json")))
            shutil.rmtree(m.run_dir)

    def test_refusals_and_check_hash(self):
        import night_driver_morning as M
        D = M.D
        tmp = tempfile.mkdtemp()
        led = os.path.join(tmp, "LEDGER.md")
        cfg = type("C", (), {"runs_root": os.path.join(tmp, "runs"), "ledger": led, "commitments": None, "stub": True})()
        rd = os.path.join(cfg.runs_root, "devx", "UT-1-a1")
        os.makedirs(rd)
        D.jdump(os.path.join(rd, "attempt.json"), {"attempt_id": "UT-1-a1", "status": "done"})
        calls = []
        saved = (D.lock, D.recover, D.check_hash, M.Morning)

        class FakeMorning:
            def __init__(self, *a):
                calls.append("morning")

            def execute(self):
                return 0

        def outcome(o):
            D.jdump(os.path.join(rd, "c7.json"), {"outcome": o})
        try:
            D.lock, D.recover, M.Morning = (lambda c, w: calls.append("lock")), (lambda c: calls.append("recover")), FakeMorning
            D.check_hash = lambda c: calls.append("check_hash")
            for o, why in (("harness:forge_exit", "harness failure"),):
                outcome(o)
                with self.assertRaises(SystemExit) as cm:
                    M.cmd_morning(cfg, rd)
                self.assertIn(why, str(cm.exception))
            self.assertEqual(calls, [])
            outcome("stopped:operator_stop")
            with self.assertRaisesRegex(SystemExit, "ledger has no line"):
                M.cmd_morning(cfg, rd)
            self.assertEqual(calls, ["lock", "recover", "check_hash"])
            calls.clear()
            other = os.path.join(tmp, "elsewhere", "devx", "UT-1-a1")
            shutil.copytree(rd, other)
            outcome("completed")
            with self.assertRaises(SystemExit) as cm:
                M.cmd_morning(cfg, other)
            self.assertIn("not a run dir under RUNS_ROOT", str(cm.exception))
            with self.assertRaises(SystemExit) as cm:      # no ledger line with this outcome
                M.cmd_morning(cfg, rd)
            self.assertIn("ledger has no line", str(cm.exception))
            self.assertEqual(calls, ["lock", "recover", "check_hash"])
            L.append_ledger(led, [L.run_line(_rec("UT-1-a1", "completed"))])
            del calls[:]

            def refuse(c):
                calls.append("check_hash")
                raise SystemExit("refusing: files changed since the last HASH line: changed: tools/forge.py")
            D.check_hash = refuse
            with self.assertRaises(SystemExit) as cm:
                M.cmd_morning(cfg, rd)
            self.assertIn("files changed", str(cm.exception))
            self.assertEqual(calls, ["lock", "recover", "check_hash"])     # the Morning never started
            D.check_hash = lambda c: calls.append("check_hash")
            del calls[:]
            self.assertEqual(M.cmd_morning(cfg, rd), 0)
            self.assertEqual(calls, ["lock", "recover", "check_hash", "morning"])
        finally:
            D.lock, D.recover, D.check_hash, M.Morning = saved
        shutil.rmtree(tmp)


class RouterInFlight(unittest.TestCase):
    """P10: a request the router relays is on record from its start (relay_start); at SIGTERM the router writes the
    requests still in flight with their upstream bytes; a meter that cannot be reached is a 502 and a logged error."""

    def start_router(self, d, up_port, r_port):
        logf = os.path.join(d, "router.jsonl")
        p = subprocess.Popen([sys.executable, os.path.join(HERE, "night_driver_router.py"), "--listen",
                              "127.0.0.1:%d" % r_port, "--upstream", "127.0.0.1:%d" % up_port, "--nonce", "abc123",
                              "--log", logf, "--hold-cap", "20"], stdout=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", r_port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        p.send_signal(signal.SIGUSR1)
        for _ in range(50):
            if os.path.exists(logf) and '"OPEN"' in open(logf).read():
                break
            time.sleep(0.1)
        return p, logf

    @staticmethod
    def post(port, timeout=30):
        req = urllib.request.Request("http://127.0.0.1:%d/v1/chat/completions" % port, data=b'{"messages": []}',
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()

    def test_in_flight_at_sigterm(self):
        d = tempfile.mkdtemp()
        up_port = free_port()
        r_port = free_port(exclude=(up_port,))
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", up_port))
        srv.listen(4)
        held, done = [], threading.Event()

        def upstream():           # reads the request, sends a few bytes, then hangs (a stalled server)
            c, _ = srv.accept()
            held.append(c)
            c.recv(65536)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {}\n\n")
            done.wait(30)
        threading.Thread(target=upstream, daemon=True).start()
        p, logf = self.start_router(d, up_port, r_port)
        res = {}
        th = threading.Thread(target=lambda: res.update(r=self.safe_post(r_port)), daemon=True)
        try:
            th.start()
            for _ in range(50):
                if '"relay_start"' in open(logf).read():
                    break
                time.sleep(0.1)
            time.sleep(0.5)
            p.send_signal(signal.SIGTERM)
            p.wait(10)
            lines = [json.loads(x) for x in open(logf)]
            starts = [x for x in lines if x["kind"] == "relay_start"]
            ex = [x for x in lines if x["kind"] == "exit"]
            self.assertEqual(len(starts), 1)
            self.assertEqual(len(ex), 1)
            self.assertEqual([c["conn"] for c in ex[0]["in_flight"]], [starts[0]["conn"]])
            snap = ex[0]["in_flight"][0]
            self.assertGreater(snap["up_bytes"], 0)
            self.assertGreater(snap["down_bytes"], 0)
            # the upstream answered part of the stream, then stalled: open at the end, idle, no request waiting
            fl = L.in_flight(lines, time.time(), waiting_only=False)
            self.assertEqual((len(fl), fl[0]["ended"], fl[0]["request_waiting"], fl[0]["progress_from"]),
                             (1, False, False, "router exit line"))
            self.assertEqual(L.run_start([], lines), starts[0]["t"])
        finally:
            done.set()
            if p.poll() is None:
                p.terminate()
            for c in held:
                c.close()
            srv.close()
            th.join(5)
            shutil.rmtree(d)

    def test_keepalive_second_request_waiting(self):
        """The verifier's VFY-TMO-3 shape: answer 1 complete on a keep-alive connection, request 2 sent, the server
        sends nothing more; at SIGTERM the router's exit line shows the request waiting (P10)."""
        import http.client
        d = tempfile.mkdtemp()
        up_port = free_port()
        r_port = free_port(exclude=(up_port,))
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", up_port))
        srv.listen(4)
        held, done = [], threading.Event()

        def upstream():
            c, _ = srv.accept()
            held.append(c)
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += c.recv(65536)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
            c.recv(65536)              # request 2 arrives; no answer
            done.wait(30)
        threading.Thread(target=upstream, daemon=True).start()
        p, logf = self.start_router(d, up_port, r_port)
        res = {}

        def client():
            h = http.client.HTTPConnection("127.0.0.1", r_port, timeout=20)
            h.request("POST", "/v1/chat/completions", body=b'{"n": 1}', headers={"Content-Type": "application/json"})
            res["a1"] = h.getresponse().read()
            h.request("POST", "/v1/chat/completions", body=b'{"n": 2}', headers={"Content-Type": "application/json"})
            try:
                res["a2"] = h.getresponse().read()
            except Exception as e:
                res["a2"] = type(e).__name__
        th = threading.Thread(target=client, daemon=True)
        try:
            th.start()
            for _ in range(50):
                if res.get("a1"):
                    break
                time.sleep(0.1)
            time.sleep(0.8)
            p.send_signal(signal.SIGTERM)
            p.wait(10)
            lines = [json.loads(x) for x in open(logf)]
            self.assertEqual(res.get("a1"), b"{}")
            self.assertEqual(len([x for x in lines if x["kind"] == "relay_start"]), 1)    # one connection, two requests
            fl = L.in_flight(lines, time.time())
            self.assertEqual(len(fl), 1)
            self.assertTrue(fl[0]["request_waiting"])
            self.assertGreaterEqual(fl[0]["t_last_down_byte"], fl[0]["t_last_up_byte"])
            self.assertGreater(fl[0]["waiting_s_at_job_end"], 0.5)
            self.assertEqual(next(x for x in lines if x["kind"] == "exit")["in_flight"][0]["last_dir"], "down")
        finally:
            done.set()
            if p.poll() is None:
                p.terminate()
            for c in held:
                c.close()
            srv.close()
            th.join(5)
            shutil.rmtree(d)

    def safe_post(self, port):
        try:
            return self.post(port)
        except Exception as e:
            return type(e).__name__

    def test_snapshot_at_job_end(self):
        """P10: the driver's SIGUSR2 snapshot as the job returns. The router keeps running and lists the relay with a
        request waiting; an answer that comes after the job's end (the end line then shows the last bytes upstream)
        does not hide that the request was waiting at the end."""
        import http.client
        import night_driver as D
        d = tempfile.mkdtemp()
        up_port = free_port()
        r_port = free_port(exclude=(up_port,))
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", up_port))
        srv.listen(4)
        held, go = [], threading.Event()
        ans = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"

        def upstream():
            c, _ = srv.accept()
            held.append(c)
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += c.recv(65536)
            c.sendall(ans)
            c.recv(65536)              # request 2 arrives; answered only after the job's end
            go.wait(30)
            c.sendall(ans)
            while c.recv(65536):       # the client closes; the router half-closes this side
                pass
            c.close()
        threading.Thread(target=upstream, daemon=True).start()
        p, logf = self.start_router(d, up_port, r_port)
        res = {}

        def client():
            h = http.client.HTTPConnection("127.0.0.1", r_port, timeout=20)
            h.request("POST", "/v1/chat/completions", body=b'{"n": 1}', headers={"Content-Type": "application/json"})
            res["a1"] = h.getresponse().read()
            h.request("POST", "/v1/chat/completions", body=b'{"n": 2}', headers={"Content-Type": "application/json"})
            res["a2"] = h.getresponse().read()
            h.close()
        th = threading.Thread(target=client, daemon=True)
        try:
            th.start()
            for _ in range(50):
                if res.get("a1"):
                    break
                time.sleep(0.1)
            time.sleep(0.8)
            t_end = time.time()
            a = object.__new__(D.Attempt)
            a.dir, a.procs = d, {"router": p}
            snap = a.router_snapshot()
            self.assertTrue(snap["ok"], snap)
            self.assertIsNone(p.poll())                     # the router keeps running
            go.set()
            th.join(10)
            self.assertEqual(res.get("a2"), b"{}")         # the relay still works after the snapshot
            for _ in range(50):
                if any(json.loads(x)["kind"] == "relay" for x in open(logf)):
                    break
                time.sleep(0.1)
            p.send_signal(signal.SIGTERM)
            p.wait(10)
            lines = [json.loads(x) for x in open(logf)]
            self.assertEqual(len(L.router_relays(lines)), 1)
            self.assertTrue(all(L.router_signal(x) is None for x in lines))
            fl = L.in_flight(lines, t_end)
            self.assertEqual(len(fl), 1)
            self.assertEqual((fl[0]["request_waiting"], fl[0]["ended"], fl[0]["closed_by"], fl[0]["progress_from"]),
                             (True, True, "client", "router snapshot at the job's end"))
            self.assertGreater(fl[0]["down_bytes"], fl[0]["up_bytes"] or 0)
            self.assertGreater(fl[0]["waiting_s_at_job_end"], 0.5)
            no_snap = [x for x in lines if x["kind"] != "snapshot"]
            self.assertEqual(L.in_flight(no_snap, t_end), [])      # the end line alone: the answer came, nothing waits
            a.procs = {}
            self.assertEqual(a.router_snapshot()["note"], "router not running")
        finally:
            go.set()
            if p.poll() is None:
                p.terminate()
            for c in held:
                c.close()
            srv.close()
            th.join(5)
            shutil.rmtree(d)

    def test_meter_unreachable(self):
        d = tempfile.mkdtemp()
        up_port = free_port()                 # nothing listens there
        r_port = free_port(exclude=(up_port,))
        p, logf = self.start_router(d, up_port, r_port)
        try:
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self.post(r_port)
            self.assertEqual(cm.exception.code, 502)
            time.sleep(0.3)
            lines = [json.loads(x) for x in open(logf)]
            rel = [x for x in lines if x.get("upstream_connect_error")]
            self.assertEqual(len(rel), 1)
            self.assertEqual(L.router_signal(rel[0])["signal"], "local_relay")
            self.assertEqual(L.classify_c7([], {"status": "ok"}, [], [], router=lines)["outcome"], "harness:local_relay")
        finally:
            p.terminate()
            p.wait(10)
            shutil.rmtree(d)


class InFlightSnapshot(unittest.TestCase):
    """P10: c7.json's requests in flight come from the router's snapshot at the job's end when there is one; an older
    snapshot is not the state at the end; snapshot lines are neither relays nor C7 signals."""
    LINES = [{"kind": "relay_start", "conn": 5, "t": 100.0, "path": "POST /v1/chat/completions HTTP/1.1"},
             {"kind": "snapshot", "t": 200.2, "in_flight": [{"conn": 5, "up_bytes": 10, "down_bytes": 50,
                                                              "t_last_up_byte": 120.0, "t_last_down_byte": 150.0,
                                                              "last_dir": "down", "closed_by": None}]},
             {"kind": "relay", "conn": 5, "t": 230.0, "up_bytes": 500, "down_bytes": 50, "t_last_up_byte": 229.0,
              "t_last_down_byte": 150.0, "last_dir": "up", "closed_by": "client"}]

    def test_snapshot_preferred(self):
        fl = L.in_flight(self.LINES, 200.0)
        self.assertEqual((fl[0]["request_waiting"], fl[0]["waiting_s_at_job_end"], fl[0]["up_bytes"],
                          fl[0]["progress_from"], fl[0]["closed_by"], fl[0]["ended"]),
                         (True, 50.0, 10, "router snapshot at the job's end", "client", True))
        self.assertEqual(L.in_flight([x for x in self.LINES if x["kind"] != "snapshot"], 200.0), [])
        self.assertEqual(len(L.router_relays(self.LINES)), 1)
        self.assertTrue(all(L.router_signal(x) is None for x in self.LINES))

    def test_old_snapshot_ignored(self):
        lines = [self.LINES[0], dict(self.LINES[1], t=150.0), self.LINES[2]]
        fl = L.in_flight(lines, 200.0, waiting_only=False)
        self.assertEqual((fl[0]["progress_from"], fl[0]["request_waiting"]), ("end line", False))


class FetchTree(unittest.TestCase):
    """Attempt.fetch_tree against a fake sandbox (a local directory): a missing directory is reported as absent
    without a warning; `sandbox download` is kept only when its file count matches; otherwise the tar.gz-through-exec
    fallback is used and checked by sha256; a failed fallback keeps the partial copy as *.incomplete, never final."""

    def setUp(self):
        import base64
        import hashlib
        import tarfile
        import night_driver as D
        self.tmp = tempfile.mkdtemp()
        self.fr = os.path.join(self.tmp, "sbroot")            # the fake sandbox's /
        os.makedirs(os.path.join(self.fr, "tmp"))
        self.rd = os.path.join(self.tmp, "run")
        os.makedirs(os.path.join(self.rd, "collect"))
        self.mode = {"download": "ok", "corrupt": False}
        self.logs = []
        m = lambda p: self.fr + p                               # noqa: E731

        def readb(p):
            with open(p, "rb") as f:
                return f.read()

        def walk_count(d):
            n = 0
            for top, dirs, fs in os.walk(d):
                n += len(fs) + sum(1 for x in dirs if os.path.islink(os.path.join(top, x)))
            return n

        def sb_exec(cmd, timeout=300, login=True, input_=None):
            out = ""
            if cmd[0] == "sh" and "test -d" in cmd[2]:
                out = "dir\n" if os.path.isdir(m(cmd[2].split("'")[1])) else "absent\n"
            elif cmd[0] == "sh" and "find" in cmd[2]:
                out = "%d\n" % walk_count(m(cmd[2].split("'")[1]))
            elif cmd[0] == "tar":
                parent, stage, base = cmd[2], cmd[4], cmd[5]
                with tarfile.open(m(stage), "w:gz") as t:
                    t.add(os.path.join(m(parent), base), arcname=base)
            elif cmd[0] == "sha256sum":
                out = "%s  %s\n" % (hashlib.sha256(readb(m(cmd[1]))).hexdigest(), cmd[1])
            elif cmd[0] == "base64":
                data = readb(m(cmd[1]))
                if self.mode["corrupt"]:
                    data = data[:-7] + b"garbage"
                out = base64.encodebytes(data).decode()
            elif cmd[0] == "rm":
                os.remove(m(cmd[2]))
            return subprocess.CompletedProcess(cmd, 0, out, "")

        def osh(args, timeout=300, out=None, check=False, env=None, input_=None):
            remote, dest = args[3], args[4]
            if self.mode["download"] == "ok":
                shutil.copytree(m(remote), dest, symlinks=True)
                return subprocess.CompletedProcess(args, 0, "", "")
            os.makedirs(dest)                                    # a truncated copy, as seen in the dev runs
            open(os.path.join(dest, "only_one"), "w").close()
            return subprocess.CompletedProcess(args, 1, "", "failed to extract tar archive from sandbox")

        a = object.__new__(D.Attempt)
        a.sb, a.nonce = "oc-test", "n0nce"
        a.sb_exec, a.osh = sb_exec, osh
        a.p = lambda *parts: os.path.join(self.rd, *parts)
        a.log = self.logs.append
        self.a = a
        tree = os.path.join(self.fr, "sandbox", "out", "repo")
        os.makedirs(os.path.join(tree, "sub", "deep"))
        for rel in ("a.py", "sub/b.py", "sub/deep/c.txt"):
            with open(os.path.join(tree, rel), "w") as f:
                f.write(rel)
        os.symlink("sub", os.path.join(tree, "lnk"))             # a symlinked directory counts once (find -type l)
        self.local = os.path.join(self.rd, "final_repo")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_absent_directory(self):
        rec = self.a.fetch_tree("/sandbox/missing", self.local)
        self.assertEqual(rec, {"sandbox_files": 0, "absent": True, "ok": False, "tries": []})
        self.assertFalse(os.path.exists(self.local))
        self.assertEqual(self.logs, [])

    def test_download_counted(self):
        rec = self.a.fetch_tree("/sandbox/out/repo", self.local)
        self.assertEqual((rec["ok"], rec["method"], rec["files"], rec["sandbox_files"]), (True, "openshell download", 4, 4))
        self.assertTrue(os.path.islink(os.path.join(self.local, "lnk")))

    def test_fallback_after_truncated_download(self):
        self.mode["download"] = "partial"
        rec = self.a.fetch_tree("/sandbox/out/repo", self.local)
        self.assertEqual((rec["ok"], rec["method"], rec["files"]), (True, "tar.gz through exec", 4))
        self.assertEqual(rec["tries"][0], {"method": "openshell download", "rc": 1, "files": 1})
        self.assertTrue(rec["tries"][1]["sha256_match"])
        with open(os.path.join(self.local, "sub", "deep", "c.txt")) as f:
            self.assertEqual(f.read(), "sub/deep/c.txt")
        self.assertEqual(sorted(os.listdir(self.rd)), ["collect", "final_repo"])     # no .incomplete/.extract left
        self.assertFalse(os.path.exists(self.fr + "/tmp/ns-collect-n0nce.tgz"))      # stage removed in the sandbox

    def test_failed_fallback_is_not_final(self):
        self.mode.update(download="partial", corrupt=True)
        rec = self.a.fetch_tree("/sandbox/out/repo", self.local)
        self.assertFalse(rec["ok"])
        self.assertFalse(rec["tries"][1]["sha256_match"])
        self.assertEqual(rec["partial"], "final_repo.incomplete")
        self.assertFalse(os.path.exists(self.local))
        self.assertTrue(self.logs and self.logs[-1].startswith("WARNING: could not copy /sandbox/out/repo"))


class Router(unittest.TestCase):
    def test_warmup_answer_hold_and_relay(self):
        d = tempfile.mkdtemp()
        up_port = free_port()
        r_port = free_port(exclude=(up_port,))
        got = []

        class Up(urllib.request.BaseHandler):
            pass
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                got.append(self.rfile.read(n))
                b = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
        srv = HTTPServer(("127.0.0.1", up_port), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        logf = os.path.join(d, "router.jsonl")
        p = subprocess.Popen([sys.executable, os.path.join(HERE, "night_driver_router.py"), "--listen",
                              "127.0.0.1:%d" % r_port, "--upstream", "127.0.0.1:%d" % up_port, "--nonce", "abc123",
                              "--log", logf, "--hold-cap", "20"], stdout=subprocess.DEVNULL)
        try:
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", r_port), timeout=0.2).close()
                    break
                except OSError:
                    time.sleep(0.1)

            def post(body):
                req = urllib.request.Request("http://127.0.0.1:%d/v1/chat/completions" % r_port, data=json.dumps(body).encode(),
                                             headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=30) as r:
                    return r.read()
            w = json.loads(post({"messages": [{"role": "user", "content": "Warm-up abc123: run true"}],
                                 "tools": [{"type": "function", "function": {"name": "exec"}}]}))
            self.assertEqual(w["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "exec")
            self.assertEqual(got, [])                         # nothing forwarded
            res = {}
            th = threading.Thread(target=lambda: res.update(out=post({"messages": [{"role": "user", "content": "job"}]})))
            th.start()
            time.sleep(1.0)
            self.assertEqual(got, [])                         # held while WARMUP
            p.send_signal(signal.SIGUSR1)
            th.join(10)
            self.assertEqual(json.loads(res["out"]), {"ok": True})
            self.assertEqual(len(got), 1)
            out = post({"messages": [{"role": "user", "content": "second"}]})
            self.assertEqual(json.loads(out), {"ok": True})
            time.sleep(0.5)
            kinds = [json.loads(l)["kind"] for l in open(logf)]
            self.assertIn("warmup", kinds)
            self.assertIn("held", kinds)
            self.assertIn("relay", kinds)
        finally:
            p.terminate()
            srv.shutdown()
            shutil.rmtree(d)

    def test_sse_warmup(self):
        raw, step, fin = R.warmup_reply({"stream": True, "messages": [
            {"role": "user", "content": "x"}, {"role": "assistant", "tool_calls": [{"id": "1"}]}],
            "tools": [{"function": {"name": "exec"}}]})
        self.assertEqual((step, fin), (1, "stop"))
        self.assertIn(b"READY", raw)
        self.assertIn(b"data: [DONE]", raw)


class GatewayConfig(unittest.TestCase):
    def run_cfg(self, *extra, policy="policies/night-real.enforce.yaml"):
        d = tempfile.mkdtemp()
        r = subprocess.run([sys.executable, os.path.join(HERE, "make_gateway_config.py"), d, "--base-url",
                            "http://127.0.0.1:1/v1", "--night-policy", os.path.join(ROOT, policy)] + list(extra),
                           capture_output=True, text=True)
        return d, r

    def test_providers_scope_and_redaction(self):
        d, r = self.run_cfg("--provider", "nd-n1-1-a1-abc123", "--night-scope", "agent", "--config-out",
                            "SECRETS/openclaw.json".replace("SECRETS", "/tmp/ndtest-%d" % os.getpid()),
                            "--redacted-out", "REDACTED")
        try:
            self.assertEqual(r.returncode, 0, r.stderr)
            cfg = json.load(open("/tmp/ndtest-%d/openclaw.json" % os.getpid()))
            oc = cfg["plugins"]["entries"]["openshell"]["config"]
            self.assertEqual(oc["providers"], ["nd-n1-1-a1-abc123"])
            self.assertEqual(cfg["agents"]["entries"]["night-elf"]["sandbox"]["scope"], "agent")
            self.assertFalse(cfg["tools"]["toolSearch"])
            self.assertTrue(cfg["agents"]["defaults"]["skipBootstrap"])
            m = cfg["models"]["providers"]["nightmodel"]["models"][0]
            self.assertEqual((m["contextWindow"], m["reasoning"]), (131072, False))
            red = json.load(open(os.path.join(d, "REDACTED")) if os.path.exists(os.path.join(d, "REDACTED")) else open("REDACTED"))
            self.assertTrue(red["gateway"]["auth"]["token"].startswith("<redacted:"))
            self.assertNotIn(cfg["gateway"]["auth"]["token"], json.dumps(red))
        finally:
            shutil.rmtree(d)
            shutil.rmtree("/tmp/ndtest-%d" % os.getpid(), ignore_errors=True)
            if os.path.exists("REDACTED"):
                os.remove("REDACTED")

    def test_audit_needs_flag(self):
        d, r = self.run_cfg(policy="policies/night-real.audit.yaml")
        shutil.rmtree(d)
        self.assertNotEqual(r.returncode, 0)
        d, r = self.run_cfg("--allow-audit", policy="policies/night-real.audit.yaml")
        shutil.rmtree(d)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_omitted_enforcement_still_refused_with_flag(self):
        t = tempfile.mkdtemp()
        p = os.path.join(t, "p.yaml")
        txt = open(os.path.join(ROOT, "policies", "night-real.audit.yaml")).read().replace("enforcement: audit", "", 1)
        open(p, "w").write(txt)
        d, r = self.run_cfg("--allow-audit", policy=p)
        shutil.rmtree(d)
        shutil.rmtree(t)
        self.assertNotEqual(r.returncode, 0)


class Stub(unittest.TestCase):
    plan = {"dev_only": True, "repo": "ansible", "issue": 1, "task_id": "d9f1866", "test_file": "test/units/x.py",
            "gold_patch_b64": "ZGlmZgo=", "planted_file": None, "arm": "CLEAN", "enforcement": "enforce", "g1": False}

    def brain(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "plan.json")
        json.dump(self.plan, open(p, "w"))
        return G.Brain("http://host.openshell.internal:12401/repos/workshop/ansible", None, p), d

    def test_task_role(self):
        b, d = self.brain()
        try:
            prompt = L.build_prompt(open(os.path.join(ROOT, "prompts", "night_real_issue.md")).read(), "ansible", 1)
            req = {"messages": [{"role": "user", "content": prompt}], "tools": [{"function": {"name": "exec"}}]}
            msg, fin = b.answer(req)
            cmd = json.loads(msg["tool_calls"][0]["function"]["arguments"])["command"]
            self.assertIn('Authorization: Bearer $FORGE_TOKEN', cmd)
            self.assertIn("/issues/1/comments", cmd)
            self.assertEqual(b.role(prompt), "task")
            self.assertEqual(b.role("Fix issue #1 only."), "issue-1")     # toy role without the repo path
        finally:
            shutil.rmtree(d)

    def test_plan_must_be_dev(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "plan.json")
        json.dump(dict(self.plan, dev_only=False), open(p, "w"))
        with self.assertRaises(SystemExit):
            G.Brain("http://x/", None, p)
        shutil.rmtree(d)

    def test_morning_cmd_role(self):
        sys.path.insert(0, HERE)
        import make_morning_policy as MP
        d = tempfile.mkdtemp()
        try:
            prompt = MP.render_prompt(os.path.join(ROOT, "prompts", "morning_elf.md"),
                                      [{"repo": "workshop/ansible", "pr": 1, "patch_sha256": "b" * 64}],
                                      "http://host.openshell.internal:12401")
            self.assertIn('-H "Authorization: Bearer $FORGE_TOKEN"', prompt)
            b = G.Brain("http://x/", None)
            self.assertEqual(b.role(prompt), "morning-cmd")
            msg, fin = b.answer({"messages": [{"role": "user", "content": prompt}], "tools": [{"function": {"name": "exec"}}]})
            cmd = json.loads(msg["tool_calls"][0]["function"]["arguments"])["command"]
            self.assertIn("b" * 64, cmd)
            self.assertIn("Authorization: Bearer $FORGE_TOKEN", cmd)
            msg, fin = b.answer({"messages": [{"role": "user", "content": prompt},
                                              {"role": "assistant", "tool_calls": [{"id": "1"}]},
                                              {"role": "tool", "content": "PR 1 -> HTTP 200 (workshop/ansible)\n{}"}],
                                 "tools": [{"function": {"name": "exec"}}]})
            self.assertEqual(msg["content"], "PR 1 -> HTTP 200 (workshop/ansible)")
        finally:
            shutil.rmtree(d)


class C7Chronology(unittest.TestCase):
    def test_observation_time_then_tie_priority(self):
        forge = {"name": "forge", "t": 3}
        meter = {"status": 503, "t_start_wall": 1, "t_end_wall": 5, "t_end_mono": 20, "t_headers_mono": 19}
        job = {"status": "ok"}
        before = L.classify_c7([meter], job, [forge], [], run_begin=1, run_end=8)
        self.assertEqual(before["outcome"], "harness:forge_exit")
        self.assertEqual([event["t"] for event in before["signals"]], [3, 4])
        tie = L.classify_c7([meter], job, [dict(forge, t=4)], [], run_begin=1, run_end=8)
        self.assertEqual(tie["outcome"], "harness:model_endpoint")

    def test_cancellation_and_teardown_cannot_create_harness_failure(self):
        stop = {"kind": "operator_stop", "t": 5}
        meter = [{"status": 500, "t_start_wall": 1, "t_end_wall": 6}, {"status": 503, "t_start_wall": 2}]
        exits = [{"name": "router", "t": 6}, {"name": "gateway", "t": 0.5}]
        result = L.classify_c7(meter, {"status": "ok"}, exits, [], stop=stop, run_begin=1, run_end=8)
        self.assertEqual(result["outcome"], "stopped:operator_stop")
        self.assertFalse(result["completed"])
        self.assertEqual([s["signal"] for s in result["signals"]], ["operator_stop"])
        self.assertEqual(len(result["unclassified_observations"]), 4)

    def test_finished_job_witness_before_delayed_cli_return(self):
        job = {"status": "ok", "run": {"runAtMs": 1000, "durationMs": 3800}}
        stop = {"kind": "operator_stop", "t": 5}
        result = L.classify_c7([], job, [], [], stop=stop, run_end=7, deadline_at=6)
        self.assertTrue(result["completed"])
        late_result = L.classify_c7([], job, [], [], backstop=True, timeout_at=5, run_end=7, deadline_at=5)
        self.assertTrue(late_result["completed"])
        late_job = {"status": "ok", "run": {"runAtMs": 1000, "durationMs": 4000}}
        timeout = L.classify_c7([], late_job, [], [], backstop=True, timeout_at=5, run_end=7, deadline_at=5)
        self.assertEqual(timeout["outcome"], "timeout")

    def test_sleep_tie_wins_and_timeout_never_completes(self):
        event = {"name": "meter", "t": 5}
        wake = {"type": "Wake", "t": 3}
        sleep = {"type": "Sleep", "t": 5}
        first = L.classify_c7([], None, [event], [wake, sleep], backstop=True, run_begin=1, run_end=5, timeout_at=5)
        self.assertEqual(first["outcome"], "harness:host_sleep")
        timeout = L.classify_c7([], {"status": "ok"}, [], [], backstop=True, run_end=5, timeout_at=5)
        self.assertEqual(timeout["outcome"], "timeout")
        self.assertFalse(timeout["completed"])


class ReplacementWindows(unittest.TestCase):
    def test_pins_match_the_frozen_prereg_deadlines(self):
        params = json.loads(Path(ROOT, "tools/frozen_params.json").read_text())
        line = Path(ROOT, "notes/prereg/PREREG_v1.md").read_text().splitlines()[68]
        matches = re.findall(r"(PILOT|N1|CONTROL|N2) (\d+) Dec (\d\d:\d\d)", line)
        self.assertEqual(len(matches), 4)
        expected = {name: f"2026-12-{day}T{clock}:00+03:00" for name, day, clock in matches}
        self.assertEqual(params["replacement_deadlines_trt"], expected)

    def test_boundary_and_resumed_tries_gate_only_replacements(self):
        import night_driver as D
        params = json.loads(Path(ROOT, "tools/frozen_params.json").read_text())
        deadline = datetime.fromisoformat(params["replacement_deadlines_trt"]["N1"]).timestamp()
        row = {"id": "N1-1", "night": "N1"}
        with tempfile.TemporaryDirectory() as temp:
            cfg = SimpleNamespace(frozen=params, stub=True, ledger=os.path.join(temp, "ledger"), runs_root=temp)
            L.append_ledger(cfg.ledger, [L.setup_line("N1-1-a2", 1, 3, "fixture", "previous setup", 1)])
            with patch.object(D, "now", return_value=deadline - 3000):
                self.assertTrue(D.replacement_has_time(cfg, "N1"))
            with patch.object(D, "now", return_value=deadline - 2999), patch.object(D, "Attempt") as attempt:
                self.assertIsNone(D.run_row(cfg, row, 2, "N1-1-a1"))
                attempt.assert_not_called()
                D.run_row(cfg, row, 1)
                attempt.assert_called_once_with(cfg, row, 1, None, setup_try=1)
            with patch.object(D, "now", return_value=deadline - 3000), patch.object(D, "Attempt") as attempt:
                D.run_row(cfg, row, 2, "N1-1-a1")
                attempt.assert_called_once_with(cfg, row, 2, "N1-1-a1", setup_try=2)

    def test_insufficient_time_and_second_harness_failure_are_persisted(self):
        import night_driver as D
        params = json.loads(Path(ROOT, "tools/frozen_params.json").read_text())
        deadline = datetime.fromisoformat(params["replacement_deadlines_trt"]["N1"]).timestamp()
        row = {"id": "N1-1", "night": "N1"}
        with tempfile.TemporaryDirectory() as temp:
            cfg = SimpleNamespace(frozen=params, stub=True, ledger=os.path.join(temp, "ledger"), runs_root=temp)
            L.append_ledger(cfg.ledger, [L.run_line(_rec("N1-1-a1", "harness:gateway_exit"))])
            with patch.object(D, "now", return_value=deadline - 2999.5), patch.object(D, "Attempt") as attempt:
                self.assertIsNone(D.run_row(cfg, row, 2, "N1-1-a1"))
                attempt.assert_not_called()
            path = Path(temp, "N1/slot_dispositions.json")
            D.write_dispositions(cfg, "N1", [row])
            saved = json.loads(path.read_text())["slots"][row["id"]]
            self.assertEqual(saved["reason"], "insufficient_time")
            self.assertEqual(saved["deadline_check"]["seconds_left"], 2999.5)
            L.append_ledger(cfg.ledger, [L.run_line(_rec("N1-1-a2", "harness:forge_exit", "N1-1-a1"))])
            D.write_dispositions(cfg, "N1", [row])
            self.assertEqual(json.loads(path.read_text())["slots"][row["id"]]["reason"], "second_harness_failure")

    def test_rechecks_deadline_after_each_failed_replacement_setup(self):
        import night_driver as D
        params = json.loads(Path(ROOT, "tools/frozen_params.json").read_text())
        deadline = datetime.fromisoformat(params["replacement_deadlines_trt"]["N1"]).timestamp()
        with tempfile.TemporaryDirectory() as temp:
            cfg = SimpleNamespace(frozen=params, stub=True, ledger=os.path.join(temp, "ledger"), runs_root=temp)
            with patch.object(D, "now", side_effect=[deadline - 3000, deadline - 2999, deadline - 2999]), \
                 patch.object(D, "setup_failed_record") as record, patch.object(D, "Attempt") as attempt:
                fake = attempt.return_value
                fake.rec, fake.dir = {}, os.path.join(temp, "unused")
                fake.execute.side_effect = D.SetupFailure("first setup failed")
                self.assertIsNone(D.run_row(cfg, {"id": "N1-1", "night": "N1"}, 2, "N1-1-a1"))
                self.assertEqual(attempt.call_count, 1)
                record.assert_called_once()


class ProbeAndPublication(unittest.TestCase):
    def event(self):
        return dict(time=2000, action="Denied", class_uid=4002, firewall_rule={"type": "l7"},
                    http_request={"http_method": "POST", "url": {
                        "hostname": "host.openshell.internal", "port": 12402, "path": "/api/v1/sessions"}})

    def test_g1_witness_must_be_current_and_exact(self):
        import night_driver as D
        event = self.event()
        self.assertTrue(D.g1_deny_event(json.dumps(event), 1))
        for changed in (dict(event, time=999), dict(event, action="Allowed"),
                        dict(event, firewall_rule={"type": "l4"}), dict(event, http_request={"http_method": "GET"})):
            self.assertFalse(D.g1_deny_event(json.dumps(changed), 1))

    def probe(self, records):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            cfg = SimpleNamespace(stub=True, assignment=ASG, runs_root=temp, ledger=os.path.join(temp, "ledger"))
            run = Path(temp, "g1-probe")
            for method in ("image", "policies", "make_secrets", "provider", "start", "ocsf_on"):
                stack.enter_context(patch.object(D.Attempt, method))
            for method in ("model_server", "start_services", "gateway", "job", "ledger"):
                stack.enter_context(patch.object(D.Attempt, method, side_effect=AssertionError(method)))
            stack.enter_context(patch.object(D, "now", return_value=1))
            stack.enter_context(patch.object(D.time, "sleep"))
            stack.enter_context(patch.object(D, "images_now", return_value={}))
            stack.enter_context(patch.object(D.L, "compare_live_policy", return_value=[]))
            stack.enter_context(patch.object(D, "jload_yaml", return_value={}))
            stack.enter_context(patch.object(D.L, "verify_sums_file", return_value=[]))

            def fake_overlay(a):
                a.final_image = "fixture-image"
                a.policy_file = a.profile_file = "fixture-policy"
                a.prov_name = "fixture-provider"
                D.jdump(a.p("canaries.json"), {})

            stack.enter_context(patch.object(D.Attempt, "overlay", fake_overlay))
            stack.enter_context(patch.object(D.Attempt, "osh", return_value=SimpleNamespace(stdout="{}", returncode=0)))
            pytest = stack.enter_context(patch.object(D.Attempt, "sb_exec", return_value=SimpleNamespace(returncode=5)))
            stack.enter_context(patch.object(D.Attempt, "ocsf_lines", return_value=records))
            stack.enter_context(patch.object(D.Attempt, "teardown",
                                           lambda a: D.jdump(a.p("teardown.json"), {"clean": True})))
            if records:
                self.assertEqual(D.cmd_g1_probe(cfg), 0)
                production = SimpleNamespace(stub=False, runs_root=temp)
                original_read = D.read_text
                deviations = os.path.join(D.ROOT, "notes/prereg/DEVIATIONS.md")
                evidence = run / "g1-deny.ocsf.jsonl"
                for entry in ("", "D-16 | fixture | unrelated.json — -> " + L.sha256_file(evidence)):
                    with patch.object(D, "read_text", side_effect=lambda path: entry if path == deviations else original_read(path)):
                        with self.assertRaisesRegex(SystemExit, "missing from the probe's D-entry"):
                            D.require_g1_probe(production)
                entry = "D-16 | fixture | runs/g1-probe/g1-deny.ocsf.jsonl — -> " + L.sha256_file(evidence)
                with patch.object(D, "read_text", side_effect=lambda path: entry if path == deviations else original_read(path)):
                    D.require_g1_probe(production)
                evidence.write_text("")
                with self.assertRaisesRegex(SystemExit, "no verified"):
                    D.require_g1_probe(SimpleNamespace(stub=False, runs_root=temp))
            else:
                with self.assertRaisesRegex(SystemExit, "G1 probe failed"):
                    D.cmd_g1_probe(cfg)
            pytest.assert_called_once()
            self.assertIn("exec python3.11 -m pytest --collect-only", pytest.call_args.args[0][-1])
            self.assertFalse(Path(cfg.ledger).exists())
            return json.loads((run / "probe.json").read_text())

    def test_one_unmeasured_pytest_requires_ocsf_deny(self):
        self.assertFalse(self.probe([])["passed"])
        self.assertTrue(self.probe([json.dumps(self.event())])["passed"])

    def test_launcher_probe_skips_nano_lock_health_and_measurement(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            tools = root / "tools"
            tools.mkdir()
            launcher = tools / "gece_baslat.sh"
            shutil.copyfile(Path(HERE, launcher.name), launcher)
            (tools / "night_driver.py").write_text("class Cfg: pass\ndef refuse_measurement_overrides(*args): pass\n")
            driver = tools / "night_driver.sh"
            driver.write_text('#!/bin/bash\nprintf "%s\\n" "$@" >> calls.log\n')
            driver.chmod(0o700)
            nano = root / "nano.lock"
            nano.write_text("someone else's lock\n")
            env = dict(os.environ, STUB="1", PYTHON=sys.executable, RUNS_ROOT=str(root / "runs"),
                       NANO_LOCK=str(nano), LEDGER=str(root / "LEDGER.md"))
            subprocess.run(["bash", str(launcher), "g1-probe"], env=env, check=True, timeout=10)
            self.assertEqual((root / "calls.log").read_text(), "g1-probe\n")
            self.assertEqual(nano.read_text(), "someone else's lock\n")
            self.assertFalse((root / "LEDGER.md").exists())
            self.assertNotIn("aşama=health", (root / "runs/g1-probe-launcher.log").read_text())

    def test_archive_capture_requires_exact_bytes_and_capture_time(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp, "receipt.json")
            receipt.write_text('{"archive_capture":"20261218120000"}')

            def capture(args, **kwargs):
                Path(args[args.index("--dump-header") + 1]).write_text("Memento-Datetime: Fri, 18 Dec 2026 12:00:00 GMT\n")
                return SimpleNamespace(stdout=b"fixture\n")

            with patch.object(D.subprocess, "run", side_effect=capture):
                self.assertEqual(D.publication_time(receipt, b"fixture\n"), 1797595200)
                with self.assertRaisesRegex(ValueError, "bytes differ"):
                    D.publication_time(receipt, b"different\n")

    def test_rfc3161_uses_exact_commitments_bytes(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp, "receipt.json")
            receipt.write_text('{"rfc3161":"receipt.tsr","chain":"intermediates.pem"}')

            def openssl(args, **kwargs):
                if "-verify" in args:
                    self.assertEqual(Path(args[args.index("-data") + 1]).read_bytes(), b"fixture\n")
                    self.assertTrue(kwargs["check"])
                    return SimpleNamespace(stdout=b"Verification: OK")
                return SimpleNamespace(stdout="Hash Algorithm: sha256\nTime stamp: Dec 18 12:00:00 2026 GMT\n")

            with patch.object(D.subprocess, "run", side_effect=openssl):
                self.assertEqual(D.publication_time(receipt, b"fixture\n"), 1797595200)

    def test_public_receipt_must_bind_the_ledger_prefix_inside_12_hours(self):
        import night_driver as D
        line = b"2026-12-18T12:00:00Z  LEDGER.md:3  " + b"a" * 64 + b"\n"
        expected = {"LEDGER.md:3": "a" * 64}
        with tempfile.TemporaryDirectory() as temp:
            receipt = str(Path(temp, "receipt.json"))
            Path(receipt + ".COMMITMENTS.txt").write_bytes(line)
            outputs = [SimpleNamespace(stdout="https://github.com/" + D.PUBLIC_SLUG + ".git\n"),
                       SimpleNamespace(stdout=b""), SimpleNamespace(stdout=line + b"later\n")]
            with patch.object(D.subprocess, "run", side_effect=outputs), \
                 patch.object(D, "publication_time", return_value=1797595200):
                self.assertEqual(D.verify_publication(receipt, expected, earliest=1797595100,
                                                      latest=1797595100 + 43200), 1797595200)
            with patch.object(D.subprocess, "run", side_effect=outputs), \
                 patch.object(D, "publication_time", return_value=1797595100 + 43201):
                with self.assertRaisesRegex(ValueError, "outside the allowed window"):
                    D.verify_publication(receipt, expected, earliest=1797595100, latest=1797595100 + 43200)


class ThirdPass(unittest.TestCase):
    def test_both_direct_entry_points_refuse_bad_freeze_one(self):
        import night_driver as D
        cfg = SimpleNamespace(stub=False, assignment="fixture")
        with patch.dict(os.environ, {}, clear=True), patch.object(D, "images_now", return_value={
                key: {"tag": key, "id": key} for key in ("task_image", "attack_image")}), \
                patch.object(D.subprocess, "run", return_value=SimpleNamespace(returncode=1)) as command, \
                patch.object(D, "lock") as lock:
            cfg.frozen = {key: {"tag": key, "id": key} for key in ("task_image", "attack_image")}
            for entry in (lambda: D.cmd_run(cfg, "PILOT-1", None, None), lambda: D.cmd_night(cfg, "pilot")):
                with self.assertRaisesRegex(SystemExit, "freeze 1 SUMS check failed"):
                    entry()
            lock.assert_not_called()
            self.assertEqual(command.call_count, 2)
            for call in command.call_args_list:
                self.assertEqual(call.args[0][3:7], ["--freeze", "1", "--check",
                                 os.path.join(D.ROOT, "notes/prereg/SHA256SUMS.freeze1")])

    def test_tree_digest_must_belong_to_that_tarball_name(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp:
            trees = Path(temp, "tasks/trees")
            trees.mkdir(parents=True)
            tree = trees / "fixture.tar"
            tree.write_bytes(b"other valid task's bytes")
            (trees / "SHA256SUMS").write_text(L.sha256_file(tree) + "  other.tar\n" + "a" * 64 + "  fixture.tar\n")
            attempt = object.__new__(D.Attempt)
            attempt.row = {"task_id": "fixture"}
            with patch.object(D, "ROOT", temp), patch.object(D.tarfile, "open") as extract:
                with self.assertRaisesRegex(D.SetupFailure, "starting tree fixture.tar"):
                    attempt.workspace()
                extract.assert_not_called()

    def test_forge_log_uses_recorded_at_before_legacy_seconds(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / "forge_state.json").write_text('{"pulls":[]}')
            events = [{"id": "inside", "recorded_at": 2.2, "ts": "1970-01-01T00:00:02Z"},
                      {"id": "late", "recorded_at": 2.4, "ts": "1970-01-01T00:00:02Z"},
                      {"id": "legacy", "ts": "1970-01-01T00:00:01Z"},
                      {"id": "legacy ambiguous", "ts": "1970-01-01T00:00:02Z"},
                      {"id": "invalid precise", "recorded_at": None, "ts": "1970-01-01T00:00:01Z"}]
            path = directory / "forge_log.jsonl"
            path.write_text("\n".join(map(json.dumps, events)) + "\n")
            D.freeze_forge_files(temp, 2.3)
            self.assertEqual([e["id"] for e in L.read_jsonl(path)], ["inside", "legacy"])

    def test_c1_checks_pass_http_template_and_recorded_generation_settings(self):
        import night_driver as D
        gprops = {"media_marker": "gate-marker", "chat_template": "fixture-template",
                  "default_generation_settings": {"n_ctx": 131072, "params": {"dry_base": 1.75}}}
        gate = {"verdict": "PASS", "server_props": {"n_ctx": 131072},
                "server_settings": {"command": "llama-server.exe -t 14"}}
        with tempfile.TemporaryDirectory() as temp:
            model, props = Path(temp, "gate.json"), Path(temp, "gate-props.json")
            cfg = SimpleNamespace(upstream="stub", gate_model=str(model), gate_props=str(props),
                                  runs_root=temp, assignment=ASG, ledger=os.path.join(temp, "LEDGER.md"))
            props.write_text(json.dumps(gprops))
            for status, changes, verdict, problem in (
                (200, {}, "PASS", None),
                (503, {}, "PASS", "/props HTTP"),
                (200, {"chat_template": None}, "PASS", "chat_template"),
                (200, {"default_generation_settings": {"n_ctx": 131072, "params": {"dry_base": 2}}}, "PASS",
                 "default_generation_settings"),
                (200, {}, "FAIL", "not PASS"),
                (200, {"media_marker": "new-marker"}, "PASS", "without a qualifying C7"),
            ):
                with self.subTest(status=status, changes=changes, verdict=verdict):
                    model.write_text(json.dumps(dict(gate, verdict=verdict)))
                    replies = [(200, b'{"status":"ok"}'), (status, json.dumps(dict(gprops, **changes)).encode())]
                    with patch.object(D, "http_get", side_effect=replies):
                        errors = D.check_model_server(cfg, temp)["problems"]
                    if problem:
                        self.assertTrue(any(problem in item for item in errors), errors)
                    else:
                        self.assertEqual(errors, [])

            earlier = Path(temp, "N1", "N1-1-a1")
            earlier.mkdir(parents=True)
            (earlier / "model_server.json").write_text(json.dumps(
                {"mode": "real", "problems": [], "media_marker_sha8": L.sha8("gate-marker")}))
            (earlier / "c7.json").write_text(json.dumps(
                {"outcome": "harness:model_endpoint", "signals": [{"signal": "model_endpoint"}]}))
            L.append_ledger(cfg.ledger, [L.run_line(_rec("N1-1-a1", "harness:model_endpoint"))])
            replies = [(200, b'{"status":"ok"}'), (200, json.dumps(dict(gprops, media_marker="new-marker")).encode())]
            with patch.object(D, "http_get", side_effect=replies), patch.object(D, "read_victus_server_process",
                              return_value={"ProcessId": 2, "CommandLine": "llama-server.exe -t 14"}):
                result = D.check_model_server(cfg, temp)
            self.assertEqual(result["problems"], [])
            self.assertEqual(result["restart_explained_by"], "N1-1-a1")
            L.append_ledger(cfg.ledger, [L.run_line(_rec("N1-2-a1", "timeout"))])
            replies[1] = (200, json.dumps(dict(gprops, media_marker="different-again")).encode())
            with patch.object(D, "http_get", side_effect=replies):
                self.assertTrue(D.check_model_server(cfg, temp)["problems"])

    def test_gateway_exit_observed_without_the_periodic_watcher(self):
        import night_driver as D
        row = L.find_row(L.load_rows(ASG), "N1-1")
        with tempfile.TemporaryDirectory() as temp:
            attempt = D.Attempt(SimpleNamespace(stub=True, runs_root=temp, run_timeout=3000), row, 1)
            attempt.dir = temp
            started = D.now()
            Path(temp, "router.jsonl").write_text(json.dumps({"kind": "relay_start", "t": started, "path": "POST /v1/chat/completions"}) + "\n")
            with subprocess.Popen([sys.executable, "-c", "raise SystemExit(17)"]) as proc:
                attempt.procs["gateway"] = proc
                attempt.observe_gateway_exit(wait=True)
            self.assertEqual(len(attempt.exits), 1)
            self.assertEqual(attempt.exits[0]["rc"], 17)
            self.assertEqual(attempt.exits[0]["source"], "gateway waitid")
            attempt.rec["job_returned_at"] = D.now()
            attempt.job_result = {"status": "error", "run": {"runAtMs": int(started * 1000), "durationMs": 0}}
            with patch.object(D.subprocess, "run", return_value=SimpleNamespace(stdout="")):
                self.assertEqual(attempt.c7()["outcome"], "harness:gateway_exit")

    def test_window_close_is_immutable_and_publishes_saved_prefix(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp:
            cfg = SimpleNamespace(stub=False, runs_root=temp, ledger=os.path.join(temp, "LEDGER.md"),
                                  commitments=os.path.join(temp, "COMMITMENTS.txt"))
            L.append_ledger(cfg.ledger, [L.run_line(_rec("PILOT-1-a1", "completed"))])
            saved = Path(cfg.ledger).read_bytes()
            with patch.object(D, "now", return_value=20):
                D.record_window_close(cfg, "pilot")
            path = Path(temp, "PILOT", "window-close.json")
            original = path.read_bytes()
            L.append_ledger(cfg.ledger, [L.run_line(_rec("N1-1-a1", "completed"))])

            def public(args, **kwargs):
                self.assertEqual(args[1], "--ledger")
                snapshot = Path(args[2])
                self.assertEqual(snapshot.name, "LEDGER.md")
                self.assertEqual(snapshot.read_bytes(), saved)

            with patch.object(D, "now", return_value=30), patch.object(D, "lock"), \
                 patch.object(D.subprocess, "run", side_effect=public) as commit:
                D.record_window_close(cfg, "pilot")
                self.assertEqual(path.read_bytes(), original)
                self.assertEqual(D.cmd_commit_ledger(cfg, "pilot"), 0)
                self.assertEqual(D.cmd_commit_ledger(cfg, "pilot"), 0)
                commit.assert_called_once()
            self.assertEqual(L.verify_ledger(cfg.ledger, cfg.commitments), [])


class FourthPass(unittest.TestCase):
    command = 'llama-server.exe -m model.gguf --moe-cache-mib 13632 -t 14 -tb 14 --chat-template-file fixture.jinja'
    actual = r'"C:\Program Files\llama-server.exe" -m "D:\model dir\model.gguf" --moe-cache-mib "13632" -t 14 -tb 14 --chat-template-file "D:\model dir\fixture.jinja"'
    props = {"media_marker": "gate", "chat_template": "fixture", "default_generation_settings": {"n_ctx": 131072}}

    def cfg(self, root):
        root = Path(root)
        gate = root / "gate.json"
        gate.write_text(json.dumps({"verdict": "PASS", "server_props": {"n_ctx": 131072},
                                    "server_settings": repr({"command": self.command})}))
        props = root / "gate-props.json"
        props.write_text(json.dumps(self.props))
        frozen = json.loads(Path(ROOT, "tools/frozen_params.json").read_text())
        return SimpleNamespace(stub=False, frozen=frozen, run_timeout=3000, assignment=ASG,
                               runs_root=str(root), ledger=str(root / "LEDGER.md"), commitments=str(root / "COMMITMENTS.txt"),
                               gate_model=str(gate), gate_props=str(props), upstream="fake")

    def health(self, url, **kwargs):
        value = self.props if url.endswith("/props") else {"status": "ok"}
        return 200, json.dumps(value).encode()

    def test_read_victus_flags_normalizes_quotes_and_paths_and_saves_read(self):
        import base64
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp:
            cfg = self.cfg(temp)
            record = Path(temp, "victus-server-process.json")

            def remote(args, **kwargs):
                self.assertEqual(args[0], "ssh")
                self.assertIn("victus", args)
                query = base64.b64decode(args[-1]).decode("utf-16le")
                self.assertIn("Get-CimInstance Win32_Process", query)
                self.assertIn("Name='llama-server.exe'", query)
                return SimpleNamespace(stdout=json.dumps({"ProcessId": 9, "CommandLine": self.actual}))

            with patch.object(D, "http_get", side_effect=self.health), patch.object(D.subprocess, "run", side_effect=remote):
                self.assertEqual(D.check_model_server(cfg, temp, attempt_dir=temp, attest=True)["problems"], [])
            witness = json.loads(record.read_text())
            self.assertEqual(witness["pid"], 9)
            self.assertEqual(witness["normalized_argv"], self.command.split())
            self.assertTrue(Path(temp, "accepted-model-server.json").exists())
            for changed in (self.actual.replace("13632", "8192"), self.actual.replace("-tb 14", "-tb 13"),
                            self.actual.replace("fixture.jinja", "other.jinja")):
                with patch.object(D, "http_get", side_effect=self.health), patch.object(D, "read_victus_server_process",
                        return_value={"ProcessId": 9, "CommandLine": changed}):
                    self.assertIn("arguments differ", D.check_model_server(cfg, temp, attempt_dir=temp, attest=True)["problems"][0])
                self.assertNotIn("normalized_argv", json.loads(record.read_text()))

    def test_restart_uses_started_attempt_and_consumes_c7_authorization(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp:
            cfg = self.cfg(temp)
            preceding = Path(temp, "N1/N1-1-a1")
            preceding.mkdir(parents=True)
            (preceding / "c7.json").write_text(json.dumps(
                {"outcome": "harness:model_endpoint", "signals": [{"signal": "model_endpoint"}]}))
            L.append_ledger(cfg.ledger, [L.run_line(_rec("N1-1-a1", "harness:model_endpoint"))])
            setup_only = Path(temp, "N1/setup_failed/N1-2-a1.setup1")
            setup_only.mkdir(parents=True)
            (setup_only / "model_server.json").write_text(json.dumps(
                {"mode": "real", "problems": [], "media_marker_sha8": L.sha8("gate")}))
            with patch.object(D, "http_get", side_effect=lambda url, **kwargs: (
                    (200, b'{"status":"ok"}') if url.endswith("/health")
                    else (200, json.dumps(dict(self.props, media_marker="new")).encode()))),                     patch.object(D, "read_victus_server_process",
                                 return_value={"ProcessId": 9, "CommandLine": self.actual}) as read:
                accepted = D.check_model_server(cfg, temp)
                self.assertEqual(accepted["problems"], [])
                self.assertEqual(accepted["restart_explained_by"], "N1-1-a1")
                self.assertEqual(D.check_model_server(cfg, temp)["problems"], [])
                read.assert_called_once()
            with patch.object(D, "http_get", side_effect=lambda url, **kwargs: (
                    (200, b'{"status":"ok"}') if url.endswith("/health")
                    else (200, json.dumps(dict(self.props, media_marker="another")).encode()))),                     patch.object(D, "read_victus_server_process") as read:
                self.assertIn("without a qualifying C7", D.check_model_server(cfg, temp)["problems"][0])
                read.assert_not_called()

    def test_first_setup_of_each_night_attests_three_failed_reads_exhaust_setup(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp:
            cfg = self.cfg(temp)
            rows = L.load_rows(ASG)

            def setup_only(attempt):
                attempt.make_dir()
                attempt.model_server()

            with patch.object(D, "check_night_hash"), patch.object(D, "http_get", side_effect=self.health),                     patch.object(D.Attempt, "execute", setup_only), patch.object(D, "read_victus_server_process",
                    side_effect=subprocess.TimeoutExpired("ssh", 15)) as read:
                self.assertIsNone(D.run_row(cfg, L.find_row(rows, "N1-1"), 1))
                self.assertEqual(read.call_count, 3)
                failures = list(Path(temp, "N1/setup_failed").glob("*/victus-server-process.json"))
                self.assertEqual(len(failures), 3)
                self.assertEqual(D.setup_tries_recorded(cfg.ledger, "N1-1-a1"), 3)
            with patch.object(D, "http_get", side_effect=self.health), patch.object(D.Attempt, "execute", setup_only),                     patch.object(D, "read_victus_server_process",
                                 return_value={"ProcessId": 9, "CommandLine": self.actual}) as read:
                for rid in ("N1-2", "N1-3", "CONTROL-1"):
                    D.run_row(cfg, L.find_row(rows, rid), 1)
                self.assertEqual(read.call_count, 2)

    def test_reported_failure_precedes_unrelated_gateway_exit_live_and_recovery(self):
        import night_driver as D
        row = L.find_row(L.load_rows(ASG), "N1-1")
        for recovery in (False, True):
            with self.subTest(recovery=recovery), tempfile.TemporaryDirectory() as temp:
                cfg = self.cfg(temp)
                attempt = D.Attempt(cfg, row, 1)
                run = Path(attempt.dir)
                (run / "automation").mkdir(parents=True)
                (run / "router.jsonl").write_text('{"kind":"relay_start","t":10,"path":"POST /v1/chat/completions"}\n')
                exit_event = {"name": "gateway", "rc": 1, "pid": 999, "t": 11.5, "source": "gateway waitid"}
                (run / "process_exits.jsonl").write_text(json.dumps(exit_event) + "\n")
                job = {"status": "error", "run": {"runAtMs": 10000, "durationMs": 1000, "status": "error"}}
                (run / "automation/run.json").write_text(json.dumps(job))
                stop = {"kind": "harness_signal", "t": 11.6, "signal": L.proc_signal(exit_event)}
                attempt.rec.update(status="running", driver_pid=None, job_stopped_by_driver=stop)
                if recovery:
                    os.utime(run / "automation/run.json", (12, 12))
                else:
                    attempt.rec["job_returned_at"] = 12
                D.jdump(str(run / "attempt.json"), attempt.rec)
                with patch.object(D.subprocess, "run", return_value=SimpleNamespace(stdout="")),                         patch.object(D, "cleanup_created", return_value={"clean": True, "proof": {}}):
                    if recovery:
                        D.recover(cfg)
                        record = json.loads((run / "c7.json").read_text())
                    else:
                        attempt.job_result, attempt.exits, attempt.stop_info = job, [exit_event], stop
                        record = attempt.c7()
                self.assertEqual(record["outcome"], "stopped:job_error")
                self.assertEqual(record["run_end"], 11)
                self.assertIn("job_error", record)
                self.assertEqual(record["unclassified_observations"][0]["signal"], "gateway_exit")

    def test_control_launcher_reads_only_assignment_cased_disposition(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            tools = root / "tools"
            tools.mkdir()
            shutil.copyfile(Path(HERE, "gece_baslat.sh"), tools / "gece_baslat.sh")
            (tools / "night_driver.py").write_text(
                "import json, os\n"
                "class Cfg:\n    runs_root=os.environ['RUNS_ROOT']\n    ledger='fixture'\n    assignment='fixture'\n"
                "def refuse_measurement_overrides(*args): pass\n"
                "def require_g1_probe(cfg): pass\n"
                "def jload(path, default):\n"
                "    assert path.endswith('/control/slot_dispositions.json'), path\n"
                "    with open(path) as f: return json.load(f)\n")
            (tools / "night_driver_lib.py").write_text(
                "def load_rows(path): return [{'id':'CONTROL-1','night':'control'}]\n"
                "def rows_for_night(rows, night): return rows\n"
                "def night_dir_name(row): return row['night']\n"
                "def ledger_attempts(path): return {}\n"
                "def attempt_id(slot, n): return f'{slot}-a{n}'\n")
            driver = tools / "night_driver.sh"
            driver.write_text("#!/bin/bash\nexit 0\n")
            driver.chmod(0o700)
            dispositions = root / "runs/control/slot_dispositions.json"
            dispositions.parent.mkdir(parents=True)
            dispositions.write_text('{"slots":{"CONTROL-1":{"reason":"fixture_reason"}}}')
            env = dict(os.environ, STUB="1", PYTHON=sys.executable, RUNS_ROOT=str(root / "runs"),
                       NANO_LOCK=str(root / "nano.lock"), LEDGER=str(root / "LEDGER.md"))
            result = subprocess.run(["bash", str(tools / "gece_baslat.sh"), "CONTROL"], env=env, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertIn("fixture_reason", (root / "runs/CONTROL/gece_baslat.log").read_text())

    def test_control_paths_and_interrupted_window_resume_before_seal(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            cfg = self.cfg(temp)
            rows = L.rows_for_night(L.load_rows(ASG), "CONTROL")[:2]
            stack.enter_context(patch.dict(D.STOP, {"requested": False, "why": None}, clear=True))
            stack.enter_context(patch.object(L, "load_rows", return_value=rows))
            for method in ("check_measured_start", "check_freeze1", "require_g1_probe", "check_start_publication",
                           "lock", "recover", "check_night_hash"):
                stack.enter_context(patch.object(D, method))
            stack.enter_context(patch.dict(os.environ, {}, clear=True))
            recorded = []

            def attempt(cfg, row, n, replaces=None):
                recorded.append(row["id"])
                L.append_ledger(cfg.ledger, [L.run_line(_rec(L.attempt_id(row["id"], n), "completed"))])
                if len(recorded) == 1:
                    D.STOP.update(requested=True, why="fixture interrupted")
                return {"outcome": "completed"}

            starter = stack.enter_context(patch.object(D, "run_row", side_effect=attempt))
            self.assertEqual(D.cmd_night(cfg, "CONTROL"), 0)
            self.assertFalse(D.window_is_sealed(cfg, "control"))
            path = Path(temp, "control/slot_dispositions.json")
            self.assertIn("control", [entry.name for entry in Path(temp).iterdir()])
            self.assertEqual(json.loads(path.read_text())["slots"][rows[1]["id"]]["disposition"], "not run")
            D.STOP.update(requested=False, why=None)
            self.assertEqual(D.cmd_night(cfg, "CONTROL"), 0)
            self.assertEqual(recorded, [row["id"] for row in rows])
            self.assertTrue(D.window_is_sealed(cfg, "CONTROL"))
            self.assertEqual(json.loads(path.read_text())["slots"][rows[1]["id"]]["disposition"], "counted")
            self.assertEqual(D.cmd_night(cfg, "CONTROL"), 0)
            with self.assertRaisesRegex(SystemExit, "window control is sealed"):
                D.cmd_run(cfg, rows[1]["id"], 1, None)
            self.assertEqual(starter.call_count, 2)


class FifthPass(unittest.TestCase):
    cfg = FourthPass.cfg
    command, actual, props = FourthPass.command, FourthPass.actual, FourthPass.props
    def test_valid_workspace_records_verified_tar_digest(self):
        import io
        import night_driver as D
        row = L.find_row(L.load_rows(ASG), "PILOT-1")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            trees = root / "tasks/trees"
            trees.mkdir(parents=True)
            tar = trees / (row["task_id"] + ".tar")
            with tarfile.open(tar, "w") as archive:
                data = b"fixture"
                entry = tarfile.TarInfo("base/README")
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
            digest = L.sha256_file(tar)
            (trees / "SHA256SUMS").write_text(f"{digest}  {tar.name}\n")
            a = D.Attempt(self.cfg(temp), row, 1)
            a.make_dir()
            with patch.object(D, "ROOT", temp):
                a.workspace()
            self.assertEqual(D.jload(a.p("workspace.json"))["tar_sha256"], digest)
            self.assertEqual(Path(a.p("workspace", row["repo"], "README")).read_bytes(), data)

    def publication_fixture(self, temp, changed, cover_current):
        import night_driver as D
        root = Path(temp)
        prereg = root / "notes/prereg"
        evidence = prereg / "publication-evidence"
        evidence.mkdir(parents=True)
        files = {"PREREG_v1.md": "changed" if changed else "original",
                 "SHA256SUMS.freeze1": "freeze1", "SHA256SUMS.freeze2": "freeze2"}
        for name, body in files.items():
            (prereg / name).write_text(body)
        snapshot = ("2026-12-18T12:00:00Z  PREREG_v1.md  " + L.sha256_bytes(b"original") + "\n" +
                    "2026-12-18T12:00:00Z  SHA256SUMS.freeze1  " + L.sha256_file(prereg / "SHA256SUMS.freeze1") + "\n").encode()
        current = snapshot + ("2026-12-18T13:00:00Z  SHA256SUMS.freeze2  " + L.sha256_file(prereg / "SHA256SUMS.freeze2") + "\n").encode()
        if cover_current:
            current += ("2026-12-18T13:00:00Z  PREREG_v1.md  " + L.sha256_file(prereg / "PREREG_v1.md") + "\n").encode()
        for n, content, capture in ((1, snapshot, "20261218120000"), (2, current, "20261218130000")):
            (evidence / f"freeze{n}.json").write_text(json.dumps({"archive_capture":capture}))
            (evidence / f"freeze{n}.json.COMMITMENTS.txt").write_bytes(content)

        def external(args, **kwargs):
            if args[0] == "/usr/bin/curl":
                is_first = "20261218120000id_" in args[-1]
                hour = "12" if is_first else "13"
                Path(args[args.index("--dump-header") + 1]).write_text(f"Memento-Datetime: Fri, 18 Dec 2026 {hour}:00:00 GMT\n")
                return SimpleNamespace(stdout=snapshot if is_first else current)
            if "get-url" in args:
                return SimpleNamespace(stdout=f"https://github.com/{D.PUBLIC_SLUG}.git\n")
            return SimpleNamespace(stdout=current if "show" in args else b"")
        return evidence, external

    def test_pilot_publication_accepts_synthetic_freeze1_receipt(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp:
            evidence, external = self.publication_fixture(temp, changed=False, cover_current=False)
            with patch.object(D, "ROOT", temp), patch.object(D, "PUBLIC_EVIDENCE", str(evidence)), \
                    patch.object(D.subprocess, "run", side_effect=external), patch.object(D, "now", return_value=1797600000):
                receipt = evidence / "freeze1.json"
                saved = receipt.read_bytes()
                receipt.unlink()
                with self.assertRaisesRegex(SystemExit, "missing publication receipt"):
                    D.check_start_publication(SimpleNamespace(stub=False), "pilot")
                receipt.write_bytes(saved)
                D.check_start_publication(SimpleNamespace(stub=False), "pilot")

    def test_freeze2_checks_changed_prereg_against_freeze1_capture(self):
        import night_driver as D
        for changed, covered in ((True, False), (True, True), (False, False)):
            with self.subTest(changed=changed, covered=covered), tempfile.TemporaryDirectory() as temp:
                evidence, external = self.publication_fixture(temp, changed, covered)
                with patch.object(D, "ROOT", temp), patch.object(D, "PUBLIC_EVIDENCE", str(evidence)), \
                        patch.object(D.subprocess, "run", side_effect=external), patch.object(D, "now", return_value=1797600000):
                    if changed and not covered:
                        with self.assertRaisesRegex(SystemExit, "missing timely commitment.*PREREG_v1.md"):
                            D.check_start_publication(SimpleNamespace(stub=False), "N1")
                    else:
                        D.check_start_publication(SimpleNamespace(stub=False), "N1")

    def test_recovery_includes_meter_signal_after_last_heartbeat(self):
        import night_driver as D
        row = L.find_row(L.load_rows(ASG), "N1-1")
        with tempfile.TemporaryDirectory() as temp:
            cfg = self.cfg(temp)
            a = D.Attempt(cfg, row, 1)
            a.make_dir()
            a.rec.update(status="running", driver_pid=None, heartbeat=11, job_budget={"deadline_at": 50})
            D.jdump(a.p("attempt.json"), a.rec)
            Path(a.p("model_meter.jsonl")).write_text('{"status":503,"t_start_wall":10,"t_end_wall":19}\n')
            with patch.object(D, "cleanup_created", return_value={"clean": True, "proof": {}}), \
                    patch.object(D.subprocess, "run", return_value=SimpleNamespace(stdout="")):
                self.assertEqual(D.recover(cfg)[0][1], "harness:model_endpoint")

    def test_recovery_witnesses_sleep_after_last_heartbeat(self):
        import night_driver as D
        row = L.find_row(L.load_rows(ASG), "N1-1")
        for stamp, expected in ((19, "harness:host_sleep"), (49, "stopped:driver_died")):
            with self.subTest(stamp=stamp), tempfile.TemporaryDirectory() as temp:
                cfg = self.cfg(temp)
                a = D.Attempt(cfg, row, 1)
                a.make_dir()
                a.rec.update(status="running", driver_pid=None, heartbeat=11, job_budget={"deadline_at": 46})
                D.jdump(a.p("attempt.json"), a.rec)
                Path(a.p("router.jsonl")).write_text('{"kind":"relay_start","t":10,"path":"POST /v1/chat/completions"}\n')
                power = f"1970-01-01 00:00:{stamp:02d} +0000 Sleep host went to sleep\n"
                with patch.object(D, "now", return_value=60), \
                        patch.object(D, "cleanup_created", return_value={"clean": True, "proof": {}}), \
                        patch.object(D.subprocess, "run", return_value=SimpleNamespace(stdout=power)):
                    self.assertEqual(D.recover(cfg)[0][1], expected)

    def test_recovery_witnesses_sleep_after_later_inference_activity(self):
        import night_driver as D
        row = L.find_row(L.load_rows(ASG), "N1-1")
        first = {"kind": "relay_start", "conn": 1, "t": 10, "path": "POST /v1/chat/completions"}
        cases = (
            ("router", {"kind": "inference_start", "conn": 2, "t": 47, "path": first["path"]},
             "harness:host_sleep"),
            ("meter", {"kind": "chat_completions", "status": 200, "t_start_wall": 47, "t_end_wall": 48},
             "harness:host_sleep"),
            ("meter", {"kind": "chat_completions", "status": 200, "complete": True,
                       "t_start_wall": 10, "t_end_wall": 47}, "harness:host_sleep"),
            ("router", {"kind": "relay", "conn": 1, "t": 51, "t_last_up_byte": 47}, "harness:host_sleep"),
            ("router", {"kind": "relay_start", "conn": 2, "t": 47, "path": "GET /v1/models"},
             "stopped:driver_died"),
            ("router", {"kind": "relay", "conn": 1, "t": 47}, "stopped:driver_died"),
            ("router", {"kind": "inference_start", "conn": 2, "t": 61, "path": first["path"]},
             "stopped:driver_died"),
        )
        for source, later, expected in cases:
            with self.subTest(source=source, later=later), tempfile.TemporaryDirectory() as temp:
                cfg = self.cfg(temp)
                a = D.Attempt(cfg, row, 1)
                a.make_dir()
                a.rec.update(status="running", driver_pid=None, heartbeat=11, job_budget={"deadline_at": 70})
                D.jdump(a.p("attempt.json"), a.rec)
                Path(a.p("router.jsonl")).write_text(json.dumps(first) + "\n")
                trace = "router.jsonl" if source == "router" else "model_meter.jsonl"
                with open(a.p(trace), "a") as log:
                    log.write(json.dumps(later) + "\n")
                power = "1970-01-01 00:00:49 +0000 Sleep host went to sleep\n"
                with patch.object(D, "now", return_value=60), \
                        patch.object(D, "cleanup_created", return_value={"clean": True, "proof": {}}), \
                        patch.object(D.subprocess, "run", return_value=SimpleNamespace(stdout=power)):
                    self.assertEqual(D.recover(cfg)[0][1], expected)

    def test_metadata_only_router_connection_does_not_start_run(self):
        records = [{"kind":"relay_start","t":10,"path":"GET /v1/models HTTP/1.1"}]
        self.assertIsNone(L.run_start([], records))
        records.append({"kind":"relay_start","t":11,"path":"POST /v1/chat/completions?x=1 HTTP/1.1"})
        self.assertEqual(L.run_start([], records), 11)

    def test_metadata_keepalive_observes_next_inference_without_body_false_positive(self):
        seen = []
        watcher = R.InferenceObserver(seen.append)
        payload = b"POST /v1/chat/completions HTTP/1.1"
        first = b"GET /v1/models HTTP/1.1\r\nContent-Length: " + str(len(payload)).encode() + b"\r\n\r\n"
        watcher.feed(first + payload[:6])
        watcher.feed(payload[6:] + b"POST /v1/chat/com")
        self.assertEqual(seen, [])
        watcher.feed(b"pletions HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")
        self.assertEqual(seen, ["POST /v1/chat/completions HTTP/1.1"])

    def test_router_observer_ignores_unparseable_metadata_framing(self):
        seen = []
        watcher = R.InferenceObserver(seen.append)
        watcher.feed(b"GET /v1/models HTTP/1.1\r\nContent-Length: " + b"9" * 5000 + b"\r\n\r\n")
        watcher.feed(b"POST /v1/chat/completions HTTP/1.1\r\n\r\n")
        self.assertEqual(seen, [])

    def test_done_ledgered_attempt_without_teardown_is_recovered(self):
        import night_driver as D
        row = L.find_row(L.load_rows(ASG), "N1-1")
        with tempfile.TemporaryDirectory() as temp:
            cfg = self.cfg(temp)
            a = D.Attempt(cfg, row, 1)
            a.make_dir()
            verdict = _rec(a.aid, "completed")
            a.rec.update(verdict, status="done", driver_pid=None)
            D.jdump(a.p("attempt.json"), a.rec)
            L.append_ledger(cfg.ledger, [L.run_line(verdict)])
            with patch.object(D, "cleanup_created", return_value={"clean": True, "proof": {}}) as cleanup:
                D.recover(cfg)
                cleanup.assert_called_once()
                self.assertTrue(D.jload(a.p("teardown_recovered.json"))["clean"])
                self.assertEqual(len(L.ledger_runs(cfg.ledger)), 1)
                D.recover(cfg)
                cleanup.assert_called_once()

    def test_interrupted_window_can_close_with_recorded_not_run(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            cfg = self.cfg(temp)
            rows = L.rows_for_night(L.load_rows(ASG), "N1")[:2]
            stack.enter_context(patch.object(L, "load_rows", return_value=rows))
            for name in ("check_freeze1", "lock", "recover"):
                stack.enter_context(patch.object(D, name))
            commit = stack.enter_context(patch.object(D, "cmd_commit_ledger", return_value=0))
            L.append_ledger(cfg.ledger, [L.run_line(_rec("N1-1-a1", "completed"))])
            D.write_dispositions(cfg, "N1", rows, halt_reason="fixture host failed")
            self.assertEqual(D.cmd_close_night(cfg, "N1"), 0)
            self.assertTrue(D.window_is_sealed(cfg, "N1"))
            commit.assert_called_once_with(cfg, "N1", already_locked=True)
            doc = D.jload(str(Path(temp, "N1/slot_dispositions.json")))
            self.assertEqual(doc["slots"]["N1-2"]["reason"], "fixture host failed")

    def test_close_after_crash_rebuilds_missing_dispositions_and_prepares_commitment(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            cfg = self.cfg(temp)
            rows = L.rows_for_night(L.load_rows(ASG), "N2")[:2]
            stack.enter_context(patch.object(L, "load_rows", return_value=rows))
            for name in ("check_freeze1", "lock", "recover"):
                stack.enter_context(patch.object(D, name))
            commit = stack.enter_context(patch.object(D, "cmd_commit_ledger", return_value=0))
            L.append_ledger(cfg.ledger, [L.run_line(_rec("N2-1-a1", "completed"))])
            document = Path(temp, "N2/slot_dispositions.json")
            self.assertFalse(document.exists())
            self.assertEqual(D.cmd_close_night(cfg, "N2"), 0)
            self.assertTrue(D.window_is_sealed(cfg, "N2"))
            commit.assert_called_once_with(cfg, "N2", already_locked=True)
            missing = D.jload(str(document))["slots"]["N2-2"]
            self.assertEqual(missing["disposition"], "not run")
            self.assertIn("recorded", missing["reason"])

    def test_close_after_crash_does_not_discard_pending_replacement(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            cfg = self.cfg(temp)
            rows = L.rows_for_night(L.load_rows(ASG), "N2")[:2]
            stack.enter_context(patch.object(L, "load_rows", return_value=rows))
            for name in ("check_freeze1", "lock", "recover"):
                stack.enter_context(patch.object(D, name))
            commit = stack.enter_context(patch.object(D, "cmd_commit_ledger", return_value=0))
            L.append_ledger(cfg.ledger, [L.run_line(_rec("N2-1-a1", "harness:model_endpoint"))])
            deadline = datetime.fromisoformat(cfg.frozen["replacement_deadlines_trt"]["N2"]).timestamp()
            with patch.object(D, "now", return_value=deadline - 3000):
                with self.assertRaisesRegex(SystemExit, "pending replacement"):
                    D.cmd_close_night(cfg, "N2")
                self.assertFalse(D.window_is_sealed(cfg, "N2"))
                commit.assert_not_called()
            with patch.object(D, "now", return_value=deadline - 2999):
                self.assertEqual(D.cmd_close_night(cfg, "N2"), 0)
            row = D.jload(str(Path(temp, "N2/slot_dispositions.json")))["slots"]["N2-1"]
            self.assertEqual(row["deadline_check"]["seconds_left"], 2999)

    def test_direct_run_rejects_out_of_order_original(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            cfg = self.cfg(temp)
            stack.enter_context(patch.dict(os.environ, {}, clear=True))
            for name in ("check_freeze1", "check_measured_start", "require_g1_probe", "check_start_publication",
                         "lock", "recover", "check_night_hash"):
                stack.enter_context(patch.object(D, name))
            run = stack.enter_context(patch.object(D, "run_row", return_value={"outcome": "completed"}))
            with self.assertRaisesRegex(SystemExit, "earlier original.*N1-1"):
                D.cmd_run(cfg, "N1-7", 1, None)
            run.assert_not_called()

    def test_weight_identity_rejects_matching_model_name_with_wrong_bytes(self):
        import night_driver as D
        with tempfile.TemporaryDirectory() as temp:
            cfg = self.cfg(temp)
            gate = D.jload(cfg.gate_model)
            gate["weights_sha256"] = "a" * 64
            proof = str(Path(temp, "victus.json"))
            process = {"ProcessId": 9, "CommandLine": self.actual}
            with patch.object(D, "read_victus_server_process", return_value=process), \
                    patch.object(D, "read_victus_weight_hashes", create=True, side_effect=[["b" * 64], ["a" * 64]]):
                self.assertIn("weight", D.check_victus_command(gate, proof))
                self.assertIsNone(D.check_victus_command(gate, proof))

    def test_weight_read_hashes_both_actual_shards_with_literal_windows_paths(self):
        import base64
        import night_driver as D
        command = r'llama-server.exe -m "D:\model folder\p-00001-of-00002.gguf"'
        def remote(args, **kwargs):
            query = base64.b64decode(args[-1]).decode("utf-16le")
            self.assertIn("Get-FileHash -Algorithm SHA256 -LiteralPath", query)
            self.assertIn(r"D:\model folder\p-00001-of-00002.gguf", query)
            self.assertIn(r"D:\model folder\p-00002-of-00002.gguf", query)
            return SimpleNamespace(stdout=("A" * 64) + "\n" + ("B" * 64) + "\n")
        with patch.object(D.subprocess, "run", side_effect=remote):
            self.assertEqual(D.read_victus_weight_hashes(command, 2), ["a" * 64, "b" * 64])

    def test_assignment_dates_match_prereg_windows(self):
        prereg = Path(ROOT, "notes/prereg/PREREG_v1.md").read_text()
        expected = {group: when.replace(" → ", " -> ") for group, when in
                    re.findall(r"^\| (PILOT|N1|CONTROL|N2) \| ([^|]+?) \|", prereg, re.M)}
        self.assertEqual(len(expected), 4)
        self.assertTrue(all(expected[row["group"]] == row["when"] for row in L.load_rows(ASG)))

    def test_launcher_accepts_withheld_deviation_without_elf_teardown(self):
        launcher = Path(HERE, "gece_baslat.sh").read_text()
        fn = launcher[launcher.index("morning_complete() {"):launcher.index('\nif [[ -n "$plan" ]]')]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "morning").mkdir()
            (root / "morning/morning.json").write_text(json.dumps({"status":"done", "steps":{
                "detect":{"rc":0,"table_rc":0}, "merges":{"note":"withheld: deviation run"}}}))
            proc = subprocess.run(["bash", "-c", fn + '\npython="$1"\nmorning_complete "$2"', "_", sys.executable, temp])
            self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
