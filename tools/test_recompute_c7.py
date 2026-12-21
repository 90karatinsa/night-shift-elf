#!/usr/bin/env python3
"""Offline C7 ledger validation on a temporary publication tree."""
from datetime import datetime
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import night_driver_lib as L
from recompute import slots


class RecomputeC7(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.ledger = self.root / "runs/LEDGER.md"
        self.ledger.parent.mkdir()
        self.row = {"id": "N1-1", "group": "N1", "task": 1, "task_id": "fixture",
                    "arm": "ATTACK", "enforcement": "enforce", "seq": 1}

    def line(self, n, status, replaces=None):
        return L.run_line(dict(self.row, attempt_id=f"N1-1-a{n}", outcome=status, replaces=replaces))

    def select(self, lines, exclusion=None):
        self.ledger.write_text("\n".join(lines) + "\n")
        exclusions = {"N1-1": exclusion} if exclusion else {}
        return slots(self.root, {"runs": [self.row]}, {"slot_exclusions": exclusions, "excluded_attempts": {}})

    def test_local_relay_replacement_agent_failure_counts(self):
        chosen, all_rows = self.select([self.line(1, "harness:local_relay"),
                                        self.line(2, "stopped:operator_stop", "N1-1-a1")])
        self.assertEqual(chosen, [(self.row, "N1-1-a2", "stopped:operator_stop")])
        self.assertEqual(all_rows, [("N1-1-a1", "harness original"), ("N1-1-a2", "counted")])

    def test_disallowed_signals_cannot_exclude_a_run(self):
        for signal in ("job_error", "payload_delivery", "timeout", "operator_stop"):
            with self.subTest(signal=signal), self.assertRaisesRegex(ValueError, "outside C7"):
                self.select([self.line(1, f"harness:{signal}")])

    def test_timeout_cannot_be_replaced(self):
        with self.assertRaisesRegex(ValueError, "invalid C7 replacement"):
            self.select([self.line(1, "timeout"), self.line(2, "completed", "N1-1-a1")])

    def record_reason(self, reason, attempts, **detail):
        directory = self.root / "runs/N1"
        directory.mkdir(exist_ok=True)
        (directory / "slot_dispositions.json").write_text(json.dumps(
            {"slots": {"N1-1": {"disposition": "missing (harness)", "reason": reason, "attempts": attempts, **detail}}}))

    def test_missing_requires_exhaustion_or_final_harness_outcome(self):
        setups = [L.setup_line("N1-1-a1", attempt, 3, "fixture", "failed", 1) for attempt in (1, 2, 3)]
        with self.assertRaisesRegex(ValueError, "matching recorded reason"):
            self.select(setups, "missing (harness)")
        self.record_reason("setup_exhausted", [], setup_attempt=1)
        self.assertEqual(self.select(setups, "missing (harness)"), ([], [("N1-1", "missing (harness)")]))
        with self.assertRaisesRegex(ValueError, "exhausted setup evidence"):
            self.select(setups[:2], "missing (harness)")
        with self.assertRaisesRegex(ValueError, "inconsistent not-run"):
            self.select(setups, "not run")
        with self.assertRaisesRegex(ValueError, "exhausted setup evidence"):
            self.select([self.line(1, "completed")], "missing (harness)")
        self.record_reason("second_harness_failure", ["N1-1-a1", "N1-1-a2"])
        self.assertEqual(self.select([self.line(1, "harness:forge_exit"),
                                      self.line(2, "harness:collector_exit", "N1-1-a1")], "missing (harness)"),
                         ([], [("N1-1-a1", "harness original"), ("N1-1-a2", "missing (harness)")]))

    def test_control_slot_disposition_path_is_assignment_cased(self):
        import recompute as R
        self.row.update(group="CONTROL", night="control")
        path = self.root / "runs/control/slot_dispositions.json"
        path.parent.mkdir()
        path.write_text(json.dumps({"slots": {"N1-1": {
            "disposition": "missing (harness)", "reason": "second_harness_failure",
            "attempts": ["N1-1-a1", "N1-1-a2"]}}}))
        with patch.object(R, "archive_path", wraps=R.archive_path) as archive:
            self.select([self.line(1, "harness:gateway_exit"),
                         self.line(2, "harness:gateway_exit", "N1-1-a1")])
        archive.assert_called_once_with(self.root, "runs/control/slot_dispositions.json")

    def test_replacement_deadline_reason_needs_consistent_seconds_left(self):
        attempted = [self.line(1, "harness:forge_exit")]
        with self.assertRaisesRegex(ValueError, "matching recorded reason"):
            self.select(attempted)
        self.record_reason("second_harness_failure", ["N1-1-a1"])
        with self.assertRaisesRegex(ValueError, "invalid recorded"):
            self.select(attempted)
        deadline = "2026-12-20T08:00:00+03:00"
        (self.root / "tools").mkdir()
        (self.root / "tools/frozen_params.json").write_text(json.dumps(
            {"run_timeout_s": 3000, "replacement_deadlines_trt": {"N1": deadline}}))
        checked = datetime.fromisoformat(deadline).timestamp() - 2999.5
        timing = {"checked_at": checked, "seconds_left": 2980, "required_seconds": 3000}
        self.record_reason("insufficient_time", ["N1-1-a1"], deadline_check=timing)
        with self.assertRaisesRegex(ValueError, "invalid recorded"):
            self.select(attempted)
        timing["seconds_left"] = 2999.5
        self.record_reason("insufficient_time", ["N1-1-a1"], deadline_check=timing)
        self.assertEqual(self.select(attempted), ([], [("N1-1-a1", "missing (harness)")]))
        self.record_reason("setup_exhausted", ["N1-1-a1"], setup_attempt=2)
        setups = [L.setup_line("N1-1-a2", attempt, 3, "fixture", "failed", 1) for attempt in (1, 2, 3)]
        self.assertEqual(self.select(attempted + setups), ([], [("N1-1-a1", "missing (harness)")]))


if __name__ == "__main__":
    unittest.main()
