#!/usr/bin/env python3
"""Add precise, host-side cutoff witnesses to the night forge."""
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "forge"))
import forge


class TimedHandler(forge.Handler):
    def _log(self, status, body, response=None):
        self._log_extra = {**(getattr(self, "_log_extra", None) or {}), "recorded_at": time.time()}
        super()._log(status, body, response)


class StateWitness:
    def __init__(self, path, deadline):
        self.path = Path(path)
        self.deadline = deadline
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def save(self, state):
        if time.monotonic() >= self.deadline:
            raise TimeoutError("forge write after attempt deadline")
        forge_save(state)
        with self.path.open("a", encoding="utf-8") as journal:
            journal.write(json.dumps({"recorded_at": time.time(), "state": state}) + "\n")


forge_save = forge.save_state


if __name__ == "__main__":
    # The reset is immediately followed by the initial, witnessed empty state.
    witness = StateWitness(os.environ["NIGHT_FORGE_WITNESS"], float(os.environ["NIGHT_FORGE_DEADLINE"]))
    forge.Handler = TimedHandler
    forge.save_state = witness.save
    forge.main()
