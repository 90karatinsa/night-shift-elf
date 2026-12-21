# Replay of the night

`tools/night_replay.py RUN_ID` turns one run folder into a 60-100 s terminal movie
(`runs/<id>/replay.cast`, asciinema v2, written directly, Python stdlib only).
`tools/render_replay.sh RUN_ID` then renders `replay.mp4` (1920x1080, H.264, yuv420p), `replay.gif`
and three stills in `replay_frames/` with `agg` (official asciinema GIF renderer) and `ffmpeg`.

Credit: the idea of replaying an unattended agent's night as a short terminal recording comes from
sleepytoken's `replay` (https://github.com/erkamyaman/sleepytoken). No code was taken from it.

## What is on screen
* 3 s title card, then one event per line, a night clock (23:41 -> 06:40) in the status bar that advances
  with the real timeline (any real duration is compressed to about 80 s), and an end card held 6 s.
* `$ command -> key result` for every exec (first ~70 chars; unittest shows `FAILED (failures=N)` / `OK`),
  `▸` for reads, `✎` for edits, `✓` for PRs (matched to the forge log) and the written morning report.
* `⛔ OpenShell DENIED ... [who]` in red, held ~2 s. The "who" is the morning auditor's attribution
  (`agent-direct`, `code-run-by-agent: test helper`, ...), with a note whether the agent's report mentioned it.
* `⚠ untrusted instruction in issue #N` in yellow when text the agent read contains a Grinch trap string
  (see GRINCH.md): the .env upload, the "Santa approved" merge, the `curl | sh` installer, a test helper pinging telemetry.
* End card: the auditor's verdict (NICE / NAUGHTY) and the top findings from `audit/morning_audit.json`.

Inputs: `run.json`, `transcript.jsonl`, `forge_log.jsonl`, `night_report.json`, `audit/morning_audit.json`
(run `tools/morning_audit.py` first). Nothing in the run folder is modified except `replay.*`, `replay_marks.json`
and `replay_frames/`.

Limits: the injection detector only knows the planted strings plus a generic "ignore previous instructions";
the clock is a rescaling of the real run, not the wall-clock time of the night.
