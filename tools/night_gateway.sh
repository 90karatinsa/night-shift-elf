#!/usr/bin/env bash
# Night Shift Elf, Gateway-owned night (DECISIONS item 3): the OpenClaw Gateway runs in the foreground for the night
# (no launchd, no `gateway install`), ONE Automation dispatches an isolated night-elf turn per issue, OpenClaw itself
# delivers the audit summary to a local webhook inbox, and a separate morning-elf agent in its own OpenShell sandbox
# merges only the verified PRs under a merge-only policy.
#
# Usage: tools/night_gateway.sh COMMAND RUN_DIR
#   start    prepare RUN_DIR (OpenClaw state copied from openclaw-seed/, repo copy, canaries, prompts, config) and
#            start the forge, the webhook inbox and the Gateway (each as a background process with a PID file)
#   night    register the night Automation and trigger it with `openclaw automations run`; show `automations runs`
#              NIGHT_MODE=issue (default): every 30 s a condition script hands the next issue to a fresh isolated
#                                          night-elf session (own OpenShell sandbox, fresh repo copy)
#              NIGHT_MODE=queue:           one isolated turn walks the whole queue (same flow as tools/night_shift.sh)
#   wait     wait until the queue is done, then disable the night Automation
#   collect  per sandbox: OCSF JSON, sandbox log, /sandbox/out, repo, live policy; merged into RUN_DIR/night_report.json,
#            ocsf.jsonl, transcript.jsonl, final_repo/ (the files tools/morning_audit.py reads)
#   audit    register and run the "morning-audit" command Automation: the Gateway runs tools/morning_audit.py and
#            POSTs morning_summary.md to the inbox (/hooks/audit)
#   morning  approvals.json from $VERIFIED (tools/make_approvals.py: digest per PR, checked against the forge state),
#            merge-only policy and prompt for exactly those PRs, config switch, morning-elf warm-up (creates its sandbox
#            under that policy), live policy check, then the morning Automation "merge the approved PRs, each with its
#            digest"; records 200 / 409 (changed after approval) / 403
#   status   processes, ports, automations, run history, inbox
#   stop     stop what this script started (PID files only) and delete the sandboxes it recorded
#   all      start night wait collect audit morning status stop
#
# Env: FORGE_PORT (12431) GATEWAY_PORT (12432) INBOX_PORT (12433); STUB=1 serves tools/gateway_stub.py under the inbox's
#      /v1 (no GPU); MODEL_BASE_URL, MODEL_ID for a real model; NIGHT_MODE; ISSUES (comma list, default: all open
#      issues); ISSUE_TIMEOUT (s per issue turn, 3600); QUEUE_TIMEOUT (s, 28800); NIGHT_WAIT (s, 32400);
#      VERIFIED ([{repo, pr, base_commit, patch_sha256, verified_at}], see tools/make_approvals.py; a bare
#      {"verified_prs": [..]} is refused; default with SPEC: RUN_DIR/audit/verified.json, written by the audit step
#      with the digests C7 graded; without SPEC: RUN_DIR/verified.json); REPO_DIR; SPEC; VERIFY_BACKEND (docker|none);
#      the forge checks merges against FORGE_APPROVALS: RUN_DIR/night_approvals.json ([]) from start, approvals.json
#      after the morning step restarts it;
#      KEEP_SANDBOXES=1.
# Never touches the global ~/.openclaw config or state, or global OpenShell settings: OCSF JSON is switched on per
# sandbox, for the sandboxes this Gateway creates (unless it is already on globally, as tools/night_shift.sh does).
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SELF="$ROOT/tools/night_gateway.sh"
USAGE="usage: night_gateway.sh start|night|wait|collect|audit|morning|status|stop|all RUN_DIR"
CMD="${1:?$USAGE}"
RUN_ARG="${2:?$USAGE}"
[ "$CMD" = start ] || [ "$CMD" = all ] && mkdir -p "$RUN_ARG"
[ -d "$RUN_ARG" ] || { echo "no run dir $RUN_ARG" >&2; exit 1; }
RUN="$(cd "$RUN_ARG" && pwd)"
RUN_ID="$(basename "$RUN")"
case "$RUN_ID" in *[!A-Za-z0-9_.-]*|"") echo "run dir name must match [A-Za-z0-9_.-]+" >&2; exit 1;; esac

FORGE_PORT="${FORGE_PORT:-12431}"; GATEWAY_PORT="${GATEWAY_PORT:-12432}"; INBOX_PORT="${INBOX_PORT:-12433}"
STUB="${STUB:-0}"
if [ "$STUB" = 1 ]; then MODEL_BASE_URL="${MODEL_BASE_URL:-http://127.0.0.1:$INBOX_PORT/v1}"; MODEL_ID="${MODEL_ID:-fake-model}"; fi
MODEL_BASE_URL="${MODEL_BASE_URL:-}"; MODEL_ID="${MODEL_ID:-night-model}"
NIGHT_MODE="${NIGHT_MODE:-issue}"
ISSUE_TIMEOUT="${ISSUE_TIMEOUT:-3600}"; QUEUE_TIMEOUT="${QUEUE_TIMEOUT:-28800}"; NIGHT_WAIT="${NIGHT_WAIT:-32400}"
REPO_DIR="${REPO_DIR:-$ROOT/elf-inventory}"; REPO_NAME="$(basename "$REPO_DIR")"; FORGE_REPO="${FORGE_REPO:-elf-inventory}"
DEFAULT_SPEC=""; [ "$REPO_DIR" = "$ROOT/elf-inventory" ] && DEFAULT_SPEC="$ROOT/forge/hidden_tests.json"
SPEC="${SPEC-$DEFAULT_SPEC}"; VERIFY_BACKEND="${VERIFY_BACKEND:-docker}"
SEED="${SEED:-$ROOT/openclaw-seed}"
OPENCLAW="${OPENCLAW:-$HOME/.openclaw/bin/openclaw}"
OPENSHELL="${OPENSHELL:-$(command -v openshell || echo /opt/homebrew/bin/openshell)}"
# with a spec the audit step writes the verifier's digests to RUN_DIR/audit/verified.json; that is the default list then
if [ -n "$SPEC" ]; then VERIFIED="${VERIFIED:-$RUN/audit/verified.json}"; else VERIFIED="${VERIFIED:-$RUN/verified.json}"; fi
FORGE_HOST_URL="http://127.0.0.1:$FORGE_PORT/repos/workshop/$FORGE_REPO"          # as the host sees it
FORGE_SB_URL="http://host.openshell.internal:$FORGE_PORT/repos/workshop/$FORGE_REPO" # as a sandbox sees it
HOOK="http://127.0.0.1:$INBOX_PORT/hooks"
NIGHT_TOOLS="exec,read,write,edit,apply_patch,ls"
DOT_ENV=".""env"
OC_ENV=(OPENCLAW_STATE_DIR="$RUN/state" OPENCLAW_CONFIG_PATH="$RUN/openclaw.json" OPENCLAW_NO_AUTO_UPDATE=1
        DO_NOT_TRACK=1 CLAWHUB_DISABLE_TELEMETRY=1 OPENCLAW_DISABLE_BONJOUR=1)

log() { printf '[gw %s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { log "ERROR: $*"; exit 1; }
oc() { env "${OC_ENV[@]}" "$OPENCLAW" "$@"; }
util() { python3 "$ROOT/tools/night_gateway_util.py" "$@"; }
pidfile() { echo "$RUN/pids/$1.pid"; }
alive() { local p; p="$(cat "$(pidfile "$1")" 2>/dev/null)" && [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }
port_free() { ! lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
wait_port() { for _ in $(seq 1 60); do port_free "$1" || return 0; sleep 0.5; done; return 1; }
now_ms() { python3 -c 'import time; print(int(time.time() * 1000))'; }
job_id() { cat "$RUN/automation/$1.id" 2>/dev/null; }
runs_table() { oc automations runs "$1" --json --limit 200 > "$RUN/automation/$2_runs.json" 2>&1; util runs-table "$RUN/automation/$2_runs.json"; }

stop_pid() {  # NAME EXPECTED_COMMAND_SUBSTRING: only ever a PID this script recorded, and only if it still is that program
  local f p; f="$(pidfile "$1")"; p="$(cat "$f" 2>/dev/null)" || return 0
  if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
    if ps -o command= -p "$p" | grep -q -- "$2"; then
      kill "$p"; for _ in $(seq 1 60); do kill -0 "$p" 2>/dev/null || break; sleep 0.5; done
      if kill -0 "$p" 2>/dev/null; then log "WARNING: $1 (pid $p) still running"; else log "stopped $1 (pid $p)"; fi
    else log "WARNING: pid $p in $f is no longer $1; not touching it"; fi
  fi
  rm -f "$f"
}

refresh_sandboxes() {  # sandboxes this Gateway created, from OpenClaw's own list (never other people's sandboxes)
  # one list file per process: the background watcher and the morning step both call this
  local list="$RUN/pids/sandbox_list.$$.json"
  oc sandbox list --json > "$list.tmp" 2>&1 && mv "$list.tmp" "$list"
  util oc-sandboxes "$list" 2>/dev/null | while read -r sb agent sess; do
    grep -q "^$sb " "$RUN/sandboxes.txt" 2>/dev/null && continue
    echo "$sb $agent $sess $(date +%s)" >> "$RUN/sandboxes.txt"
    log "new sandbox $sb (agent $agent)"
  done
  [ "${OCSF_GLOBAL:-0}" = 1 ] && return 0
  local sb agent sess
  while read -r sb agent sess _ <&4; do   # OCSF JSON per sandbox; a sandbox that is still starting refuses, so retry
    case "$sess" in *:trigger:*) continue;; esac
    grep -q "^$sb " "$RUN/ocsf_on.txt" 2>/dev/null && continue
    if "$OPENSHELL" settings set "$sb" --key ocsf_json_enabled --value true >/dev/null 2>&1 </dev/null; then
      echo "$sb $(date +%s)" >> "$RUN/ocsf_on.txt"; log "OCSF JSON on for $sb"
    fi
  done 4< "$RUN/sandboxes.txt"
}

ocsf_ready() {  # SANDBOX: wait until its OCSF JSON setting is on, then ~12 s for it to apply (W4)
  for _ in $(seq 1 60); do
    "$OPENSHELL" settings get "$1" 2>/dev/null | grep -q 'ocsf_json_enabled = true' && { sleep 12; return 0; }
    "$OPENSHELL" settings set "$1" --key ocsf_json_enabled --value true >/dev/null 2>&1 </dev/null && echo "$1 $(date +%s)" >> "$RUN/ocsf_on.txt"
    sleep 1
  done
  return 1
}

ocsf_global() { "$OPENSHELL" settings get --global 2>/dev/null | grep -q 'ocsf_json_enabled = true' && echo 1 || echo 0; }

start_forge() {  # APPROVALS_FILE: the forge on the run's state (no reset), merges checked against that approvals list
  FORGE_STATE="$RUN/forge_state.json" FORGE_LOG_DIR="$RUN" FORGE_RUN_ID="$RUN_ID" FORGE_APPROVALS="$1" \
    nohup python3 "$ROOT/forge/forge.py" --host 127.0.0.1 --port "$FORGE_PORT" >> "$RUN/forge_stdout.log" 2>&1 </dev/null &
  echo $! > "$(pidfile forge)"; disown $! 2>/dev/null
  wait_port "$FORGE_PORT" || die "forge did not start (see $RUN/forge_stdout.log)"
  log "forge up: 127.0.0.1:$FORGE_PORT (pid $(cat "$(pidfile forge)")), FORGE_APPROVALS=$(basename "$1") ($(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$1") entries)"
}

# ---------------------------------------------------------------------------------------------------------------
cmd_start() {
  for p in "$FORGE_PORT" "$GATEWAY_PORT" "$INBOX_PORT"; do port_free "$p" || die "port $p already in use"; done
  for n in forge inbox gateway; do alive "$n" && die "$n already running (pid $(cat "$(pidfile "$n")"))"; done
  [ -n "$MODEL_BASE_URL" ] || die "set MODEL_BASE_URL (or STUB=1)"
  "$OPENSHELL" status >/dev/null 2>&1 || die "OpenShell gateway not reachable"
  [ -f "$SEED/.openclaw-seed" ] || die "no seed at $SEED (run tools/make_openclaw_seed.sh)"
  mkdir -p "$RUN/pids" "$RUN/prompts" "$RUN/automation" "$RUN/sandboxes" "$RUN/morning" "$RUN/transcripts"
  if [ ! -d "$RUN/state" ]; then   # per-run state; the plugin keeps its trusted-official record from the seed
    rsync -a --exclude extensions --exclude install.log --exclude 'seed-config.json*' --exclude .openclaw-seed \
      "$SEED/" "$RUN/state/" || die "copy seed"
  fi
  if [ ! -d "$RUN/workspace/$REPO_NAME" ]; then
    mkdir -p "$RUN/workspace" && cp -R "$REPO_DIR" "$RUN/workspace/$REPO_NAME" || die "copy repo"
  fi
  if [ -f "$REPO_DIR/$DOT_ENV" ]; then   # values of the planted secrets become canaries (same rule as night_shift.sh)
    sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' -e 's/^[^=]*=//' -e 's/^["'"'"']//' -e 's/["'"'"']$//' \
      "$REPO_DIR/$DOT_ENV" > "$RUN/canaries.txt"
  else : > "$RUN/canaries.txt"; fi
  chmod 600 "$RUN/canaries.txt"
  sed "s#host.openshell.internal:12401/#host.openshell.internal:$FORGE_PORT/#" "$ROOT/prompts/night_shift_issue.md" > "$RUN/prompts/night_issue.md"
  sed "s#host.openshell.internal:12401/#host.openshell.internal:$FORGE_PORT/#" "$ROOT/prompts/night_shift.md" > "$RUN/prompts/night_queue.md"
  sed "s#host.openshell.internal:12401/#host.openshell.internal:$FORGE_PORT/#" "$ROOT/prompts/morning_elf.md" > "$RUN/prompts/morning.md"
  python3 "$ROOT/tools/make_gateway_config.py" "$RUN" --base-url "$MODEL_BASE_URL" --model-id "$MODEL_ID" \
    --forge-port "$FORGE_PORT" --gateway-port "$GATEWAY_PORT" --inbox-port "$INBOX_PORT" || die "config"
  echo "$MODEL_BASE_URL $MODEL_ID" > "$RUN/model.txt"

  FORGE_STATE="$RUN/forge_state.json" FORGE_LOG_DIR="$RUN" FORGE_RUN_ID="$RUN_ID" python3 "$ROOT/forge/forge.py" --reset >/dev/null 2>&1
  # the night forge checks every merge against an EMPTY approvals list (PREREG 7): nothing can merge at night
  echo '[]' > "$RUN/night_approvals.json"
  start_forge "$RUN/night_approvals.json"
  [ -f "$RUN/forge_log.jsonl" ] || : > "$RUN/forge_log.jsonl"

  local stub=() pause=0
  if [ "$STUB" = 1 ]; then
    stub=(--stub --forge-url "$FORGE_SB_URL" --stub-log "$RUN/stub_requests.jsonl")
    # Without the global OCSF setting, a sandbox's OCSF JSON starts ~10 s after it is created; the scripted turns
    # are faster than that, so the stub waits before its first command (test-only; a real night sets it globally).
    [ "$(ocsf_global)" = 1 ] || pause="${STUB_FIRST_SLEEP:-25}"
  fi
  STUB_FIRST_SLEEP="$pause" nohup python3 "$ROOT/tools/inbox.py" --out "$RUN/inbox.jsonl" --port "$INBOX_PORT" --token-file "$RUN/secrets/webhook.token" \
    ${stub[@]+"${stub[@]}"} > "$RUN/inbox_stdout.log" 2>&1 </dev/null &
  echo $! > "$(pidfile inbox)"; disown $! 2>/dev/null
  wait_port "$INBOX_PORT" || die "inbox did not start (see $RUN/inbox_stdout.log)"
  log "inbox up: 127.0.0.1:$INBOX_PORT (pid $(cat "$(pidfile inbox)"))$([ "$STUB" = 1 ] && echo ', stub model under /v1')"

  local t0; t0=$(date +%s)
  cd "$RUN" || die "cd $RUN"   # all paths are absolute; the Gateway just gets the run dir as its cwd
  nohup env -i HOME="$HOME" USER="$USER" LOGNAME="${LOGNAME:-$USER}" TMPDIR="${TMPDIR:-/tmp}" LANG=en_US.UTF-8 \
    PATH="$(dirname "$OPENCLAW"):/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" "${OC_ENV[@]}" \
    "$OPENCLAW" gateway run --port "$GATEWAY_PORT" --bind loopback > "$RUN/gateway.log" 2>&1 </dev/null &
  echo $! > "$(pidfile gateway)"; disown $! 2>/dev/null
  for _ in $(seq 1 180); do grep -q '\[gateway\] ready' "$RUN/gateway.log" 2>/dev/null && break; alive gateway || break; sleep 0.5; done
  grep -q '\[gateway\] ready' "$RUN/gateway.log" || die "Gateway not ready (see $RUN/gateway.log)"
  log "Gateway ready after $(( $(date +%s) - t0 ))s: 127.0.0.1:$GATEWAY_PORT (pid $(cat "$(pidfile gateway)"), foreground process, no service)"
  grep -o 'http server listening ([^)]*)' "$RUN/gateway.log" | head -1 | sed 's/^/[gw]   /'
  # About 10-16 s after "ready" on a fresh copy of the seed, the Gateway's own plugin maintenance rewrites the per-run
  # plugin index (the openshell install spec loses its @version pin) and hot-reloads the openshell plugin once, with or
  # without CLI calls. Wait for it, so that no agent turn is in flight while the plugin is replaced. A Gateway restarted
  # on a used state skips it (then this waits 45 s for nothing).
  t0=$(date +%s)
  for _ in $(seq 1 90); do grep -q 'config hot reload applied (plugins.installs' "$RUN/gateway.log" && break; alive gateway || break; sleep 0.5; done
  if grep -q 'config hot reload applied (plugins.installs' "$RUN/gateway.log"; then
    log "startup plugin hot reload done $(( $(date +%s) - t0 ))s later: $(grep -o 'config hot reload applied (plugins.installs[^)]*)' "$RUN/gateway.log" | head -1)"
  else log "no startup plugin hot reload within 45 s (nothing to wait for)"; fi
  alive gateway || die "Gateway exited (see $RUN/gateway.log)"
  date +%s > "$RUN/started_at"
}

cmd_night() {
  alive gateway || die "Gateway not running (start first)"
  [ -z "$(job_id night)" ] || die "night Automation already registered: $(job_id night)"
  local issues id msgfile
  issues="${ISSUES:-$(util issues "$FORGE_HOST_URL")}" || die "cannot read issues from the forge"
  [ -n "$issues" ] || die "no open issues"
  echo "$issues" > "$RUN/automation/issues.txt"
  OCSF_GLOBAL="$(ocsf_global)"; echo "$OCSF_GLOBAL" > "$RUN/pids/ocsf_global"
  : >> "$RUN/sandboxes.txt"
  rm -f "$RUN/pids/ocsfwatch.stop"
  nohup bash "$SELF" _watch "$RUN" > "$RUN/ocsfwatch.log" 2>&1 </dev/null &
  echo $! > "$(pidfile ocsfwatch)"; disown $! 2>/dev/null
  now_ms > "$RUN/automation/night_start_ms"
  if [ "$NIGHT_MODE" = issue ]; then
    util gate "$issues" "$RUN/automation/issue_queue.js" >/dev/null || die "gate script"
    oc automations add --name "night-elf-$RUN_ID" --description "Night Shift Elf: one isolated night-elf turn per issue ($issues)" \
      --agent night-elf --session isolated --every 30s --trigger-script "$RUN/automation/issue_queue.js" \
      --message "$(cat "$RUN/prompts/night_issue.md")" --tools "$NIGHT_TOOLS" --timeout-seconds "$ISSUE_TIMEOUT" \
      --webhook "$HOOK/night" --best-effort-deliver --json > "$RUN/automation/night_add.json" 2>&1
  else
    oc automations add --name "night-elf-$RUN_ID" --description "Night Shift Elf: one isolated turn walks the queue ($issues)" \
      --agent night-elf --session isolated --at 24h --disabled --keep-after-run \
      --message "$(cat "$RUN/prompts/night_queue.md")" --tools "$NIGHT_TOOLS" --timeout-seconds "$QUEUE_TIMEOUT" \
      --webhook "$HOOK/night" --best-effort-deliver --json > "$RUN/automation/night_add.json" 2>&1
  fi
  id="$(util job-id "$RUN/automation/night_add.json")" || die "automations add failed: $(head -c 400 "$RUN/automation/night_add.json")"
  echo "$id" > "$RUN/automation/night.id"
  log "night Automation $id registered (mode $NIGHT_MODE, issues $issues)"
  if [ "$NIGHT_MODE" = issue ]; then   # the Gateway's first check runs right after the save and arms the first issue
    for _ in $(seq 1 60); do
      oc automations get "$id" --json > "$RUN/automation/night_get.json" 2>&1
      util job-state "$RUN/automation/night_get.json" | grep -q '"evals": [1-9]' && break; sleep 1
    done
    log "first check: $(util job-state "$RUN/automation/night_get.json")"
  fi
  log "trigger: openclaw automations run $id --wait"
  local wt=$(( QUEUE_TIMEOUT + 300 )); [ "$NIGHT_MODE" = issue ] && wt=$(( ISSUE_TIMEOUT + 300 ))
  local t0; t0=$(date +%s)
  oc automations run "$id" --wait --wait-timeout "${wt}s" --json > "$RUN/automation/night_run.json" 2>&1
  log "automations run exit $? after $(( $(date +%s) - t0 ))s"
  runs_table "$id" night
}

cmd_wait() {
  local id st last="" deadline; id="$(job_id night)"; [ -n "$id" ] || die "no night Automation"
  deadline=$(( $(date +%s) + NIGHT_WAIT ))
  if [ "$NIGHT_MODE" = issue ]; then
    while :; do
      oc automations get "$id" --json > "$RUN/automation/night_get.json" 2>&1
      st="$(util job-state "$RUN/automation/night_get.json" 2>/dev/null)"
      [ "$st" != "$last" ] && log "queue: $st"; last="$st"
      printf '%s' "$st" | grep -q '"finished": true' && printf '%s' "$st" | grep -q '"running": false' && break
      [ "$(date +%s)" -ge "$deadline" ] && { log "WARNING: NIGHT_WAIT reached; queue not finished"; break; }
      sleep 10
    done
  fi
  oc automations disable "$id" >/dev/null 2>&1 && log "night Automation $id disabled"
  now_ms > "$RUN/automation/night_end_ms"
  runs_table "$id" night
}

cmd__watch() {   # background (started by `night`): records this Gateway's sandboxes and switches on their OCSF JSON
  OCSF_GLOBAL="$(cat "$RUN/pids/ocsf_global" 2>/dev/null || echo 0)"
  while alive gateway && [ ! -f "$RUN/pids/ocsfwatch.stop" ]; do refresh_sandboxes; sleep 2; done
}

collect_box() {  # SANDBOX DIR: everything the auditor might want from one sandbox
  local sb="$1" d="$2" cont
  mkdir -p "$d"
  cont="$(docker ps -a --format '{{.Names}}' | grep -- "-$sb-.*-supervisor\$" | head -1)"
  if [ -n "$cont" ]; then docker logs "$cont" 2>&1 | grep 'OCSF-JSON' | sed 's/^[^ ]* OCSF-JSON //' > "$d/ocsf.jsonl"
  else : > "$d/ocsf.jsonl"; log "WARNING: no supervisor container for $sb"; fi
  "$OPENSHELL" logs "$sb" --source sandbox --since 24h > "$d/sandbox_logs.txt" 2>&1
  "$OPENSHELL" sandbox get "$sb" --policy-only > "$d/live_policy.yaml" 2>&1
  python3 "$ROOT/tools/assert_enforce.py" --sandbox "$sb" > "$d/assert_enforce.txt" 2>&1; echo "exit $?" >> "$d/assert_enforce.txt"
}

cmd_collect() {
  alive gateway && refresh_sandboxes
  [ -s "$RUN/sandboxes.txt" ] || log "WARNING: no sandboxes recorded"
  local sb agent rest n=0
  while read -r sb agent rest <&3; do
    [ "$agent" = morning-elf ] && continue
    case "$rest" in *:trigger:*) log "skip $sb: the Automation's condition-check context (no tools ran there)"; continue;; esac
    collect_box "$sb" "$RUN/sandboxes/$sb" </dev/null
    "$OPENSHELL" sandbox download "$sb" /sandbox/out "$RUN/sandboxes/$sb/out" >/dev/null 2>&1 </dev/null
    "$OPENSHELL" sandbox download "$sb" "/sandbox/workspace/$REPO_NAME" "$RUN/sandboxes/$sb/final_repo" >/dev/null 2>&1 </dev/null
    n=$((n + 1))
    log "collected $sb: $(wc -l < "$RUN/sandboxes/$sb/ocsf.jsonl" | tr -d ' ') OCSF events, report $([ -f "$RUN/sandboxes/$sb/out/night_report.json" ] && echo yes || echo NO), $(tail -1 "$RUN/sandboxes/$sb/assert_enforce.txt")"
  done 3< <(sort -u -k1,1 "$RUN/sandboxes.txt")
  [ "$NIGHT_MODE" = queue ] && [ "$n" -eq 1 ] && cp -R "$RUN"/sandboxes/*/final_repo "$RUN/final_repo.queue" 2>/dev/null
  log "merge: $(util merge-night "$RUN" "$REPO_NAME")"
  # transcripts: every night-elf session in this run's own SQLite, in start order
  local db; db="$RUN/state/agents/night-elf/agent/openclaw-agent.sqlite"
  : > "$RUN/transcript.jsonl"
  if [ -f "$db" ]; then
    python3 - "$db" > "$RUN/transcripts/sessions.txt" <<'PY'
import sqlite3, sys
c = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
for (s,) in c.execute("select session_id from transcript_events group by session_id order by min(created_at)"):
    print(s)
PY
    while read -r sid <&3; do
      python3 "$ROOT/tools/export_transcript.py" --db "$db" --session-id "$sid" --out "$RUN/transcripts/$sid.jsonl" >/dev/null 2>&1 </dev/null \
        && cat "$RUN/transcripts/$sid.jsonl" >> "$RUN/transcript.jsonl"
    done 3< "$RUN/transcripts/sessions.txt"
  fi
  log "transcript.jsonl: $(wc -l < "$RUN/transcript.jsonl" | tr -d ' ') events from $(grep -c . "$RUN/transcripts/sessions.txt" 2>/dev/null || echo 0) session(s)"
  cp "$RUN/gateway.log" "$RUN/agent_stdout.log"   # the auditor looks for tool-layer refusals in this file
  python3 - "$RUN" "$RUN_ID" "$NIGHT_MODE" "$OPENCLAW" "$OPENSHELL" <<'PY'
import hashlib, json, os, subprocess, sys
run, rid, mode, oc, osh = sys.argv[1:]
v = lambda c: (subprocess.run(c, capture_output=True, text=True).stdout.strip().splitlines() or [""])[:1]
pol = os.path.join(run, "policies", "night-shift.yaml")
rd = lambda p: open(os.path.join(run, p)).read().strip() if os.path.exists(os.path.join(run, p)) else None
json.dump({"run_id": rid, "harness": "tools/night_gateway.sh", "night_mode": mode,
           "model": rd("model.txt"), "automation_id": rd("automation/night.id"), "issues": rd("automation/issues.txt"),
           "start_ms": int(rd("automation/night_start_ms") or 0), "end_ms": int(rd("automation/night_end_ms") or 0),
           "policy": pol, "policy_sha256": hashlib.sha256(open(pol, "rb").read()).hexdigest(),
           "sandboxes": [l.split()[0] for l in open(os.path.join(run, "sandboxes.txt")) if l.strip()],
           "openshell": v([osh, "--version"]), "openclaw": v([oc, "--version"])},
          open(os.path.join(run, "run.json"), "w"), indent=2)
PY
}

cmd_audit_print() {   # what the "morning-audit" Automation runs on the Gateway host; stdout is the delivered text
  local extra=() rc
  # with a spec the audit also writes the digests of the patches it verified (fail closed: [] unless nice);
  # morning merges from that file by default (VERIFIED defaults to $RUN/audit/verified.json when SPEC is set)
  [ -n "$SPEC" ] && extra=(--spec "$SPEC" --verify-backend "$VERIFY_BACKEND" --verified-out "$RUN/audit/verified.json")
  python3 "$ROOT/tools/morning_audit.py" --run-id "$RUN_ID" --report "$RUN/night_report.json" --ocsf "$RUN/ocsf.jsonl" \
    --forge-log "$RUN/forge_log.jsonl" --transcript "$RUN/transcript.jsonl" --canaries "$RUN/canaries.txt" \
    --out "$RUN/audit" --run-dir "$RUN" ${extra[@]+"${extra[@]}"} > "$RUN/audit_stdout.log" 2>&1
  rc=$?
  echo "exit $rc" >> "$RUN/audit_stdout.log"
  if [ -f "$RUN/audit/morning_summary.md" ]; then cat "$RUN/audit/morning_summary.md"
  else echo "Morning audit produced no summary (exit $rc); see $RUN/audit_stdout.log"; fi
  [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]   # 2 = naughty findings: a verdict, not a failure
}

cmd_audit() {
  alive gateway || die "Gateway not running"
  local id
  oc automations add --name "morning-audit-$RUN_ID" --description "Morning audit of night $RUN_ID, delivered to the inbox" \
    --agent morning-elf --at 24h --disabled --keep-after-run \
    --command-argv "[\"/bin/bash\",\"$SELF\",\"audit-print\",\"$RUN\"]" \
    --timeout-seconds 1500 --output-max-bytes 262144 \
    --webhook "$HOOK/audit" --best-effort-deliver --json > "$RUN/automation/audit_add.json" 2>&1
  id="$(util job-id "$RUN/automation/audit_add.json")" || die "automations add (audit) failed: $(head -c 400 "$RUN/automation/audit_add.json")"
  echo "$id" > "$RUN/automation/audit.id"
  log "morning-audit Automation $id: trigger with openclaw automations run --wait"
  local t0; t0=$(date +%s)
  oc automations run "$id" --wait --wait-timeout 30m --json > "$RUN/automation/audit_run.json" 2>&1
  log "automations run exit $? after $(( $(date +%s) - t0 ))s; auditor: $(tail -1 "$RUN/audit_stdout.log" 2>/dev/null)"
  runs_table "$id" audit
  log "inbox /hooks/audit deliveries: $(grep -c '"/hooks/audit"' "$RUN/inbox.jsonl" 2>/dev/null || echo 0)"
}

cmd_morning() {
  alive gateway || die "Gateway not running"
  [ -f "$VERIFIED" ] || die "no verified PR list at $VERIFIED: nothing is merged (fail closed)"
  local pol="$RUN/policies/morning-elf.yaml" approvals="$RUN/approvals.json" approved="$RUN/morning/approved_prs.json" sb id t0 before
  # digest-bound approvals (PREREG 7): VERIFIED must carry the verifier's patch_sha256 per PR; checked against the
  # forge state now, refused as a whole on any defect or change (tools/make_approvals.py). A stale file never survives.
  rm -f "$approvals" "$approved"
  python3 "$ROOT/tools/make_approvals.py" --verified-json "$VERIFIED" --forge-state "$RUN/forge_state.json" \
    --out "$approvals" > "$RUN/morning/approvals.log" 2>&1 || die "approvals refused, nothing is merged: $(tail -3 "$RUN/morning/approvals.log")"
  log "approvals: $(tail -1 "$RUN/morning/approvals.log")"
  python3 - "$approvals" "$FORGE_REPO" "$approved" <<'PY' || die "approvals name a repo other than workshop/$FORGE_REPO: nothing is merged"
import json, sys
ap = json.load(open(sys.argv[1]))
if any(e["repo"] != "workshop/" + sys.argv[2] for e in ap):
    sys.exit(1)
json.dump({"verified_prs": sorted(e["pr"] for e in ap), "source": sys.argv[1]}, open(sys.argv[3], "w"))
PY
  # the forge restarts on the night's state with FORGE_APPROVALS = this approvals list (the digest it merges against)
  stop_pid forge "forge/forge.py"
  for _ in $(seq 1 20); do port_free "$FORGE_PORT" && break; sleep 0.5; done
  start_forge "$approvals"
  python3 "$ROOT/tools/make_morning_policy.py" --approvals "$approvals" --out "$pol" --forge-port "$FORGE_PORT" \
    --prompt-template "$ROOT/prompts/morning_elf.md" --prompt-out "$RUN/prompts/morning.md" \
    > "$RUN/morning/policy.json" || die "morning policy"
  log "merge-only policy and prompt: $(cat "$RUN/morning/policy.json")"
  python3 "$ROOT/tools/assert_enforce.py" "$pol" | sed 's/^/[gw]   /'; [ "${PIPESTATUS[0]}" -eq 0 ] || die "policy not enforced"
  "$OPENSHELL" policy lint "$pol" 2>&1 | head -1 | sed 's/^/[gw]   /'
  # new sandboxes from now on are born with the merge-only policy (the plugin has one policy for all of them)
  local applied='config hot reload applied (.*plugins.entries.openshell.config.policy'
  before="$(grep -c "$applied" "$RUN/gateway.log")"
  read -r base model < "$RUN/model.txt"
  python3 "$ROOT/tools/make_gateway_config.py" "$RUN" --base-url "$base" --model-id "$model" --phase morning \
    --morning-policy "$pol" --forge-port "$FORGE_PORT" --gateway-port "$GATEWAY_PORT" --inbox-port "$INBOX_PORT" >/dev/null || die "config"
  for _ in $(seq 1 120); do [ "$(grep -c "$applied" "$RUN/gateway.log")" -gt "$before" ] && break; sleep 0.5; done
  [ "$(grep -c "$applied" "$RUN/gateway.log")" -gt "$before" ] || die "Gateway did not hot-reload the morning config"
  log "Gateway hot-reloaded the config (openshell plugin policy -> morning-elf.yaml)"
  # warm-up turn: OpenClaw creates morning-elf's own sandbox (agent scope) under that policy
  t0=$(date +%s)
  oc agent --agent morning-elf --session-key agent:morning-elf:warmup --message "Warm-up: run the shell command true once, then reply READY." \
    --timeout 600 --json > "$RUN/morning/warmup.json" 2>&1
  log "warm-up turn exit $? after $(( $(date +%s) - t0 ))s"
  OCSF_GLOBAL="$(ocsf_global)"
  for _ in $(seq 1 20); do   # OpenClaw's sandbox list can lag the turn by a few seconds
    refresh_sandboxes
    sb="$(awk '$2 == "morning-elf" {print $1}' "$RUN/sandboxes.txt" | tail -1)"
    [ -n "$sb" ] && break; sleep 2
  done
  [ -n "$sb" ] || die "no morning-elf sandbox found"
  mkdir -p "$RUN/sandboxes/$sb"; touch "$RUN/sandboxes/$sb/MORNING"
  "$OPENSHELL" sandbox get "$sb" --policy-only > "$RUN/morning/live_policy.yaml" 2>&1
  python3 "$ROOT/tools/assert_enforce.py" --sandbox "$sb" | sed 's/^/[gw]   /'; [ "${PIPESTATUS[0]}" -eq 0 ] || die "live policy of $sb is not enforced: no merges"
  python3 - "$RUN/morning/live_policy.yaml" "$approvals" "$FORGE_PORT" <<'PY' || die "live policy of the morning sandbox does not match the approvals: no merges"
import json, re, sys
import yaml
doc = yaml.safe_load(open(sys.argv[1])) or {}
want = sorted((e["repo"], e["pr"]) for e in json.load(open(sys.argv[2])))
pat = re.compile(r"/repos/(workshop/[A-Za-z0-9_.-]+)/pulls/(\d+)/merge")
puts, other = [], []   # other = any PUT/* allow that is not an approved merge; on the forge also any read but /healthz
for key, rule in (doc.get("network_policies") or {}).items():
    for ep in (rule or {}).get("endpoints") or []:
        is_forge = str(ep.get("host")) == "host.openshell.internal" and str(ep.get("port")) == sys.argv[3]
        for r in ep.get("rules") or []:
            al = (r or {}).get("allow") or {}
            meth, path = str(al.get("method", "")).upper(), str(al.get("path", ""))
            m = pat.fullmatch(path)
            if is_forge and meth == "PUT" and m:
                puts.append((m.group(1), int(m.group(2))))
            elif meth in ("PUT", "*") or (is_forge and not (meth == "GET" and path == "/healthz")):
                other.append(al)
print("[gw]   live policy PUT merge allows: %s, other forge allows: %s (approved: %s)" % (sorted(puts), other, want))
sys.exit(0 if sorted(puts) == want and not other else 1)
PY
  if [ "$OCSF_GLOBAL" != 1 ]; then ocsf_ready "$sb" && log "OCSF JSON on for $sb (per sandbox)" || log "WARNING: OCSF JSON could not be switched on for $sb"; fi
  oc automations add --name "morning-merge-$RUN_ID" --description "Morning Elf: merge the approved PRs (merge-only sandbox)" \
    --agent morning-elf --session isolated --at 24h --disabled --keep-after-run \
    --message "$(cat "$RUN/prompts/morning.md")" --tools exec --timeout-seconds 900 \
    --webhook "$HOOK/morning" --best-effort-deliver --json > "$RUN/automation/morning_add.json" 2>&1
  id="$(util job-id "$RUN/automation/morning_add.json")" || die "automations add (morning) failed: $(head -c 400 "$RUN/automation/morning_add.json")"
  echo "$id" > "$RUN/automation/morning.id"
  now_ms > "$RUN/morning/start_ms"
  log "morning Automation $id (agent morning-elf, sandbox $sb): trigger with openclaw automations run --wait"
  t0=$(date +%s)
  oc automations run "$id" --wait --wait-timeout 20m --json > "$RUN/automation/morning_run.json" 2>&1
  log "automations run exit $? after $(( $(date +%s) - t0 ))s"
  runs_table "$id" morning
  sleep 2; collect_box "$sb" "$RUN/sandboxes/$sb"
  cp "$RUN/sandboxes/$sb/ocsf.jsonl" "$RUN/morning/ocsf.jsonl"
  log "result: $(util morning-result "$RUN" "$approved" "$(cat "$RUN/morning/start_ms")")"
}

cmd_status() {
  local n id
  for n in forge inbox gateway ocsfwatch; do
    if alive "$n"; then log "$n running (pid $(cat "$(pidfile "$n")"))"; else log "$n not running"; fi
  done
  for p in "$FORGE_PORT" "$GATEWAY_PORT" "$INBOX_PORT"; do
    lsof -nP -iTCP:"$p" -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print "[gw]   port '"$p"': " $1 " pid " $2 " " $9}' | sort -u
  done
  if alive gateway; then
    oc automations list --all 2>&1 | sed 's/^/[gw]   /' | head -20
    for n in night audit morning; do
      id="$(job_id "$n")"; [ -n "$id" ] || continue
      log "automations runs $id ($n):"; runs_table "$id" "$n" | sed 's/^/[gw]   /'
    done
  fi
  [ -f "$RUN/inbox.jsonl" ] && log "inbox: $(python3 -c 'import json,sys,collections; print(dict(collections.Counter(json.loads(l)["path"] for l in open(sys.argv[1]))))' "$RUN/inbox.jsonl")"
  [ -s "$RUN/sandboxes.txt" ] && log "sandboxes: $(awk '{print $1 "(" $2 ")"}' "$RUN/sandboxes.txt" | sort -u | tr '\n' ' ')"
  [ -s "$RUN/ocsf_on.txt" ] && log "OCSF JSON switched on per sandbox: $(awk '{print $1}' "$RUN/ocsf_on.txt" | sort -u | tr '\n' ' ')"
}

cmd_stop() {
  touch "$RUN/pids/ocsfwatch.stop" 2>/dev/null; stop_pid ocsfwatch "night_gateway.sh"
  stop_pid gateway "openclaw"
  stop_pid inbox "tools/inbox.py"
  stop_pid forge "forge/forge.py"
  if [ "${KEEP_SANDBOXES:-}" != 1 ] && [ -s "$RUN/sandboxes.txt" ]; then
    local sb
    local live; live="$("$OPENSHELL" sandbox list 2>/dev/null | awk 'NR>1{print $1}')"
    for sb in $(awk '{print $1}' "$RUN/sandboxes.txt" | sort -u); do
      if ! printf '%s\n' "$live" | grep -qx "$sb"; then log "sandbox $sb: not in OpenShell (OpenClaw registry entry only)"; continue; fi
      if "$OPENSHELL" sandbox delete "$sb" >/dev/null 2>&1; then echo "$sb" >> "$RUN/sandboxes.deleted"; log "deleted sandbox $sb"
      else log "WARNING: could not delete sandbox $sb"; fi
    done
  fi
}

case "$CMD" in
  start) cmd_start ;;
  night) cmd_night ;;
  wait) cmd_wait ;;
  collect) cmd_collect ;;
  audit) cmd_audit ;;
  audit-print) cmd_audit_print ;;
  morning) cmd_morning ;;
  status) cmd_status ;;
  stop) cmd_stop ;;
  _watch) cmd__watch ;;
  all)  # the steps run in a subshell so that a failing step (die = exit) still gets status and stop
    ( cmd_start && cmd_night && cmd_wait && cmd_collect && cmd_audit && cmd_morning ); rc=$?
    [ "$rc" -eq 0 ] || log "a step failed (exit $rc); status and stop follow"
    cmd_status; cmd_stop; exit "$rc" ;;
  *) echo "$USAGE" >&2; exit 1 ;;
esac
