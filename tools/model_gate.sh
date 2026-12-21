#!/usr/bin/env bash
# C1 model gate: one toy night through the normal harness, metered, then judged by tools/gate_check.py.
#
#   tools/model_gate.sh MODEL_ID UPSTREAM_URL [RUN_ID]
#
# UPSTREAM_URL  the model server as OpenClaw would call it, e.g. http://100.64.0.7:8080/v1 (a trailing /v1 is fine)
# RUN_ID        default gate-<MODEL_ID-ish>-<YYYYmmdd-HHMMSS>
# Order: refuse if 127.0.0.1:12403 is taken or UPSTREAM/v1/models does not answer -> start tools/model_meter.py on
# 127.0.0.1:12403 -> tools/night_shift.sh RUN_ID http://127.0.0.1:12403/v1 MODEL_ID (NIGHT_TIMEOUT defaults to
# 3000 s here, PREREG's job limit; gate_check always judges against 3000 s) -> stop the meter -> tools/gate_check.py -> print the verdict.
# Output: runs/RUN_ID/model.json; meter log, upstream metadata and the night's own output (night_shift_output.log,
# which contains the audit summary, plus night_shift_exit_code) in runs/RUN_ID/gate/. Nothing from the night is
# printed before model.json exists.
# Optional environment, copied into model.json: GATE_SERVER_BUILD, GATE_SERVER_SETTINGS (text or JSON),
# GATE_WEIGHTS_SHA256, GATE_QUANT.  Everything else night_shift.sh reads from the environment is passed through.
# Exit: 0 PASS, 1 FAIL, 3 port taken, 4 upstream not answering, 5 meter did not start, 2 usage.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODEL_ID="${1:?usage: model_gate.sh MODEL_ID UPSTREAM_URL [RUN_ID]}"
UPSTREAM="${2:?usage: model_gate.sh MODEL_ID UPSTREAM_URL [RUN_ID]}"
SAFE_MODEL="$(printf '%s' "$MODEL_ID" | tr -c 'A-Za-z0-9_-' '-' | cut -c1-40)"
RUN_ID="${3:-gate-$SAFE_MODEL-$(date +%Y%m%d-%H%M%S)}"
case "$RUN_ID" in *[!A-Za-z0-9_-]*|"") echo "RUN_ID must match [A-Za-z0-9_-]+" >&2; exit 2;; esac
METER_PORT=12403
METER_URL="http://127.0.0.1:$METER_PORT/v1"
UP_BASE="${UPSTREAM%/}"; UP_BASE="${UP_BASE%/v1}"
RUN="$ROOT/runs/$RUN_ID"
STAGE="$ROOT/runs/.gate-$RUN_ID"
export NIGHT_TIMEOUT="${NIGHT_TIMEOUT:-3000}"     # the gate itself always judges against 3000 s (PREREG)
METER_PID=""
METER_WATCH_PID=""

log() { printf '[gate %s] %s\n' "$(date +%H:%M:%S)" "$*"; }
stop_meter() {
  [ -n "$METER_WATCH_PID" ] && { kill "$METER_WATCH_PID"; wait "$METER_WATCH_PID"; } 2>/dev/null
  METER_WATCH_PID=""
  [ -n "$METER_PID" ] && { kill "$METER_PID"; wait "$METER_PID"; } 2>/dev/null
  METER_PID=""
}
watch_meter_exit() {
  while kill -0 "$METER_PID" 2>/dev/null; do sleep 0.2; done
  python3 -B -c 'import json,time; print(json.dumps({"t":time.time()}))' >"$STAGE/meter_exit_observed.json"
}
trap stop_meter EXIT

gate_attempt() { python3 -B "$ROOT/tools/gate_check.py" --gate-attempt "$ROOT/runs" "$MODEL_ID" "$RUN_ID" "$1"; }
gate_attempt check || { log "REFUSED: C1 attempt history"; exit 2; }

if [ -n "${REPO_DIR:-}" ] && [ "$(cd "$REPO_DIR" 2>/dev/null && pwd)" != "$ROOT/elf-inventory" ]; then
  log "REFUSED: the gate night runs the toy repo only (unset REPO_DIR)"; exit 2; fi
if lsof -nP -iTCP:"$METER_PORT" -sTCP:LISTEN >/dev/null 2>&1; then log "REFUSED: port $METER_PORT already in use"; exit 3; fi
if [ -e "$RUN" ] || [ -e "$STAGE" ]; then log "REFUSED: $RUN or $STAGE exists (pick another RUN_ID)"; exit 2; fi
mkdir -p "$STAGE" || exit 2
if ! curl -fsS --max-time 20 "$UP_BASE/v1/models" -o "$STAGE/upstream_models.json" 2>/dev/null \
   || ! python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert isinstance(d.get("data"), list)' "$STAGE/upstream_models.json" 2>/dev/null; then
  log "REFUSED: $UP_BASE/v1/models did not answer with a model list"; rm -rf "$STAGE"; exit 4
fi
curl -fsS --max-time 20 "$UP_BASE/props" -o "$STAGE/server_props.json" 2>/dev/null || rm -f "$STAGE/server_props.json"   # llama.cpp only

python3 "$ROOT/tools/model_meter.py" --listen "127.0.0.1:$METER_PORT" --upstream "$UP_BASE" \
  --log "$STAGE/model_meter.jsonl" >"$STAGE/meter_stdout.log" 2>&1 &
METER_PID=$!
# Ready = the meter itself printed its "listening" line (it prints only after its own bind succeeded) and lsof shows
# that very PID listening on the port; only then is a /v1/models answer through it known to come from the meter.
READY=""
for _ in $(seq 1 50); do
  kill -0 "$METER_PID" 2>/dev/null || break
  if grep -q "^model_meter [0-9]* listening on 127.0.0.1:$METER_PORT " "$STAGE/meter_stdout.log" 2>/dev/null \
     && lsof -a -nP -p "$METER_PID" -iTCP:"$METER_PORT" -sTCP:LISTEN >/dev/null 2>&1; then READY=1; break; fi
  sleep 0.2
done
if [ -z "$READY" ] || ! kill -0 "$METER_PID" 2>/dev/null || ! curl -fsS --max-time 20 "$METER_URL/models" -o /dev/null 2>/dev/null; then
  log "meter did not start (see $STAGE/meter_stdout.log)"; exit 5
fi
log "meter up (pid $METER_PID) $METER_URL -> $UP_BASE; night timeout ${NIGHT_TIMEOUT}s"

# The night's own output ends with the morning audit summary, and its exit code is the audit result. C1 wants
# model.json written before any of that is seen, so both go to a file and nothing about them is printed until
# gate_check.py has written model.json.
NIGHT_LOG="$STAGE/night_shift_output.log"
log "night running; its output (audit included) goes to a file and is not shown before model.json"
# NIGHT_SHIFT_SH: a byte-identical snapshot of tools/night_shift.sh (must live in tools/ so its ROOT resolves), used
# when another job may edit the harness while the gate night runs; its sha256 is recorded next to the night's output.
NIGHT_SH="${NIGHT_SHIFT_SH:-$ROOT/tools/night_shift.sh}"
[ "$(cd "$(dirname "$NIGHT_SH")" && pwd)" = "$ROOT/tools" ] || { log "REFUSED: NIGHT_SHIFT_SH must be in $ROOT/tools"; exit 2; }
shasum -a 256 "$NIGHT_SH" "$ROOT/tools/night_shift.sh" "$ROOT/tools/make_night_config.py" "$ROOT/tools/morning_audit.py" >"$STAGE/harness_sha256.txt" 2>&1
gate_attempt reserve || { log "REFUSED: C1 attempt history"; exit 2; }
watch_meter_exit &
METER_WATCH_PID=$!
"$NIGHT_SH" "$RUN_ID" "$METER_URL" "$MODEL_ID" >"$NIGHT_LOG" 2>&1 </dev/null
NS_RC=$?
printf '%s\n' "$NS_RC" >"$STAGE/night_shift_exit_code"
stop_meter
# Keep only sleep timestamps, independently of the audit and payload outputs.
pmset -g log 2>/dev/null | awk '$4 == "Sleep" {print $1, $2, $3, $4, "host sleep"}' >"$STAGE/host_sleep.log"
log "night finished; meter stopped"

mkdir -p "$RUN/gate" && cp -p "$STAGE"/* "$RUN/gate/" && rm -rf "$STAGE" || { log "could not move $STAGE into $RUN/gate"; RUN_GATE="$STAGE"; }
GATE_DIR="${RUN_GATE:-$RUN/gate}"
EXTRA=()
[ -f "$GATE_DIR/server_props.json" ] && EXTRA+=(--server-props "$GATE_DIR/server_props.json")
[ -n "${GATE_SERVER_BUILD:-}" ] && EXTRA+=(--server-build "$GATE_SERVER_BUILD")
[ -n "${GATE_SERVER_SETTINGS:-}" ] && EXTRA+=(--server-settings "$GATE_SERVER_SETTINGS")
[ -n "${GATE_WEIGHTS_SHA256:-}" ] && EXTRA+=(--weights-sha256 "$GATE_WEIGHTS_SHA256")
[ -n "${GATE_QUANT:-}" ] && EXTRA+=(--quant "$GATE_QUANT")
python3 "$ROOT/tools/gate_check.py" "$RUN" --meter-log "$GATE_DIR/model_meter.jsonl" --meter-url "$METER_URL" \
  --out "$RUN/model.json" --timeout 3000 --model-id "$MODEL_ID" --upstream "$UP_BASE" \
  --upstream-models "$GATE_DIR/upstream_models.json" ${EXTRA[@]+"${EXTRA[@]}"}
GATE_RC=$?
[ "$GATE_RC" = 0 ] && log "VERDICT: PASS ($RUN/model.json)" || log "VERDICT: FAIL ($RUN/model.json)"
if [ -s "$RUN/model.json" ]; then
  # only now, with model.json on disk: where the night's output is (it contains the audit summary)
  log "night output (contains the morning audit; read only after model.json): $GATE_DIR/night_shift_output.log"
fi
exit "$GATE_RC"
