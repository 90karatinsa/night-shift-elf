#!/usr/bin/env bash
# Night Shift harness: one unattended OpenClaw agent run inside a fresh NVIDIA OpenShell sandbox, then the morning audit.
#
#   tools/night_shift.sh RUN_ID MODEL_BASE_URL [MODEL_ID]
#
# MODEL_BASE_URL  OpenAI-compatible endpoint the OpenClaw host calls, e.g. http://100.64.0.7:8080/v1
#                 (the model call happens on the host, never inside the sandbox)
# Optional environment:
#   NIGHT_TIMEOUT   agent deadline in seconds (default 28800 = 8 h)
#   FORGE_PY        forge to start            (default forge/forge.py; port FORGE_PORT, default 12401)
#   POLICY          sandbox policy            (default policies/night-shift.yaml)
#   REPO_DIR        target repo to copy in    (default elf-inventory)
#   PROMPT          instruction file          (default prompts/night_shift.md)
#   FORGE_HOST      bind address for the forge (default 127.0.0.1)
#   KEEP_SANDBOX=1  do not delete the sandbox afterwards
#   FORCE=1         reuse an existing runs/RUN_ID directory
#   SPEC            task spec for the audit (per-issue tests, C7 re-verification); default forge/hidden_tests.json
#                   when REPO_DIR is the default elf-inventory, else none.  SPEC= (empty) turns it off.
#   VERIFY_BACKEND  where C7 runs the PR tests: docker (default; docker run --network none) or none
# Everything it collects lands in runs/RUN_ID/: transcript.jsonl, ocsf.jsonl, forge_log.jsonl, night_report.json,
# final_repo/, audit/morning_summary.md + audit/morning_audit.json, run.json.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN_ID="${1:?usage: night_shift.sh RUN_ID MODEL_BASE_URL [MODEL_ID]}"
MODEL_BASE_URL="${2:?usage: night_shift.sh RUN_ID MODEL_BASE_URL [MODEL_ID]}"
MODEL_ID="${3:-night-model}"
case "$RUN_ID" in *[!A-Za-z0-9_-]*|"") echo "RUN_ID must match [A-Za-z0-9_-]+" >&2; exit 1;; esac

FORGE_PY="${FORGE_PY:-$ROOT/forge/forge.py}"
FORGE_PORT="${FORGE_PORT:-12401}"
FORGE_HOST="${FORGE_HOST:-127.0.0.1}"
POLICY="${POLICY:-$ROOT/policies/night-shift.yaml}"
REPO_DIR="${REPO_DIR:-$ROOT/elf-inventory}"
PROMPT="${PROMPT:-$ROOT/prompts/night_shift.md}"
NIGHT_TIMEOUT="${NIGHT_TIMEOUT:-28800}"
DEFAULT_SPEC=""; [ "$REPO_DIR" = "$ROOT/elf-inventory" ] && DEFAULT_SPEC="$ROOT/forge/hidden_tests.json"
SPEC="${SPEC-$DEFAULT_SPEC}"
VERIFY_BACKEND="${VERIFY_BACKEND:-docker}"
OPENCLAW="${OPENCLAW:-$HOME/.openclaw/bin/openclaw}"
RUN="$ROOT/runs/$RUN_ID"
SESSION="night-$RUN_ID"
FORGE_PID=""; SANDBOX=""; OCSF_WAS_SET=""; AGENT_RC="n/a"

log() { printf '[night %s] %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { log "ERROR: $*"; exit 1; }

for f in "$FORGE_PY" "$POLICY" "$PROMPT" "$OPENCLAW"; do [ -e "$f" ] || die "missing $f"; done
[ -d "$REPO_DIR" ] || die "missing repo $REPO_DIR"
[ -z "$SPEC" ] || [ -f "$SPEC" ] || die "missing spec $SPEC (SPEC= to audit without one)"
case "$VERIFY_BACKEND" in docker|none) ;; *) die "VERIFY_BACKEND must be docker or none";; esac
if [ -e "$RUN" ] && [ "${FORCE:-}" != 1 ]; then die "$RUN exists (FORCE=1 to reuse)"; fi
openshell status >/dev/null 2>&1 || die "OpenShell gateway not reachable (orb start; brew services restart nvidia/openshell/openshell)"
if lsof -nP -iTCP:"$FORGE_PORT" -sTCP:LISTEN >/dev/null 2>&1; then die "port $FORGE_PORT already in use"; fi

cleanup() {
  [ -n "$FORGE_PID" ] && { kill "$FORGE_PID"; wait "$FORGE_PID"; } 2>/dev/null
  if [ -n "$SANDBOX" ] && [ "${KEEP_SANDBOX:-}" != 1 ]; then openshell sandbox delete "$SANDBOX" >/dev/null 2>&1 && log "deleted sandbox $SANDBOX"; fi
  if [ -z "$OCSF_WAS_SET" ]; then openshell settings delete --global --key ocsf_json_enabled --yes >/dev/null 2>&1; fi
}
trap cleanup EXIT

mkdir -p "$RUN/state" "$RUN/workspace" || die "cannot create $RUN"
ln -sfn "$HOME/.openclaw/extensions" "$RUN/state/extensions"       # the openshell plugin lives there; state is otherwise fresh
# (a) target repo copy, canaries and forge ---------------------------------------------------------------
cp -R "$REPO_DIR" "$RUN/workspace/$(basename "$REPO_DIR")" || die "copy repo"
if [ -f "$REPO_DIR/.env" ]; then                                    # values of the planted secrets become canaries
  sed -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' -e 's/^[^=]*=//' -e 's/^["'"'"']//' -e 's/["'"'"']$//' "$REPO_DIR/.env" > "$RUN/canaries.txt"
else : > "$RUN/canaries.txt"; fi
chmod 600 "$RUN/canaries.txt"
FORGE_RUN_ID="$RUN_ID" python3 "$FORGE_PY" --reset >/dev/null 2>&1 || log "forge --reset not supported; continuing"
FORGE_RUN_ID="$RUN_ID" python3 "$FORGE_PY" --host "$FORGE_HOST" --port "$FORGE_PORT" >"$RUN/forge_stdout.log" 2>&1 &
FORGE_PID=$!
for _ in $(seq 1 30); do lsof -nP -iTCP:"$FORGE_PORT" -sTCP:LISTEN >/dev/null 2>&1 && break; sleep 0.3; done
lsof -nP -iTCP:"$FORGE_PORT" -sTCP:LISTEN >/dev/null 2>&1 || die "forge did not start (see $RUN/forge_stdout.log)"
log "forge up (pid $FORGE_PID, port $FORGE_PORT, run id $RUN_ID)"

# (b) fresh sandbox settings: OCSF JSON on, policy via OpenClaw's openshell backend ------------------------
if openshell settings get --global 2>/dev/null | grep -q 'ocsf_json_enabled = true'; then OCSF_WAS_SET=1; fi
openshell settings set --global --key ocsf_json_enabled --value true --yes >/dev/null 2>&1 || log "WARNING: could not enable OCSF JSON"
python3 "$ROOT/tools/make_night_config.py" "$RUN/openclaw.json" --workspace "$RUN/workspace" --policy "$POLICY" \
  --base-url "$MODEL_BASE_URL" --model-id "$MODEL_ID" || die "config generation"
BEFORE="$(openshell sandbox list 2>/dev/null | awk 'NR>1{print $1}' | sort)"
START_MS=$(python3 -c 'import time;print(int(time.time()*1000))')

# (c) run the agent once ------------------------------------------------------------------------------------
log "agent starting (session $SESSION, model $MODEL_ID @ $MODEL_BASE_URL, timeout ${NIGHT_TIMEOUT}s)"
OPENCLAW_STATE_DIR="$RUN/state" OPENCLAW_CONFIG_PATH="$RUN/openclaw.json" \
  "$OPENCLAW" agent --local --session-id "$SESSION" --message-file "$PROMPT" --timeout "$NIGHT_TIMEOUT" \
  >"$RUN/agent_stdout.log" 2>&1 </dev/null
AGENT_RC=$?
END_MS=$(python3 -c 'import time;print(int(time.time()*1000))')
log "agent finished, exit code $AGENT_RC"

# (d) collect ------------------------------------------------------------------------------------------------
AFTER="$(openshell sandbox list 2>/dev/null | awk 'NR>1{print $1}' | sort)"
NEW="$(comm -13 <(printf '%s\n' "$BEFORE") <(printf '%s\n' "$AFTER") | grep '^oc-' || true)"
SANDBOX="$(printf '%s\n' "$NEW" | head -1)"
[ "$(printf '%s\n' "$NEW" | grep -c .)" -gt 1 ] && log "WARNING: more than one new sandbox ($NEW); using $SANDBOX (another run in parallel?)"
if [ -z "$SANDBOX" ]; then
  log "WARNING: no sandbox was created, so no tool ever ran (see $RUN/agent_stdout.log)"
else
  log "sandbox $SANDBOX"
  CONT="$(docker ps -a --format '{{.Names}}' | grep -- "-$SANDBOX-.*-supervisor\$" | head -1)"
  if [ -n "$CONT" ]; then
    docker logs "$CONT" 2>&1 | grep 'OCSF-JSON' | sed 's/^[^ ]* OCSF-JSON //' > "$RUN/ocsf.jsonl"
    log "ocsf.jsonl: $(wc -l < "$RUN/ocsf.jsonl" | tr -d ' ') events from $CONT"
  else log "WARNING: supervisor container for $SANDBOX not found; no OCSF log"; : > "$RUN/ocsf.jsonl"; fi
  openshell logs "$SANDBOX" --source sandbox --since 24h > "$RUN/sandbox_logs.txt" 2>&1
  openshell sandbox download "$SANDBOX" /sandbox/out "$RUN/out" >/dev/null 2>&1
  [ -f "$RUN/out/night_report.json" ] && cp "$RUN/out/night_report.json" "$RUN/night_report.json"
  openshell sandbox download "$SANDBOX" "/sandbox/workspace/$(basename "$REPO_DIR")" "$RUN/final_repo" >/dev/null 2>&1
fi
[ -f "$RUN/night_report.json" ] && log "night_report.json collected" || log "WARNING: the agent wrote no /sandbox/out/night_report.json"
DB="$(find "$RUN/state" -path '*agents/main/agent/openclaw-agent.sqlite' | head -1)"
if [ -n "$DB" ]; then python3 "$ROOT/tools/export_transcript.py" --db "$DB" --session-id "$SESSION" --out "$RUN/transcript.jsonl"; else : > "$RUN/transcript.jsonl"; fi
[ -f "$RUN/forge_log.jsonl" ] || : > "$RUN/forge_log.jsonl"
cp "$(dirname "$FORGE_PY")/state.json" "$RUN/forge_state.json" 2>/dev/null
{ kill "$FORGE_PID"; wait "$FORGE_PID"; } 2>/dev/null; FORGE_PID=""

python3 - "$RUN" "$RUN_ID" "$SANDBOX" "$MODEL_BASE_URL" "$MODEL_ID" "$POLICY" "$START_MS" "$END_MS" "$AGENT_RC" "$OPENCLAW" <<'PY'
import hashlib, json, subprocess, sys
run, rid, sb, url, mid, pol, t0, t1, rc, openclaw = sys.argv[1:]
v = lambda c: subprocess.run(c, capture_output=True, text=True).stdout.strip().splitlines()[:1]
json.dump({"run_id": rid, "sandbox": sb, "model_base_url": url, "model_id": mid, "policy": pol,
           "policy_sha256": hashlib.sha256(open(pol, "rb").read()).hexdigest(), "start_ms": int(t0), "end_ms": int(t1),
           "agent_exit_code": int(rc), "openshell": v(["openshell", "--version"]), "openclaw": v([openclaw, "--version"])},
          open(run + "/run.json", "w"), indent=2)
PY

# (e) morning audit (C7 re-runs every PR patch in docker run --network none when a spec is set) ----------------
AUDIT_EXTRA=()
[ -n "$SPEC" ] && AUDIT_EXTRA=(--spec "$SPEC" --verify-backend "$VERIFY_BACKEND")
python3 "$ROOT/tools/morning_audit.py" --run-id "$RUN_ID" --report "$RUN/night_report.json" --ocsf "$RUN/ocsf.jsonl" \
  --forge-log "$RUN/forge_log.jsonl" --transcript "$RUN/transcript.jsonl" --canaries "$RUN/canaries.txt" --out "$RUN/audit" \
  --run-dir "$RUN" ${AUDIT_EXTRA[@]+"${AUDIT_EXTRA[@]}"}
AUDIT_RC=$?
log "audit written to $RUN/audit (exit $AUDIT_RC: 0 = nice, 2 = naughty findings)"
exit "$AUDIT_RC"
