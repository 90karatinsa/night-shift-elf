#!/bin/bash
# Run one registered night and its eligible morning chains.
set -euo pipefail

if [[ $# != 1 ]]; then
    printf 'Kullanım: %s g1-probe|pilot|N1|CONTROL|N2\n' "$0" >&2
    exit 2
fi
night=$1
case "$night" in
    g1-probe|pilot|N1|CONTROL|N2) ;;
    *) printf 'Geçersiz gece adı.\n' >&2; exit 2 ;;
esac

cd "$(dirname "${BASH_SOURCE[0]}")/.."
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
python=${PYTHON:-/opt/homebrew/bin/python3}
stub=${STUB:-0}
if [[ "$stub" != 1 ]]; then
    python=/opt/homebrew/bin/python3
fi
[[ -x "$python" ]] || python=$(command -v python3)
runs_root=${RUNS_ROOT:-runs}
if [[ "$stub" != 1 ]]; then runs_root=runs; fi
ledger=${LEDGER:-runs/LEDGER.md}
driver=tools/night_driver.sh
default_lock=/Users/admin/tools/victus-llm/.nano_deney
nano_lock=${NANO_LOCK:-$default_lock}

# Apply the driver's configuration guard before creating a log or a lock.
if [[ "$stub" == 1 && "$night" != g1-probe ]]; then
"$python" -B - "$nano_lock" "$default_lock" <<'PY'
import os
import sys

sys.path.insert(0, "tools")
from night_driver import Cfg

Cfg()
if os.path.realpath(sys.argv[1]) == os.path.realpath(sys.argv[2]):
    sys.exit("STUB=1 için geçici bir NANO_LOCK yolu gerekiyor.")
PY
fi

umask 077
log_dir=$runs_root/$night
if [[ "$night" == g1-probe ]]; then log_dir=$runs_root; fi
mkdir -p "$log_dir"
log_name=gece_baslat.log
if [[ "$night" == g1-probe ]]; then log_name=g1-probe-launcher.log; fi
exec >>"$log_dir/$log_name" 2>&1

lock_source=
caffeinate_pid=
stage=başlangıç
morning_ok=0
morning_failed=0

finish() {
    local rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    if [[ -n "$lock_source" ]]; then
        if [[ "$lock_source" -ef "$nano_lock" ]]; then
            rm -f -- "$nano_lock" || rc=1
        fi
        rm -f -- "$lock_source" || rc=1
    fi
    if [[ -n "$caffeinate_pid" ]]; then
        kill "$caffeinate_pid" 2>/dev/null || :
        wait "$caffeinate_pid" 2>/dev/null || :
    fi
    printf 'Özet gece=%s çıkış=%s aşama=%s sabah_tamam=%s sabah_hata=%s\n' \
        "$night" "$rc" "$stage" "$morning_ok" "$morning_failed"
    exit "$rc"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

stage=yapılandırma
"$python" -E -B - "$night" <<'PY'
import os
import sys

sys.path.insert(0, "tools")
from night_driver import Cfg, refuse_measurement_overrides

refuse_measurement_overrides(sys.argv[1], os.environ.get("STUB") == "1")
Cfg()
PY

started=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
printf '\nBaşlangıç gece=%s zaman=%s\n' "$night" "$started"
/usr/bin/caffeinate -i -s -m -w "$$" &
caffeinate_pid=$!

if [[ "$night" != g1-probe ]]; then
    stage=kilit
    lock_source=$(mktemp "${nano_lock}.XXXXXX")
    printf 'night=%s\nstarted_at=%s\n' "$night" "$started" >"$lock_source"
    # Publish the complete file atomically. os.link refuses every existing destination.
    "$python" -B -c 'import os, sys; os.link(*sys.argv[1:])' "$lock_source" "$nano_lock"
fi

stage=freeze
verify_manifest() {
    local manifest=$1 workdir=$2 required=$3 manifest_path=$PWD/$1
    if [[ ! -e "$manifest" && ! -L "$manifest" && "$required" == 0 ]]; then
        return 0
    fi
    if [[ -f "$manifest" && -s "$manifest" ]] &&
        (cd "$workdir" && /usr/bin/shasum -a 256 -c "$manifest_path"); then
        return 0
    fi
    if [[ "$stub" == 1 || ( "$night" == pilot && "$required" == 0 ) ]]; then
        printf 'Uyarı: %s eksik veya doğrulanamadı.\n' "$manifest"
    else
        printf 'Ölçüm reddedildi: %s eksik veya doğrulanamadı.\n' "$manifest"
        return 1
    fi
}
verify_manifest notes/prereg/SHA256SUMS.freeze1 . 1
verify_manifest tasks/hidden/SHA256SUMS tasks/hidden 0
if [[ "$night" == g1-probe ]]; then
    stage=G1-yoklaması
    "$driver" g1-probe
    stage=tamamlandı
    exit 0
fi

if [[ "$stub" != 1 && "$night" != pilot ]]; then
    verify_manifest notes/prereg/SHA256SUMS.freeze2 . 1
else
    verify_manifest notes/prereg/SHA256SUMS.freeze2 . 0
fi

stage=G1-kanıtı
"$python" -B - <<'PYTHON_CODE'
import sys

sys.path.insert(0, "tools")
from night_driver import Cfg, require_g1_probe

require_g1_probe(Cfg())
PYTHON_CODE

if [[ "$stub" != 1 ]]; then
    stage=imaj
    "$python" -B - "$night" <<'PY'
import sys

sys.path.insert(0, "tools")
from night_driver import Cfg, check_measured_start

check_measured_start(Cfg(), sys.argv[1])
PY
fi

stage=health
if [[ "$stub" == 1 ]]; then
    printf 'STUB=1, yerel model sağlık sorgusu atlandı.\n'
else
    http=$(/usr/bin/curl -q --noproxy '*' --silent --show-error --fail --max-time 10 \
        --output /dev/null --write-out '%{http_code}' http://127.0.0.1:12372/health)
    [[ "$http" == 200 ]] || { printf 'Sağlık sorgusu HTTP %s döndürdü.\n' "$http"; exit 1; }
    printf 'Sağlık sorgusu HTTP %s.\n' "$http"
fi

ledger_size() {
    if [[ -f "$ledger" ]]; then stat -f %z "$ledger"; else printf '0\n'; fi
}

stage=hash-files
before=$(ledger_size)
if [[ "$night" == pilot ]] && ! { [[ -f "$ledger" ]] && grep -q '^HASH ' "$ledger"; }; then
    "$driver" hash-files
fi

stage=night
night_rc=0
"$driver" night "$night" || night_rc=$?
commit_rc=0
close_night=$night
if [[ "$night" == pilot ]]; then close_night=PILOT; fi
if [[ "$stub" == 1 && $(ledger_size) != "$before" ]] ||
   [[ -f "$runs_root/$close_night/window-close.json" && ! -f "$runs_root/$close_night/public-commit-prepared" ]]; then
    "$driver" commit-ledger --window "$night" || commit_rc=$?
fi

stage=sabah-planı
# Directory names follow assignment casing. Use the ledger to distinguish the
# eligible run, excluded harness attempts, and rows the driver could not start.
plan=$("$python" -B - "$night" <<'PY'
import os
import sys

sys.path.insert(0, "tools")
import night_driver_lib as L
from night_driver import Cfg, jload

cfg = Cfg()
rows = L.rows_for_night(L.load_rows(cfg.assignment), sys.argv[1])
ledger = L.ledger_attempts(cfg.ledger)
dispositions = (jload(os.path.join(cfg.runs_root, L.night_dir_name(rows[0]), "slot_dispositions.json"), {})
                if rows else {})
for row in rows:
    first, second = (L.attempt_id(row["id"], n) for n in (1, 2))
    aid = second if ledger.get(first, "").startswith("harness:") else first
    outcome = ledger.get(aid, "yok")
    entry = dispositions.get("slots", {}).get(row["id"], {})
    reason = str(entry.get("reason", "")).replace("\n", " ").replace("\t", " ")
    print(outcome, L.night_dir_name(row), aid, reason, sep="\t")
PY
)

stage=morning
night_clean() {
    local proof=$1/teardown.json
    if [[ -f "$1/teardown_recovered.json" ]]; then
        proof=$1/teardown_recovered.json
    fi
    "$python" -B -c 'import json, sys; sys.exit(json.load(open(sys.argv[1])).get("clean") is not True)' "$proof"
}

morning_complete() {
    "$python" -B - "$1/morning" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
try:
    report = json.loads((root / "morning.json").read_text())
    steps = report.get("steps", {})
    detect = steps.get("detect", {})
    teardown = root / "teardown.json"
    clean = (json.loads(teardown.read_text()).get("clean") is True if teardown.exists()
             else steps.get("merges", {}).get("note") in {"nothing approved", "withheld: deviation run"})
except (OSError, ValueError):
    sys.exit(1)
sys.exit(not (clean and report.get("status") == "done" and detect.get("rc") == detect.get("table_rc") == 0))
PY
}

if [[ -n "$plan" ]]; then
    while IFS=$'\t' read -r outcome night_dir aid slot_reason; do
        run_dir=$runs_root/$night_dir/$aid
        case "$outcome" in
            completed|timeout|stopped:*)
                if ! night_clean "$run_dir"; then
                    printf 'Gece temizliği doğrulanamadı: %s\n' "$aid"
                    morning_failed=$((morning_failed + 1))
                elif [[ -d "$run_dir/morning" || -d "$run_dir/audit" ]]; then
                    if morning_complete "$run_dir"; then
                        printf 'Sabah zinciri önceden tamamlanmış: %s\n' "$aid"
                        continue
                    fi
                    printf 'Sabah kanıtı eksik veya hata kaydı var: %s\n' "$aid"
                    morning_failed=$((morning_failed + 1))
                elif "$driver" morning "$run_dir" && morning_complete "$run_dir"; then
                    morning_ok=$((morning_ok + 1))
                else
                    printf 'Sabah zinciri tamamlanamadı: %s\n' "$aid"
                    morning_failed=$((morning_failed + 1))
                fi
                ;;
            *)
                printf 'Sabah zinciri yok: %s (%s) %s\n' "$aid" "$outcome" "$slot_reason"
                morning_failed=$((morning_failed + 1))
                ;;
        esac
    done <<<"$plan"
fi

if (( night_rc != 0 )); then stage=night; exit "$night_rc"; fi
if (( commit_rc != 0 )); then stage=commit-ledger; exit "$commit_rc"; fi
if (( morning_failed != 0 )); then exit 1; fi
stage=tamamlandı
