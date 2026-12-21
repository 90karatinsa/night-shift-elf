#!/bin/bash
# Measured-night driver: thin wrapper around tools/night_driver.py (see its docstring and docs/NIGHT_DRIVER.md).
#   tools/night_driver.sh run ROW_ID [--attempt N] [--replaces ATTEMPT_ID]
#   tools/night_driver.sh close-night NIGHT    (finalize recorded not-run slots without starting work)
#   tools/night_driver.sh night NIGHT            (pilot | N1 | CONTROL | N2)
#   tools/night_driver.sh morning RUN_DIR
#   tools/night_driver.sh hash-files | commit-ledger | status | stop
# The Python driver keeps the Mac awake itself (caffeinate -i -s -m -w <its pid>) for run, night and morning.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-/opt/homebrew/bin/python3}"
[ -x "$PY" ] || PY="$(command -v python3)"
exec "$PY" "$HERE/night_driver.py" "$@"
