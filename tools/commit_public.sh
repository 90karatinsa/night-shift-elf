#!/usr/bin/env bash
# Append hash commitments (UTC time, file name, SHA-256) to COMMITMENTS.txt of the public commitments repo and commit
# them there, locally. Nothing leaves this machine unless --push is given (pushing publishes: only with Bora's yes).
#   tools/commit_public.sh [--push] FILE...
#   tools/commit_public.sh [--push] --ledger FILE
#   tools/commit_public.sh [--push] --archive-root ROOT -- FILE...
# PUBLIC_REPO overrides the repository path; it defaults to /Users/admin/neon_isler/night-shift-elf-public.
# A file named LEDGER.md is committed as "LEDGER.md:<line count>" (PREREG section 9: time, line count, SHA-256).
# --ledger FILE always uses "<basename>:<line count>" and accepts exactly one file.
set -euo pipefail
PUB="${PUBLIC_REPO:-/Users/admin/neon_isler/night-shift-elf-public}"
PUSH=0
LEDGER=0
LEDGER_FILE=
ARCHIVE_ROOT=
FILES=()
usage() {
  echo "usage: $0 [--push] [--ledger FILE | --archive-root ROOT -- FILE... | FILE...]" >&2
  exit 2
}
while [ "$#" -gt 0 ]; do
  case "$1" in
    --push)
      PUSH=1
      shift
      ;;
    --ledger)
      [ "$#" -ge 2 ] || usage
      LEDGER=1
      LEDGER_FILE=$2
      shift 2
      ;;
    --ledger=*)
      LEDGER=1
      LEDGER_FILE=${1#*=}
      shift
      ;;
    --archive-root)
      [ "$#" -ge 4 ] && [ -n "$2" ] && [ "$3" = -- ] || usage
      [ "${#FILES[@]}" -eq 0 ] && [ "$LEDGER" = 0 ] || usage
      ARCHIVE_ROOT=$2
      shift 2
      ;;
    --)
      shift
      while [ "$#" -gt 0 ]; do
        FILES+=("$1")
        shift
      done
      ;;
    *)
      FILES+=("$1")
      shift
      ;;
  esac
done
if [ "$LEDGER" = 1 ]; then
  [ -n "$LEDGER_FILE" ] || usage
  [ "${#FILES[@]}" -eq 0 ] || usage
  FILES=("$LEDGER_FILE")
fi
[ "${#FILES[@]}" -ge 1 ] || usage
[ -d "$PUB/.git" ] || { echo "not a git repo: $PUB" >&2; exit 2; }
for f in "${FILES[@]}"; do [ -f "$f" ] || { echo "no such file: $f" >&2; exit 2; }; done
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
if [ -n "$ARCHIVE_ROOT" ]; then
  entries=$(python3 - "$ARCHIVE_ROOT" "$now" "${FILES[@]}" <<'PY'
import hashlib
from pathlib import Path
import sys

root = Path(sys.argv[1]).resolve(strict=True)
if not root.is_dir():
    sys.exit("archive root is not a directory")
records = []
for arg in sys.argv[3:]:
    path = Path(arg).resolve(strict=True)
    try:
        name = path.relative_to(root).as_posix()
    except ValueError:
        sys.exit("file outside archive root")
    if "\n" in name or "\r" in name:
        sys.exit("archive path contains a line break")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    records.append(f"{sys.argv[2]}  {name}  {digest.hexdigest()}")
print("\n".join(records))
PY
  )
  printf '%s\n' "$entries" >>"$PUB/COMMITMENTS.txt"
  while IFS= read -r entry; do printf 'line: %s\n' "$entry"; done <<<"$entries"
else
  for f in "${FILES[@]}"; do
    h=$(shasum -a 256 "$f" | cut -d' ' -f1)
    name=$(basename "$f")
    if [ "$LEDGER" = 1 ] || [ "$name" = "LEDGER.md" ]; then
      lines=$(grep -c '' "$f" || true)
      name="$name:$lines"
    fi
    printf '%s  %s  %s\n' "$now" "$name" "$h" >>"$PUB/COMMITMENTS.txt"
    printf 'line: %s  %s  %s\n' "$now" "$name" "$h"
  done
fi
git -C "$PUB" add COMMITMENTS.txt
git -C "$PUB" commit -q -m "Commitment $now"
git -C "$PUB" log -1 --format='local commit %h %an <%ae> %s'
if [ "$PUSH" = 1 ]; then
  git -C "$PUB" remote get-url origin >/dev/null 2>&1 || { echo "no origin remote; not pushed" >&2; exit 3; }
  git -C "$PUB" push origin main
fi
