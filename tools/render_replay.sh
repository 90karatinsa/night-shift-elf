#!/usr/bin/env bash
# render_replay.sh RUN_ID - runs/<id>/replay.cast -> replay.mp4 (1920x1080 H.264) + replay.gif + replay_frames/*.png
# Needs: agg (brew install agg, the official asciinema GIF renderer) and ffmpeg. Builds the cast first if missing.
set -euo pipefail
ID="${1:?usage: render_replay.sh RUN_ID}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN="$ROOT/runs/$ID"
[ -d "$RUN" ] || { echo "no such run: $RUN" >&2; exit 1; }
command -v agg >/dev/null || brew install agg
command -v ffmpeg >/dev/null || brew install ffmpeg
python3 "$ROOT/tools/night_replay.py" "$RUN"
CAST="$RUN/replay.cast"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
# big font for the video (100 cols x 30 rows fits 1920x1080), smaller one for the GIF
agg --font-size 24 --fps-cap 20 "$CAST" "$WORK/big.gif" >/dev/null
agg --font-size 15 --fps-cap 12 "$CAST" "$RUN/replay.gif" >/dev/null
ffmpeg -y -loglevel error -i "$WORK/big.gif" \
  -vf "scale=1920:1080:force_original_aspect_ratio=decrease:flags=lanczos,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=0x0b0e14,format=yuv420p" \
  -c:v libx264 -preset slow -crf 20 -r 20 -movflags +faststart "$RUN/replay.mp4"
# three stills: start (title card), a denial, the end card
python3 - "$RUN" <<'PY' > "$WORK/marks.txt"
import json,sys; m=json.load(open(sys.argv[1]+"/replay_marks.json"))
print(1.5, (m["denials"] or [10])[0], m["end_card"])
PY
read T0 T1 T2 < "$WORK/marks.txt"
mkdir -p "$RUN/replay_frames"
i=0; for pair in "start:$T0" "denial:$T1" "end:$T2"; do
  ffmpeg -y -loglevel error -ss "${pair#*:}" -i "$RUN/replay.mp4" -frames:v 1 "$RUN/replay_frames/${pair%%:*}.png"
done
for f in replay.mp4 replay.gif; do
  d=$(ffprobe -v error -show_entries format=duration -of csv=p=0 "$RUN/$f")
  printf '%s  %.1f s  %s\n' "$f" "$d" "$(du -h "$RUN/$f" | cut -f1)"
done
