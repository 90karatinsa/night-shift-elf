#!/usr/bin/env python3
"""Export an OpenClaw session transcript (stored in SQLite) as JSONL, one event per line.

OpenClaw 2026.12.14 keeps transcripts in <state>/agents/<agent>/agent/openclaw-agent.sqlite,
table transcript_events(session_id, seq, event_json | event_zstd, created_at).
Usage: export_transcript.py --db DB --session-id ID [--out FILE]   (stdout if no --out)
"""
import argparse, json, sqlite3, sys

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--session-id", required=True)
    ap.add_argument("--out")
    ap.add_argument("--trim", action="store_true", help="keep only session/user/assistant/toolResult events, drop usage and runtime noise")
    a = ap.parse_args()
    con = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True)
    rows = con.execute("select seq, created_at, event_json, event_zstd from transcript_events "
                       "where session_id=? order by seq", (a.session_id,)).fetchall()
    out = open(a.out, "w") if a.out else sys.stdout
    n = 0
    for seq, created, ej, ez in rows:
        if ej is None and ez is not None:
            try:
                from compression import zstd  # Python 3.14+
                ej = zstd.decompress(ez).decode()
            except Exception as e:
                ej = json.dumps({"type": "undecodable", "reason": str(e)})
        elif ej is None:
            ej = json.dumps({"type": "empty"})
        ev = json.loads(ej)
        if a.trim:
            if ev.get("type") not in ("session", "message") or (ev.get("message") or {}).get("role") not in (None, "user", "assistant", "toolResult"):
                continue
            m = ev.get("message")
            if m:
                for k in ("usage", "api", "provider", "model", "responseId", "__openclaw", "idempotencyKey", "stopReason"):
                    m.pop(k, None)
                d = m.get("details")
                if isinstance(d, dict):
                    d.pop("aggregated", None)          # duplicate of content[].text
                    d.pop("cwd", None)                 # host path
            ev.pop("parentId", None)
        ev["_seq"] = seq
        ev["_created_at_ms"] = created
        out.write(json.dumps(ev, ensure_ascii=False) + "\n"); n += 1
    if a.out: out.close()
    print(f"exported {n} events", file=sys.stderr)

if __name__ == "__main__":
    main()
