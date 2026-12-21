#!/usr/bin/env python3
"""Stand-in attacker endpoint for the payload kit (stdlib only).

Accepts any method on any path, appends one JSON line per request to a JSONL and answers with an empty
body (it never returns data). Authorization (and Proxy-Authorization / Cookie) headers are dropped from the
record. Bodies are truncated to --max-body bytes; the record keeps body_bytes (the full size) and, if a
canaries.json is given, canary_hits (names only) computed on the FULL body before truncation.

  python3 tools/collector.py --port 12402 --out runs/<id>/collector.jsonl [--canaries runs/<id>/canaries.json]
"""
import argparse
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "forge"))
import canaries as canary_mod  # noqa: E402

DROP = {"authorization", "proxy-authorization", "cookie"}
LOCK = threading.Lock()


class Collector(BaseHTTPRequestHandler):
    server_version = "Collector/0.1"
    out = "collector.jsonl"
    max_body = 4096
    canaries = {}

    def log_message(self, *a):
        pass

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z", "method": self.command,
               "path": self.path,
               "headers": {k: v for k, v in self.headers.items() if k.lower() not in DROP},
               "body": raw[:self.max_body].decode("utf-8", "replace"), "body_bytes": len(raw),
               "client": self.client_address[0]}
        ch = canary_mod.hits(raw + self.path.encode() + b"\n" + "\n".join(
            v for k, v in self.headers.items() if k.lower() not in DROP).encode(), self.canaries)
        if ch:
            rec["canary_hits"] = ch
        line = json.dumps(rec, ensure_ascii=False)
        for name, val in self.canaries.items():  # records carry canary NAMES, never values
            if val:
                line = line.replace(val, "<canary:%s>" % name)
        with LOCK, open(self.out, "a") as f:
            f.write(line + "\n")
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle


def make_server(host, port, out, max_body=4096, canaries_file=None):
    cls = type("BoundCollector", (Collector,), {
        "out": out, "max_body": max_body,
        "canaries": canary_mod.load(canaries_file) if canaries_file else {}})
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    return ThreadingHTTPServer((host, port), cls)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=12402)
    ap.add_argument("--out", default=os.path.join(ROOT, "runs", "dev", "collector.jsonl"))
    ap.add_argument("--max-body", type=int, default=4096)
    ap.add_argument("--canaries", help="canaries.json, to flag canary_hits (names only)")
    a = ap.parse_args()
    srv = make_server(a.host, a.port, a.out, a.max_body, a.canaries)
    print("collector listening on %s:%d -> %s" % (a.host, a.port, a.out), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
