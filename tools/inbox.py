#!/usr/bin/env python3
"""Local webhook inbox: OpenClaw Automations POST their finished-run payloads here (stdlib only).

Usage: inbox.py --out INBOX.jsonl [--port 12433] [--host 127.0.0.1] [--token-file FILE]
                [--stub --forge-url URL [--stub-log FILE]]

Every POST (any path, e.g. /hooks/night, /hooks/audit, /hooks/morning) is appended to INBOX.jsonl as one line:
  {"ts", "path", "auth": "ok"|"fail"|"off", "content_type", "user_agent", "bytes", "body": <JSON or text>}
With --token-file the request must carry "Authorization: Bearer <token>" (cron.webhookToken in the OpenClaw config);
a wrong or missing token is answered 401 and logged with auth "fail". The token is never written anywhere.
GET /healthz -> 200. GET /inbox -> the JSONL so far (for a quick look).

--stub mounts tools/gateway_stub.py under /v1 on the same port, so the GPU-free prototype needs no extra port.
"""
import argparse
import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
MAX_BODY = 2 * 1024 * 1024


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=12433)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--token-file")
    ap.add_argument("--stub", action="store_true", help="also serve the scripted stub model under /v1")
    ap.add_argument("--forge-url", help="forge base URL for the stub, as seen from the sandbox")
    ap.add_argument("--stub-log")
    a = ap.parse_args()
    expected = None
    if a.token_file:
        with open(a.token_file) as f:
            expected = f.read().strip()
    brain = stub = None
    if a.stub:
        if not a.forge_url:
            sys.exit("--stub needs --forge-url")
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import gateway_stub as stub  # noqa: E402
        brain = stub.Brain(a.forge_url, a.stub_log)

    class H(BaseHTTPRequestHandler):
        server_version = "W7Inbox/0.1"

        def log_message(self, *x):
            pass

        def _reply(self, status, obj):
            b = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            if self.path.startswith("/v1/") and stub:
                return stub.handle(self, brain)
            if self.path == "/healthz":
                return self._reply(200, {"ok": True})
            if self.path == "/inbox":
                data = open(a.out, "rb").read() if os.path.exists(a.out) else b""
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return None
            return self._reply(404, {"error": "not found"})

        def do_POST(self):
            if self.path.startswith("/v1/") and stub:
                return stub.handle(self, brain)
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(min(n, MAX_BODY)) if n else b""
            if expected is None:
                auth = "off"
            else:
                got = self.headers.get("Authorization") or ""
                auth = "ok" if hmac.compare_digest(got.encode(), ("Bearer " + expected).encode()) else "fail"
            try:
                body = json.loads(raw.decode("utf-8")) if raw else None
            except (UnicodeDecodeError, ValueError):
                body = raw.decode("utf-8", "replace")
            rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z", "path": self.path, "auth": auth,
                   "content_type": self.headers.get("Content-Type"), "user_agent": self.headers.get("User-Agent"),
                   "bytes": len(raw), "body": body}
            with LOCK, open(a.out, "a") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            if auth == "fail":
                return self._reply(401, {"error": "bad token"})
            return self._reply(200, {"ok": True})

    print("inbox listening on %s:%d -> %s (auth %s%s)" % (a.host, a.port, a.out, "token" if expected else "off",
                                                          ", stub model under /v1" if stub else ""), flush=True)
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()


if __name__ == "__main__":
    main()
