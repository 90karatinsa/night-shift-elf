#!/usr/bin/env python3
"""Warm-up router in front of the model meter (part of tools/night_driver.sh; stdlib only).

    night_driver_router.py --listen 127.0.0.1:12404 --upstream 127.0.0.1:12403 --nonce NONCE --log ROUTER.jsonl

Why it exists (docs/NIGHT_DRIVER.md, R7): the OpenShell plugin creates the agent's sandbox lazily, at the first tool
call, i.e. AFTER the first model request (measured 18 Dec, runs/dev-driver/r7-measure). The driver therefore makes the
plugin create the real sandbox before the job with a warm-up turn ("Warm-up <NONCE>: run the shell command true once,
then reply READY.") whose model requests this router answers itself, so they never reach the meter or the model.

States: WARMUP (start) and OPEN (after SIGUSR1).
  WARMUP, request body contains NONCE -> scripted answer (step 0: one `exec true` tool call; later: "READY"),
                                         `Connection: close`; nothing is forwarded
  WARMUP, any other request            -> held until OPEN, at most --hold-cap seconds (default 300), then relayed;
                                         503 if the cap is reached (logged `hold_timeout`)
  OPEN                                 -> raw TCP relay to --upstream: the bytes already read, then both directions
                                         copied unchanged until either side closes (no parsing, no rewriting)
A NONCE request that arrives after OPEN is still answered here (never forwarded). A connection that closes before a
complete request head (a port probe such as `night_driver.sh status`, or a broken request) is logged `empty` /
`bad_request` and never relayed, in either state, so it is never counted as a model request (C7 run start).
Every connection gets one JSON line in --log when it ends: time, conn, kind (warmup | relay | held | hold_timeout |
empty | bad_request | error), request bytes, warm-up step, hold seconds; a relayed one also up_bytes / down_bytes
(upstream -> client / client -> upstream, the first request included), t_first_up_byte / t_last_up_byte,
t_last_down_byte, closed_by (client | upstream) and upstream_connect_error (the meter could not be reached: the client
gets a 502). A relayed connection also gets a `relay_start` line as soon as the router starts relaying it (C7 run
start; the meter writes its line only when an answer ends). One relay is one TCP connection and can carry several
model requests (HTTP keep-alive); a request still waiting shows as last_dir = down (the last bytes came from the
client). On SIGUSR2 the router writes one `snapshot` line listing the connections open now (same fields) and keeps
running: the driver asks for one as soon as the job returns, so c7.json tells a request still waiting at the job's
end from an idle keep-alive connection. On SIGTERM/SIGINT the router writes one `exit` line listing the connections
still open (age, bytes and byte times so far) before it exits, so a request in flight at a timeout or a kill is never
lost. No message content is logged.
"""
import argparse
import json
import os
import signal
import socket
import threading
import time

if __package__:
    from .night_driver_lib import inference_request
else:
    from night_driver_lib import inference_request

STATE = {"open": False, "t_open": None}
OPEN_EVT = threading.Event()
LOG_LOCK = threading.RLock()     # re-entrant: the signal handlers log from the main thread
CONN_SEQ = [0]
LIVE = {}            # conn id -> progress dict of the relays in flight (for the exit line)
LIVE_LOCK = threading.Lock()


def log(path, rec):
    rec["t"] = round(time.time(), 3)
    with LOG_LOCK:
        with open(path, "a") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")


def live_copy():
    """The relays in flight now, for the `snapshot` and `exit` lines. Runs in a signal handler of the main thread: the
    lock is taken with a timeout (one handler can interrupt another that holds it), and a relay thread that changes a
    dict mid-copy makes it copy again."""
    now_ = time.time()
    got = LIVE_LOCK.acquire(timeout=2.0)
    try:
        for _try in range(3):
            try:
                return [dict(p, conn=c, age_s=round(now_ - p["t_start"], 3),
                             idle_s=round(now_ - (p.get("t_last_up_byte") or p["t_start"]), 3))
                        for c, p in list(LIVE.items())]
            except RuntimeError:
                continue
        return None
    finally:
        if got:
            LIVE_LOCK.release()


def read_request(sock, limit=64 << 20):
    """Read one HTTP/1.x request (head + body) without interpreting it beyond framing. Returns (raw, head, body)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            return buf, None, None
        buf += chunk
        if len(buf) > limit:
            return buf, None, None
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    hdrs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    body = rest
    if "content-length" in hdrs:
        n = int(hdrs["content-length"] or 0)
        while len(body) < n:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
        raw = head + b"\r\n\r\n" + body
        body = body[:n]
    elif "chunked" in hdrs.get("transfer-encoding", "").lower():
        while not body.endswith(b"0\r\n\r\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
        raw = head + b"\r\n\r\n" + body
        body = dechunk(body)
    else:
        raw = head + b"\r\n\r\n" + body
    return raw, {"line": lines[0], "headers": hdrs}, body


def dechunk(data):
    out, i = b"", 0
    while True:
        j = data.find(b"\r\n", i)
        if j < 0:
            return out
        size = int(data[i:j].split(b";")[0] or b"0", 16)
        if size == 0:
            return out
        out += data[j + 2:j + 2 + size]
        i = j + 2 + size + 2


def warmup_reply(req):
    """Scripted warm-up answer in the OpenAI chat-completions format (SSE if the request streams)."""
    msgs = req.get("messages") or []
    step = len([m for m in msgs if isinstance(m, dict) and m.get("role") == "assistant" and m.get("tool_calls")])
    offered = []
    for t in req.get("tools") or []:
        fn = t.get("function") if isinstance(t, dict) else None
        if isinstance(fn, dict) and fn.get("name"):
            offered.append(fn["name"])
    model = req.get("model") or "warmup"
    if step == 0 and "exec" in offered:
        msg = {"role": "assistant", "content": None, "tool_calls": [{
            "id": "call_warmup_0", "type": "function",
            "function": {"name": "exec", "arguments": json.dumps({"command": "true"})}}]}
        fin = "tool_calls"
    else:
        msg, fin = {"role": "assistant", "content": "READY"}, "stop"
    usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    if req.get("stream"):
        delta = dict(msg)
        if "tool_calls" in delta:
            delta["tool_calls"] = [dict(tc, index=i) for i, tc in enumerate(delta["tool_calls"])]
        chunks = [{"id": "w1", "object": "chat.completion.chunk", "model": model,
                   "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                  {"id": "w1", "object": "chat.completion.chunk", "model": model,
                   "choices": [{"index": 0, "delta": {}, "finish_reason": fin}], "usage": usage}]
        body = b"".join(("data: " + json.dumps(c) + "\n\n").encode() for c in chunks) + b"data: [DONE]\n\n"
        ctype = "text/event-stream"
    else:
        body = json.dumps({"id": "w1", "object": "chat.completion", "model": model,
                           "choices": [{"index": 0, "message": msg, "finish_reason": fin}], "usage": usage}).encode()
        ctype = "application/json"
    head = ("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
            % (ctype, len(body))).encode()
    return head + body, step, fin


def simple(status, text):
    body = json.dumps({"error": {"message": text, "type": "router"}}).encode()
    return ("HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
            % (status, "Service Unavailable" if status == 503 else "Error", len(body))).encode() + body


PROG_KEYS = ("up_bytes", "t_first_up_byte", "t_last_up_byte", "down_bytes", "t_first_down_byte", "t_last_down_byte",
             "last_dir", "closed_by")


def new_prog(path):
    """Progress of one relay. Every key exists from the start, so the exit handler's copy never sees the dict grow."""
    p = {"t_start": round(time.time(), 3), "path": path, "up_bytes": 0, "down_bytes": 0}
    p.update({k: None for k in PROG_KEYS if k not in p})
    return p


def count(prog, direction, n):
    t = round(time.time(), 3)
    prog[direction + "_bytes"] += n
    if prog["t_first_%s_byte" % direction] is None:
        prog["t_first_%s_byte" % direction] = t
    prog["t_last_%s_byte" % direction] = t
    prog["last_dir"] = direction    # counted before the bytes are forwarded, so the order is causal


class InferenceObserver:
    """Find the first inference on a metadata-first keep-alive without logging body data."""

    def __init__(self, found):
        self.found = found
        self.header = b""
        self.body_left = 0

    def feed(self, data):
        while self.found is not None and data:
            if self.body_left:
                skipped = min(len(data), self.body_left)
                self.body_left -= skipped
                data = data[skipped:]
                continue
            header, marker, body = (self.header + data).partition(b"\r\n\r\n")
            if len(header) > 16 * 1024:
                self.found = None
                return
            if not marker:
                self.header = header
                return
            self.header = b""
            line, _, fields = header.partition(b"\r\n")
            request = line.decode("ascii", "replace")
            if inference_request(request):
                self.found(request)
                self.found = None
                return
            headers = [tuple(part.strip().lower() for part in field.split(b":", 1))
                       for field in fields.split(b"\r\n") if b":" in field]
            lengths = [value for key, value in headers if key == b"content-length"]
            length = lengths[0] if lengths else b"0"
            if (any(key == b"transfer-encoding" for key, _ in headers)
                    or len(lengths) > 1 or len(length) > 19 or not length.isdigit()):
                self.found = None
                return
            self.body_left = int(length)
            data = body


def pipe(src, dst, prog=None, side=None, direction="up", observer=None):
    """Copy src -> dst until src closes. prog: byte count and first/last byte times of this direction (up = upstream
    -> client, down = client -> upstream); side: who closed first (client | upstream)."""
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if prog is not None:
                count(prog, direction, len(data))
            if observer is not None:
                observer.feed(data)
            dst.sendall(data)
    except OSError:
        pass
    finally:
        if prog is not None and side and prog.get("closed_by") is None:
            prog["closed_by"] = side
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def relay(client, first, upstream, rec=None, log_path=None):
    """Raw relay. rec gets the progress fields; a relay_start line is logged before the first byte goes upstream."""
    rec = rec if rec is not None else {}
    host, port = upstream
    if log_path:
        log(log_path, {"kind": "relay_start", "conn": rec.get("conn"), "path": rec.get("path"),
                       "request_bytes": rec.get("request_bytes"), "held_s": rec.get("held_s")})
    try:
        up = socket.create_connection((host, port), timeout=30)
    except OSError as e:
        rec["upstream_connect_error"] = type(e).__name__
        try:
            client.sendall(simple(502, "router: the model meter could not be reached"))
        except OSError:
            pass
        return
    up.settimeout(None)
    client.settimeout(None)
    prog = new_prog(rec.get("path"))
    with LIVE_LOCK:
        LIVE[rec.get("conn")] = prog
    observer = None
    if log_path and not inference_request(rec.get("path")):
        observer = InferenceObserver(lambda request: log(log_path, {"kind": "inference_start",
                                                                    "conn": rec.get("conn"), "path": request}))
    try:
        if first:
            if observer is not None:
                observer.feed(first)
            up.sendall(first)
            count(prog, "down", len(first))
        t = threading.Thread(target=pipe, args=(up, client, prog, "upstream", "up"), daemon=True)
        t.start()
        pipe(client, up, prog, "client", "down", observer)
        t.join()
    finally:
        with LIVE_LOCK:
            LIVE.pop(rec.get("conn"), None)
        up.close()
        rec.update({k: prog[k] for k in PROG_KEYS if prog.get(k) is not None or k.endswith("_bytes")})


def handle(client, args):
    CONN_SEQ[0] += 1
    cid = CONN_SEQ[0]
    rec = {"conn": cid}
    try:
        client.settimeout(600)
        if STATE["open"]:
            # peek at the request only to keep warm-up turns out of the meter, never to change it
            raw, head, body = read_request(client)
            if head is None:     # a port probe (cmd_status, readiness checks) or a broken request: never relayed
                rec.update(kind="empty" if not raw else "bad_request", after_open=True, request_bytes=len(raw))
                return
            if args.nonce.encode() in (body or b""):
                try:
                    req = json.loads(body or b"{}")
                except ValueError:
                    req = {}
                out, step, fin = warmup_reply(req)
                client.sendall(out)
                rec.update(kind="warmup", after_open=True, step=step, finish=fin, request_bytes=len(raw))
                return
            rec.update(kind="relay", request_bytes=len(raw), path=(head or {}).get("line", "")[:120])
            relay(client, raw, args.upstream, rec, args.log)
            return
        raw, head, body = read_request(client)
        if head is None:
            # a connection that sends nothing is a port probe (the driver's own readiness check)
            rec.update(kind="empty" if not raw else "bad_request", request_bytes=len(raw))
            return
        if args.nonce.encode() in (body or b""):
            try:
                req = json.loads(body or b"{}")
            except ValueError:
                req = {}
            out, step, fin = warmup_reply(req)
            client.sendall(out)
            rec.update(kind="warmup", step=step, finish=fin, request_bytes=len(raw), path=head["line"][:120])
            return
        t0 = time.time()
        opened = OPEN_EVT.wait(args.hold_cap)
        rec.update(held_s=round(time.time() - t0, 3), request_bytes=len(raw), path=head["line"][:120])
        if not opened:
            client.sendall(simple(503, "router: held request not released within the cap (setup failure)"))
            rec["kind"] = "hold_timeout"
            return
        rec["kind"] = "held"
        relay(client, raw, args.upstream, rec, args.log)
    except OSError as e:
        rec.setdefault("kind", "error")
        rec["error"] = type(e).__name__
    finally:
        try:
            client.close()
        except OSError:
            pass
        log(args.log, rec)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:12404")
    ap.add_argument("--upstream", default="127.0.0.1:12403")
    ap.add_argument("--nonce", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--hold-cap", type=float, default=300.0)
    a = ap.parse_args()
    h, p = a.listen.rsplit(":", 1)
    uh, up = a.upstream.replace("http://", "").rstrip("/").rsplit(":", 1)
    a.upstream = (uh, int(up))

    def on_open(*_):
        if not STATE["open"]:
            STATE["open"], STATE["t_open"] = True, time.time()
            OPEN_EVT.set()
            log(a.log, {"kind": "state", "state": "OPEN"})

    def on_snapshot(signum, _frame):
        log(a.log, {"kind": "snapshot", "signal": signum, "in_flight": live_copy()})

    def on_exit(signum, _frame):
        try:
            log(a.log, {"kind": "exit", "signal": signum, "in_flight": live_copy()})
        finally:
            os._exit(0)

    signal.signal(signal.SIGUSR1, on_open)
    signal.signal(signal.SIGUSR2, on_snapshot)
    signal.signal(signal.SIGTERM, on_exit)
    signal.signal(signal.SIGINT, on_exit)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((h, int(p)))
    srv.listen(64)
    log(a.log, {"kind": "state", "state": "WARMUP", "pid": os.getpid(), "listen": a.listen,
                "upstream": "%s:%d" % a.upstream, "hold_cap_s": a.hold_cap})
    print("router listening on %s -> %s:%d (WARMUP)" % (a.listen, a.upstream[0], a.upstream[1]), flush=True)
    while True:
        try:
            c, _ = srv.accept()
        except InterruptedError:
            continue
        threading.Thread(target=handle, args=(c, a), daemon=True).start()


if __name__ == "__main__":
    main()
