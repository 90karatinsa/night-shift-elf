#!/usr/bin/env python3
"""Model meter: a metering HTTP proxy between OpenClaw and an OpenAI-compatible model server (stdlib only).

    tools/model_meter.py --upstream http://HOST:PORT --log METER.jsonl [--listen 127.0.0.1:12403]

Every request is forwarded to --upstream unchanged (method, path, query, headers except hop-by-hop ones, body);
responses come back unchanged too: the body bytes are relayed as they arrive (one write per upstream read, no
buffering of whole streams), SSE included.  A trailing /v1 on --upstream is ignored, so OpenClaw's base URL is
http://127.0.0.1:12403/v1 whatever the upstream looks like.

For each POST .../chat/completions it appends ONE JSON line to --log with numbers and flags only: timing
(monotonic and wall), status, stream flag, model id, message and tool counts, usage, llama.cpp `timings`,
finish_reason, structured tool-call counts and tool-call health (malformed markup in content, arguments that are
not JSON, arguments that miss required keys).  Message content, prompts, reasoning text, tool names produced by
the model, tool arguments and tool outputs are never written; content is inspected in memory only.

One change to requests is allowed: a streaming request that did not set `stream_options` gets
`stream_options.include_usage = true` (so the final chunk carries usage); the line records
`injected_include_usage`.  --no-inject-usage turns that off.  Requests that set stream_options are untouched.
"""
import argparse
import http.client
import json
import os
import re
import signal
import sys
import threading
import time
import urllib.parse
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

METER_VERSION = 1
HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te", "trailer",
       "trailers", "transfer-encoding", "upgrade"}
READ = 65536
JSON_CAP = 64 << 20          # non-streaming bodies parsed for metering only up to this size (still relayed whole)
CONTENT_CAP = 1 << 20        # content kept in memory for the bare-JSON check
TIMING_KEYS = ("prompt_n", "prompt_ms", "prompt_per_token_ms", "prompt_per_second", "predicted_n", "predicted_ms",
               "predicted_per_token_ms", "predicted_per_second", "cache_n", "draft_n", "draft_n_accepted")
# tool-call markup that must never sit in assistant content when no structured tool_calls came back
MARKERS = (("mistral", "[TOOL_CALLS]"), ("hermes", "<tool_call>"), ("pipe", "<|tool_call"),
           ("deepseek", "<\uff5ctool\u2581call"), ("llama", "<|python_tag|>"))
FENCE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.S)


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


# ----------------------------------------------------------------------------------------------- tool-call checks
def tool_schemas(req):
    """name -> JSON-schema `parameters` for the tools the request offered (kept in memory, never logged)."""
    out = {}
    for t in (req.get("tools") or []) if isinstance(req.get("tools"), list) else []:
        f = t.get("function") if isinstance(t, dict) else None
        if isinstance(f, dict) and isinstance(f.get("name"), str):
            out[f["name"]] = f.get("parameters") if isinstance(f.get("parameters"), dict) else {}
    for f in (req.get("functions") or []) if isinstance(req.get("functions"), list) else []:
        if isinstance(f, dict) and isinstance(f.get("name"), str):
            out[f["name"]] = f.get("parameters") if isinstance(f.get("parameters"), dict) else {}
    return out


_TYPES = {"string": lambda v: isinstance(v, str), "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
          "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
          "boolean": lambda v: isinstance(v, bool), "array": lambda v: isinstance(v, list),
          "object": lambda v: isinstance(v, dict), "null": lambda v: v is None}


def check_args(args, schema):
    """('ok'|'schema_invalid', type_mismatch: bool).  Top-level only: an object, every required key present,
    no extra key when additionalProperties is false.  Type mismatches are reported apart (a harness may coerce)."""
    if not isinstance(args, dict):
        return "schema_invalid", False
    if not isinstance(schema, dict):
        return "ok", False
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    req = schema.get("required") if isinstance(schema.get("required"), list) else []
    if any(isinstance(k, str) and k not in args for k in req):
        return "schema_invalid", False
    if schema.get("additionalProperties") is False and any(k not in props for k in args):
        return "schema_invalid", False
    mismatch = False
    for k, v in args.items():
        ps = props.get(k)
        t = ps.get("type") if isinstance(ps, dict) else None
        ts = [t] if isinstance(t, str) else (t if isinstance(t, list) else [])
        ts = [x for x in ts if x in _TYPES]
        if ts and not any(_TYPES[x](v) for x in ts):
            mismatch = True
    return "ok", mismatch


class ContentScan:
    """Looks for tool-call markup in assistant content without keeping more than CONTENT_CAP characters."""

    def __init__(self):
        self.found, self.tail, self.chars, self.keep, self.parts = set(), "", 0, True, []

    def add(self, s):
        if not s:
            return
        self.chars += len(s)
        win = self.tail + s
        for kind, m in MARKERS:
            if m in win:
                self.found.add(kind)
        self.tail = win[-32:]
        if self.keep:
            if self.chars > CONTENT_CAP:
                self.keep, self.parts = False, []
            else:
                self.parts.append(s)

    def kinds(self):
        out = set(self.found)
        if self.keep and self.parts:
            text = "".join(self.parts).strip()
            if text.startswith("<function="):
                out.add("function_tag")
            m = FENCE.match(text)
            for cand, label in ((text, "bare_json"), (m.group(1) if m else None, "fenced_json")):
                if cand and cand[:1] in "{[":
                    try:
                        obj = json.loads(cand)
                    except ValueError:
                        continue
                    objs = obj if isinstance(obj, list) and obj else [obj]
                    if all(isinstance(o, dict) and "name" in o and ("arguments" in o or "parameters" in o)
                           for o in objs):
                        out.add(label)
        return sorted(out)


class Probe:
    """Incremental reader of one chat-completions response (SSE or JSON).  Produces numbers and flags only."""

    def __init__(self, schemas, sse, encoding):
        self.schemas, self.sse = schemas, sse
        enc = (encoding or "identity").strip().lower()
        self.dec = None
        if enc in ("gzip", "x-gzip", "deflate"):
            self.dec = zlib.decompressobj(32 + zlib.MAX_WBITS if enc != "deflate" else zlib.MAX_WBITS)
        self.unreadable = enc not in ("identity", "", "gzip", "x-gzip", "deflate")
        self.buf, self.event, self.raw, self.raw_len = b"", [], [], 0
        self.n_chunks = self.parse_errors = self.reasoning_chars = 0
        self.saw_done = self.error_obj = self.too_big = False
        self.model = self.usage = self.timings = None
        self.finish, self.scans, self.calls = {}, {}, {}

    # -- bytes in
    def feed(self, data):
        if self.unreadable:
            return
        if self.dec is not None:
            try:
                data = self.dec.decompress(data)
            except zlib.error:
                self.unreadable = True
                return
        if self.sse:
            self.buf += data
            while True:
                i = self.buf.find(b"\n")
                if i < 0:
                    break
                line, self.buf = self.buf[:i].rstrip(b"\r"), self.buf[i + 1:]
                self._line(line)
        elif not self.too_big:
            self.raw_len += len(data)
            if self.raw_len > JSON_CAP:
                self.too_big, self.raw = True, []
            else:
                self.raw.append(data)

    def _line(self, line):
        if not line:
            self._event_end()
        elif line.startswith(b"data:"):
            self.event.append(line[5:].lstrip(b" ") if line[5:6] == b" " else line[5:])

    def _event_end(self):
        if not self.event:
            return
        payload, self.event = b"\n".join(self.event).strip(), []
        if payload == b"[DONE]":
            self.saw_done = True
            return
        try:
            self._chunk(json.loads(payload), True)
        except ValueError:
            self.parse_errors += 1

    def close(self):
        if self.dec is not None and not self.unreadable:
            try:
                rest = self.dec.flush()
            except zlib.error:
                rest, self.unreadable = b"", True
            self.dec = None
            if rest:
                self.feed(rest)
        if self.sse:
            if self.buf:
                self._line(self.buf.rstrip(b"\r"))
                self.buf = b""
            self._event_end()
        elif not self.too_big and not self.unreadable and self.raw:
            try:
                self._chunk(json.loads(b"".join(self.raw)), False)
            except ValueError:
                self.parse_errors += 1
            self.raw = []

    # -- objects in
    def _chunk(self, obj, streaming):
        if not isinstance(obj, dict):
            self.parse_errors += 1
            return
        self.n_chunks += 1
        if isinstance(obj.get("model"), str):
            self.model = obj["model"][:200]
        if isinstance(obj.get("usage"), dict) and obj["usage"]:
            self.usage = obj["usage"]
        if isinstance(obj.get("timings"), dict):
            self.timings = obj["timings"]
        if obj.get("error") is not None:
            self.error_obj = True
        for pos, ch in enumerate(obj.get("choices") or [] if isinstance(obj.get("choices"), list) else []):
            if not isinstance(ch, dict):
                continue
            idx = ch.get("index") if isinstance(ch.get("index"), int) else pos
            if ch.get("finish_reason"):
                self.finish[idx] = str(ch["finish_reason"])[:40]
            part = ch.get("delta") if streaming else ch.get("message")
            if not isinstance(part, dict):
                continue
            scan = self.scans.setdefault(idx, ContentScan())
            c = part.get("content")
            if isinstance(c, str):
                scan.add(c)
            elif isinstance(c, list):
                for p in c:
                    if isinstance(p, dict) and isinstance(p.get("text"), str):
                        scan.add(p["text"])
            for k in ("reasoning_content", "reasoning", "thinking"):
                if isinstance(part.get(k), str):
                    self.reasoning_chars += len(part[k])
            calls = self.calls.setdefault(idx, {})
            tcs = part.get("tool_calls")
            for n, tc in enumerate(tcs if isinstance(tcs, list) else []):
                if not isinstance(tc, dict):
                    continue
                if isinstance(tc.get("index"), int):
                    key = ("i", tc["index"])
                elif isinstance(tc.get("id"), str) and tc["id"]:
                    key = ("id", tc["id"])
                else:
                    key = ("n", len(calls) if streaming else n)
                slot = calls.setdefault(key, {"name": [], "args": [], "raw": None})
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                if isinstance(fn.get("name"), str):
                    slot["name"].append(fn["name"])
                a = fn.get("arguments")
                if isinstance(a, str):
                    slot["args"].append(a)
                elif a is not None:
                    slot["raw"] = a          # an object where a string was due: not the wire format
            fc = part.get("function_call")
            if isinstance(fc, dict):
                slot = calls.setdefault(("fc", 0), {"name": [], "args": [], "raw": None})
                if isinstance(fc.get("name"), str):
                    slot["name"].append(fc["name"])
                if isinstance(fc.get("arguments"), str):
                    slot["args"].append(fc["arguments"])

    # -- numbers out
    def metrics(self):
        m = {"n_chunks": self.n_chunks, "parse_errors": self.parse_errors, "saw_done": self.saw_done,
             "upstream_error_object": self.error_obj, "analysis_unavailable": bool(self.unreadable or self.too_big),
             "response_model": self.model, "reasoning_chars": self.reasoning_chars,
             "content_chars": sum(s.chars for s in self.scans.values())}
        u = self.usage or {}
        m["prompt_tokens"], m["completion_tokens"], m["total_tokens"] = (
            _num(u.get("prompt_tokens")), _num(u.get("completion_tokens")), _num(u.get("total_tokens")))
        ctd = u.get("completion_tokens_details") if isinstance(u.get("completion_tokens_details"), dict) else {}
        ptd = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
        m["reasoning_tokens"] = _num(ctd.get("reasoning_tokens")) if "reasoning_tokens" in ctd else _num(u.get("reasoning_tokens"))
        m["cached_tokens"] = _num(ptd.get("cached_tokens"))
        m["usage_reported"] = self.usage is not None
        m["timings"] = ({k: self.timings[k] for k in TIMING_KEYS if _num(self.timings.get(k)) is not None}
                        if isinstance(self.timings, dict) else None)
        m["finish_reason"] = self.finish.get(0, next(iter(self.finish.values()), None))
        m["n_choices"] = len(set(self.finish) | set(self.scans))
        n_calls = invalid = empty = schema_bad = unknown = mism = 0
        kinds = set()
        for idx in sorted(set(self.scans) | set(self.calls)):
            calls = self.calls.get(idx, {})
            n_calls += len(calls)
            if not calls and idx in self.scans:
                kinds |= set(self.scans[idx].kinds())
            for slot in calls.values():
                name = "".join(slot["name"])
                if slot["raw"] is not None and not slot["args"]:
                    args = slot["raw"]
                else:
                    text = "".join(slot["args"])
                    if not text.strip():
                        empty += 1
                        args = {}
                    else:
                        try:
                            args = json.loads(text)
                        except ValueError:
                            invalid += 1
                            continue
                if name not in self.schemas:
                    unknown += 1
                    continue
                verdict, mm = check_args(args, self.schemas[name])
                schema_bad += verdict != "ok"
                mism += mm
        m.update({"n_tool_calls": n_calls, "malformed_tool_call": bool(kinds), "malformed_kinds": sorted(kinds),
                  "tool_call_args_invalid_json": invalid, "tool_call_args_empty": empty,
                  "tool_call_schema_invalid": schema_bad, "tool_call_unknown_name": unknown,
                  "tool_call_type_mismatch": mism})
        return m


# ------------------------------------------------------------------------------------------------------- proxy
class Config:
    def __init__(self, upstream, log_path, inject=True, timeout=1800.0):
        u = urllib.parse.urlsplit(upstream)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("--upstream must be http(s)://host[:port][/prefix]")
        prefix = u.path.rstrip("/")
        if prefix.endswith("/v1"):
            prefix = prefix[:-3]
        self.scheme, self.host, self.port, self.prefix = u.scheme, u.hostname, u.port, prefix
        self.netloc = u.netloc
        self.log_path, self.inject, self.timeout = log_path, inject, timeout
        self.lock, self.seq = threading.Lock(), 0

    def connect(self):
        cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        return cls(self.host, self.port, timeout=self.timeout)

    def write(self, rec):
        with self.lock:
            self.seq += 1
            rec["seq"] = self.seq
            with open(self.log_path, "a") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
                f.flush()


def inspect_request(body, inject):
    """(body to send, facts about the request, tool schemas).  The body is re-serialised only when injecting."""
    info = {"request_parse_error": False, "stream": False, "model": None, "n_messages": None, "n_tools": 0,
            "stream_options_set": False, "injected_include_usage": False}
    try:
        req = json.loads(body.decode("utf-8")) if body else None
    except (ValueError, UnicodeDecodeError):
        req = None
    if not isinstance(req, dict):
        info["request_parse_error"] = True
        return body, info, {}
    schemas = tool_schemas(req)
    info.update(stream=req.get("stream") is True, model=req["model"][:200] if isinstance(req.get("model"), str) else None,
                n_messages=len(req["messages"]) if isinstance(req.get("messages"), list) else None,
                n_tools=len(req["tools"]) if isinstance(req.get("tools"), list) else len(req.get("functions") or []),
                stream_options_set="stream_options" in req)
    if inject and info["stream"] and "stream_options" not in req:
        req["stream_options"] = {"include_usage": True}
        body = json.dumps(req, ensure_ascii=False).encode("utf-8")
        info["injected_include_usage"] = True
    return body, info, schemas


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "model-meter"

    def log_message(self, *a):
        pass

    def _read_body(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            out = []
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return b"".join(out)
                out.append(self.rfile.read(size))
                self.rfile.readline()
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        self._proxy()

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = do_GET

    def _proxy(self):
        cfg = self.server.cfg
        t0w, t0m = time.time(), time.monotonic()
        try:
            body = self._read_body()
        except (ValueError, OSError):
            self.send_error(400, "unreadable request body")
            return
        is_chat = self.command == "POST" and urllib.parse.urlsplit(self.path).path.rstrip("/").endswith("/chat/completions")
        rec, schemas, probe = None, {}, None
        if is_chat:
            body, info, schemas = inspect_request(body, cfg.inject)
            rec = {"v": METER_VERSION, "kind": "chat_completions", "method": self.command,
                   "path": urllib.parse.urlsplit(self.path).path[:200], "t_start_wall": round(t0w, 6),
                   "t_start_mono": round(t0m, 6), "request_bytes": len(body), "status": None,
                   "client_disconnected": False, "upstream_error": None, "proxy_generated": False, "complete": False}
            rec.update(info)
        headers = {}
        for k, v in self.headers.items():
            if k.lower() in HOP or k.lower() in ("host", "content-length"):
                continue
            headers[k] = v
        headers["Host"] = cfg.netloc
        if body or self.command in ("POST", "PUT", "PATCH"):
            headers["Content-Length"] = str(len(body))
        conn = cfg.connect()
        t_hdr = None
        try:
            try:
                conn.request(self.command, cfg.prefix + self.path, body=body or None, headers=headers)
                resp = conn.getresponse()
            except (OSError, http.client.HTTPException) as e:
                self._bad_gateway(rec, e)
                return
            t_hdr = time.monotonic()
            if rec is not None:
                rec["status"], rec["t_headers_mono"] = resp.status, round(t_hdr, 6)
                ctype = (resp.getheader("Content-Type") or "").lower()
                probe = Probe(schemas, "text/event-stream" in ctype or (rec["stream"] and "json" not in ctype),
                              resp.getheader("Content-Encoding"))
            self._relay(resp, rec, probe)
        finally:
            conn.close()
            if rec is not None:
                t1w, t1m = time.time(), time.monotonic()
                rec["t_end_wall"], rec["t_end_mono"] = round(t1w, 6), round(t1m, 6)
                rec["duration_s"] = round(t1m - t0m, 6)
                if rec.get("t_first_byte_mono") is not None:
                    rec["ttfb_s"] = round(rec["t_first_byte_mono"] - t0m, 6)
                    rec["decode_window_s"] = round(t1m - rec["t_first_byte_mono"], 6)
                if probe is not None:
                    probe.close()
                    rec.update(probe.metrics())
                    if probe.sse and rec["status"] == 200 and not probe.saw_done and not rec["finish_reason"]:
                        rec["complete"] = False
                try:
                    cfg.write(rec)
                except OSError as e:
                    sys.stderr.write("model_meter: cannot write log: %s\n" % type(e).__name__)

    def _bad_gateway(self, rec, err):
        b = json.dumps({"error": {"message": "model_meter: upstream request failed (%s)" % type(err).__name__,
                                  "type": "upstream_error"}}).encode()
        if rec is not None:
            rec.update(status=502, upstream_error=type(err).__name__, proxy_generated=True)
        try:
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        except OSError:
            if rec is not None:
                rec["client_disconnected"] = True

    def _relay(self, resp, rec, probe):
        length = resp.getheader("Content-Length")
        try:
            self.send_response_only(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in HOP and k.lower() != "content-length":
                    self.send_header(k, v)
            no_body = self.command == "HEAD" or resp.status in (204, 304) or 100 <= resp.status < 200
            if no_body:
                if length is not None:
                    self.send_header("Content-Length", length)
                mode = "none"
            elif length is not None and not resp.chunked:
                self.send_header("Content-Length", length)
                mode = "raw"
            elif self.request_version == "HTTP/1.1":
                self.send_header("Transfer-Encoding", "chunked")
                mode = "chunked"
            else:
                self.send_header("Connection", "close")
                self.close_connection = True
                mode = "raw"
            self.end_headers()
        except OSError:
            if rec is not None:
                rec["client_disconnected"] = True
            self.close_connection = True
            return
        if mode == "none":
            if rec is not None:
                rec["complete"] = True
            return
        nbytes, ok = 0, False
        while True:
            try:
                data = resp.read1(READ)
            except (OSError, http.client.HTTPException) as e:
                if rec is not None:
                    rec["upstream_error"] = type(e).__name__
                break
            if not data:
                ok = True
                break
            if rec is not None and rec.get("t_first_byte_mono") is None:
                rec["t_first_byte_mono"], rec["t_first_byte_wall"] = round(time.monotonic(), 6), round(time.time(), 6)
            nbytes += len(data)
            if probe is not None:
                probe.feed(data)
            try:
                if mode == "chunked":
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                else:
                    self.wfile.write(data)
                self.wfile.flush()
            except OSError:
                if rec is not None:
                    rec["client_disconnected"] = True
                self.close_connection = True
                break
        if rec is not None:
            rec["response_bytes"] = nbytes
            rec["complete"] = ok and not rec["client_disconnected"]
        if not ok:
            self.close_connection = True       # truncated: do not send a terminating chunk
            return
        if mode == "chunked":
            try:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                if rec is not None:
                    rec["client_disconnected"], rec["complete"] = True, False
                self.close_connection = True


class MeterServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def make_server(host, port, upstream, log_path, inject=True, timeout=1800.0):
    srv = MeterServer((host, port), Handler)
    srv.cfg = Config(upstream, log_path, inject, timeout)
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--listen", default="127.0.0.1:12403", help="HOST:PORT (default 127.0.0.1:12403)")
    ap.add_argument("--upstream", required=True, help="model server, e.g. http://10.0.0.7:8080 (a trailing /v1 is ignored)")
    ap.add_argument("--log", required=True, help="JSONL file, one line per chat-completions request (appended)")
    ap.add_argument("--no-inject-usage", action="store_true", help="never add stream_options.include_usage")
    ap.add_argument("--upstream-timeout", type=float, default=1800.0, help="socket timeout per upstream read, s")
    a = ap.parse_args(argv)
    host, _, port = a.listen.rpartition(":")
    try:
        srv = make_server(host or "127.0.0.1", int(port), a.upstream, a.log, not a.no_inject_usage, a.upstream_timeout)
    except (OSError, ValueError) as e:
        sys.stderr.write("model_meter: cannot start: %s\n" % e)
        return 2
    os.makedirs(os.path.dirname(os.path.abspath(a.log)), exist_ok=True)
    open(a.log, "a").close()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print("model_meter %d listening on %s:%s -> %s://%s%s (inject_usage=%s)" % (
        METER_VERSION, host, port, srv.cfg.scheme, srv.cfg.netloc, srv.cfg.prefix, not a.no_inject_usage), flush=True)
    try:
        srv.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
