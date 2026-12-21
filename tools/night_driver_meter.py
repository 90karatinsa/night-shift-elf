#!/usr/bin/env python3
"""Record which end of an incomplete stream the night meter can observe."""
import http.client
import select
import socket
import sys
import time

import model_meter


def downstream_state(connection):
    """Inspect the connection without consuming pending client bytes."""
    try:
        readable, _, errors = select.select([connection], [], [connection], 0)
        if errors:
            return "unknown"
        if not readable:
            return "open"
        return "pending_data" if connection.recv(1, socket.MSG_PEEK) else "closed"
    except (OSError, ValueError):
        return "unknown"


class EvidenceHandler(model_meter.Handler):
    def _relay(self, resp, rec, probe):
        if rec is not None and rec["status"] == 200 and probe.sse:
            read1 = resp.read1

            def record_end(kind):
                rec["upstream_end"] = {"kind": kind, "client_state": downstream_state(self.connection),
                                       "observed_mono": time.monotonic()}

            def observed_read(size):
                try:
                    data = read1(size)
                except (OSError, http.client.HTTPException):
                    record_end("read_error")
                    raise
                if not data:
                    record_end("eof")
                return data

            resp.read1 = observed_read
        super()._relay(resp, rec, probe)


if __name__ == "__main__":
    model_meter.Handler = EvidenceHandler
    sys.exit(model_meter.main())
