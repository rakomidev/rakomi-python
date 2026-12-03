# SPDX-License-Identifier: MIT
"""discover() with the default urllib transport against a real server on 127.0.0.1."""

from __future__ import annotations

import http.server
import time

import pytest

from local_server import LocalServer, iter_slowly
from rakomi import DiscoveryError, discover

AS_PATH = "/.well-known/oauth-authorization-server"
OIDC_PATH = "/.well-known/openid-configuration"


def test_deadline_bounds_headers_that_arrive_slowly() -> None:
    # Every byte comes well within the time left, so a per-read socket timeout would never fire; only a
    # deadline over the whole request ends this.
    with LocalServer() as server:

        def slow_headers(handler: http.server.BaseHTTPRequestHandler) -> None:
            status_line = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Padding: " + b"a" * 200
            for byte in iter_slowly(status_line, server.stop, 0.2):
                try:
                    handler.wfile.write(byte)
                    handler.wfile.flush()
                except OSError:
                    return

        server.routes[AS_PATH] = slow_headers
        started = time.monotonic()
        with pytest.raises(DiscoveryError, match="timed out"):
            discover(server.base, timeout=1.0)
        elapsed = time.monotonic() - started
    assert elapsed < 1.6
    assert server.requested == [AS_PATH]
