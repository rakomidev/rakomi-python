# SPDX-License-Identifier: MIT
"""A real HTTP server on 127.0.0.1 for tests that use the default urllib transport."""

from __future__ import annotations

import http.server
import json
import threading
from typing import Any, Callable, Iterator

Route = Callable[[http.server.BaseHTTPRequestHandler], None]


def answer(status: int, body: Any, headers: dict[str, str] | None = None) -> Route:
    """A route that answers ``status`` with ``body`` (JSON-encoded unless bytes)."""

    def route(handler: http.server.BaseHTTPRequestHandler) -> None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(data)))
        for name, value in (headers or {}).items():
            handler.send_header(name, value)
        handler.end_headers()
        handler.wfile.write(data)

    return route


class LocalServer:
    """Serves ``routes`` (path -> route) on 127.0.0.1; any other path answers HTTP 404."""

    def __init__(self) -> None:
        self.routes: dict[str, Route] = {}
        self.requested: list[str] = []
        self.posted: list[tuple[str, dict[str, str], str]] = []
        self.stop = threading.Event()
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                server.requested.append(self.path)
                route = server.routes.get(self.path)
                if route is None:
                    answer(404, b"")(self)
                else:
                    route(self)

            def do_POST(self) -> None:  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
                server.posted.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                self.do_GET()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, args=(0.05,), daemon=True)

    def __enter__(self) -> "LocalServer":
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop.set()
        self.httpd.shutdown()
        self.httpd.server_close()


def documents(base: str, issuer: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """RFC 8414 metadata for ``issuer`` served at ``base``, and a key set."""
    metadata = {
        "issuer": issuer,
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "jwks_uri": f"{base}/jwks.json",
        "response_types_supported": ["code"],
    }
    return metadata, {"keys": [{"kty": "RSA", "kid": "k1", "n": "AQAB", "e": "AQAB"}]}


def iter_slowly(data: bytes, stop: threading.Event, every: float) -> Iterator[bytes]:
    """``data`` one byte at a time, ``every`` seconds apart, until ``stop`` is set."""
    for i in range(len(data)):
        if stop.wait(every):
            return
        yield data[i : i + 1]
