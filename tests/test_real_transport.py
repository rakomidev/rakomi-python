# SPDX-License-Identifier: MIT
"""discover() with the default urllib transport against a real server on 127.0.0.1."""

from __future__ import annotations

import http.server
import time
from typing import Callable

import pytest

from local_server import LocalServer, Route, answer, documents, iter_slowly
from rakomi import DiscoveryError, discover
from rakomi.discovery import MAX_DOCUMENT_BYTES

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
    # The headers would take over 40 s to arrive; the margin is for a slow CI machine.
    assert elapsed < 5.0
    assert server.requested == [AS_PATH]


def oidc(metadata: dict[str, object]) -> dict[str, object]:
    return dict(metadata, subject_types_supported=["public"], id_token_signing_alg_values_supported=["RS256"])


def test_discovers_over_a_real_connection() -> None:
    with LocalServer() as server:
        metadata, jwks = documents(server.base, server.base)
        server.routes[AS_PATH] = answer(200, metadata)
        server.routes["/jwks.json"] = answer(200, jwks)
        result = discover(server.base)
    assert result.issuer == server.base
    assert result.jwks == jwks
    assert server.requested == [AS_PATH, "/jwks.json"]


def test_not_found_falls_through_over_a_real_connection() -> None:
    with LocalServer() as server:
        metadata, jwks = documents(server.base, server.base)
        server.routes[OIDC_PATH] = answer(200, oidc(metadata))
        server.routes["/jwks.json"] = answer(200, jwks)
        assert discover(server.base).issuer == server.base
    assert server.requested == [AS_PATH, OIDC_PATH, "/jwks.json"]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirect_is_not_followed_over_a_real_connection(status: int) -> None:
    with LocalServer() as server:
        metadata, jwks = documents(server.base, server.base)
        server.routes[AS_PATH] = answer(status, b"", {"Location": "/elsewhere"})
        server.routes["/elsewhere"] = answer(200, metadata)
        server.routes[OIDC_PATH] = answer(200, oidc(metadata))
        server.routes["/jwks.json"] = answer(200, jwks)
        assert discover(server.base).issuer == server.base
    assert server.requested == [AS_PATH, OIDC_PATH, "/jwks.json"]


def test_redirected_jwks_is_refused_over_a_real_connection() -> None:
    with LocalServer() as server:
        metadata, jwks = documents(server.base, server.base)
        server.routes[AS_PATH] = answer(200, metadata)
        server.routes["/jwks.json"] = answer(302, b"", {"Location": "/keys"})
        server.routes["/keys"] = answer(200, jwks)
        with pytest.raises(DiscoveryError, match="redirect"):
            discover(server.base)
    assert server.requested == [AS_PATH, "/jwks.json"]


def chunked(data: bytes) -> Route:
    def route(handler: http.server.BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Transfer-Encoding", "chunked")
        handler.end_headers()
        try:
            for i in range(0, len(data), 65536):
                piece = data[i : i + 65536]
                handler.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
            handler.wfile.write(b"0\r\n\r\n")
        except OSError:
            pass

    return route


@pytest.mark.parametrize("make", [lambda body: answer(200, body), chunked])
def test_body_cap_over_a_real_connection(make: Callable[[bytes], Route]) -> None:
    oversized = b"{" + b" " * MAX_DOCUMENT_BYTES + b"}"
    with LocalServer() as server:
        metadata, jwks = documents(server.base, server.base)
        server.routes[AS_PATH] = make(oversized)
        server.routes[OIDC_PATH] = answer(200, oidc(metadata))
        server.routes["/jwks.json"] = answer(200, jwks)
        assert discover(server.base).issuer == server.base
        server.routes[OIDC_PATH] = make(oversized)
        with pytest.raises(DiscoveryError, match="more than"):
            discover(server.base)
