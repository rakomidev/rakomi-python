# SPDX-License-Identifier: MIT
"""The built-in transport of :class:`rakomi.Client` against a real server on 127.0.0.1."""

from __future__ import annotations

import http.server
import socket
import time
from typing import Iterator

import pytest

from local_server import LocalServer, answer, documents
from rakomi import Client, OAuthError, RefreshOutcomeUnknownError

TOKENS = {"access_token": "at", "token_type": "Bearer", "expires_in": 900, "refresh_token": "rt-2"}


@pytest.fixture
def server() -> Iterator[LocalServer]:
    with LocalServer() as running:
        metadata, jwks = documents(running.base, running.base)
        metadata["revocation_endpoint"] = f"{running.base}/oauth/revoke"
        running.routes["/.well-known/oauth-authorization-server"] = answer(200, metadata)
        running.routes["/jwks.json"] = answer(200, jwks)
        running.routes["/oauth/token"] = answer(200, TOKENS)
        yield running


def client(server: LocalServer, **options: float) -> Client:
    return Client(server.base, client_id="client-1", client_secret="s /+", **options)  # type: ignore[arg-type]


def test_a_refresh_is_one_form_post(server: LocalServer) -> None:
    assert client(server).refresh_token("rt 1&").refresh_token == "rt-2"
    ((path, headers, body),) = server.posted
    assert (path, body) == ("/oauth/token", "grant_type=refresh_token&refresh_token=rt+1%26")
    assert headers["content-type"] == "application/x-www-form-urlencoded"
    assert headers["authorization"] == "Basic Y2xpZW50LTE6cyslMkYlMkI="


def test_an_error_answer_is_read(server: LocalServer) -> None:
    server.routes["/oauth/token"] = answer(400, {"error": "invalid_grant"}, {"X-Request-Id": "r-1"})
    with pytest.raises(OAuthError) as info:
        client(server).refresh_token("rt-1")
    assert (info.value.code, info.value.status, info.value.request_id) == ("oauth/invalid_grant", 400, "r-1")


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_an_answer_and_is_not_followed(server: LocalServer, status: int) -> None:
    server.routes["/oauth/token"] = answer(status, b"", {"Location": f"{server.base}/elsewhere"})
    with pytest.raises(OAuthError) as info:
        client(server).refresh_token("rt-1")
    assert (info.value.code, info.value.status) == ("oauth/server_error", status)
    assert "/elsewhere" not in server.requested and len(server.posted) == 1


def test_an_answer_over_1_mib_or_cut_short_is_no_answer(server: LocalServer) -> None:
    def cut_short(handler: http.server.BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Length", "500")
        handler.end_headers()
        handler.wfile.write(b'{"access_token":')
        handler.close_connection = True

    for route in (answer(200, b" " * (1024 * 1024 + 1)), cut_short):
        server.routes["/oauth/token"] = route
        with pytest.raises(OAuthError) as info:
            client(server).exchange_code("c", code_verifier="v", redirect_uri="https://app.test/cb", nonce="n")
        assert info.value.code == "oauth/network_error"


def test_a_server_that_never_answers_ends_with_the_timeout(server: LocalServer) -> None:
    server.routes["/oauth/token"] = lambda handler: server.stop.wait(5) and None
    caller = client(server, timeout=0.3)
    started = time.monotonic()
    with pytest.raises(RefreshOutcomeUnknownError):
        caller.refresh_token("rt-1")
    assert time.monotonic() - started < 3
    assert len(server.posted) == 2


def test_revocation_accepts_an_empty_answer(server: LocalServer) -> None:
    server.routes["/oauth/revoke"] = answer(200, b"")
    client(server).revoke_token("rt-1")
    assert server.posted[0][2] == "token=rt-1&token_type_hint=refresh_token"


def test_a_refresh_to_a_closed_port_was_never_sent() -> None:
    with LocalServer() as running:
        metadata, jwks = documents(running.base, running.base)
        running.routes["/.well-known/oauth-authorization-server"] = answer(200, metadata)
        running.routes["/jwks.json"] = answer(200, jwks)
        caller = client(running)
        caller.discover()
    with pytest.raises(OAuthError) as info:
        caller.refresh_token("rt-1")
    assert info.value.code == "oauth/network_error" and info.value.__context__ is None


def test_a_connection_that_ends_without_an_answer_is_a_lost_one(server: LocalServer) -> None:
    server.routes["/oauth/token"] = lambda handler: setattr(handler, "close_connection", True)
    with pytest.raises(RefreshOutcomeUnknownError):
        client(server).refresh_token("rt-1")
    assert len(server.posted) == 2


def sent(url: str, timeout: float = 5) -> bool:
    """Whether a form to ``url`` that gets no answer counts as sent."""
    caller = Client("https://issuer.test", client_id="client-1")
    try:
        assert caller._post_form(url, {"a": "b"}, timeout) is None
    except OAuthError as error:
        assert error.code == "oauth/network_error" and "not sent" in str(error)
        return False
    return True


def test_a_failed_name_lookup_or_handshake_sends_nothing(server: LocalServer) -> None:
    assert not sent("https://name-that-does-not-exist.invalid/token")
    assert not sent(server.base.replace("http:", "https:") + "/token")  # the server does not speak TLS
    assert not sent("http://app.test/token")  # refused before any connection


def test_the_time_running_out_in_the_handshake_sends_nothing() -> None:
    with socket.create_server(("127.0.0.1", 0)) as silent:  # accepts the connection, never answers the handshake
        at = f"127.0.0.1:{silent.getsockname()[1]}/token"
        started = time.monotonic()
        assert not sent(f"https://{at}", timeout=0.3)
        # A connection without TLS is ready at once: the request has left, and no answer is a lost one.
        assert sent(f"http://{at}", timeout=0.3)
        assert time.monotonic() - started < 3
