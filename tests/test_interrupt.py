# SPDX-License-Identifier: MIT
"""An interrupt of the calling thread (a signal handler that raises, as task queues do for their time limits) while a
token request is out: the caller is released at once, a request that has left is answered in the background, and tokens
nobody waits for are revoked. A forked process never waits for a thread it does not have."""

from __future__ import annotations

import logging
import os
import signal
import socket
import subprocess
import sys
import textwrap
import threading
import time
from typing import Any, Callable, Iterator

import pytest

import rakomi.client as client_module
from rakomi import RefreshOutcomeUnknownError, RequestNotSent, Response
from test_client import REVOKE_URL, TOKEN_URL, Server, make, tokens

pytestmark = pytest.mark.skipif(not hasattr(signal, "SIGALRM"), reason="no SIGALRM on this platform")


class Late(Server):
    """Holds the answer of each token request until ``release``, and interrupts the main thread once it has one."""

    def __init__(self, *answers: Any) -> None:
        super().__init__(token=self._answer)
        self.queue = list(answers) or [tokens("rt-late")]
        self.release = threading.Event()
        self.interrupt_on = len(self.queue)
        self.when_sent: Callable[[], None] = lambda: None

    def _answer(self, form: dict[str, str]) -> Response:
        number = self.count(TOKEN_URL)
        answer = self.queue[min(number, len(self.queue)) - 1]
        if number == self.interrupt_on:
            self.when_sent()
            os.kill(os.getpid(), signal.SIGALRM)
            self.release.wait(60)
        if isinstance(answer, BaseException):
            raise answer
        return answer  # type: ignore[no-any-return]

    def revoked(self) -> list[str]:
        return [form["token"] for form in self.forms(REVOKE_URL)]


class TaskTimeLimit(Exception):
    pass


class Stop(BaseException):
    pass


@pytest.fixture(params=[TaskTimeLimit, Stop], ids=lambda c: c.__name__)
def interrupt(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[type[BaseException]]:
    # A busy machine must not reach the time limit of a refresh before the interrupt.
    monkeypatch.setattr(client_module, "_REFRESH_TIMEOUT", 60)

    def raise_it(*_: Any) -> None:
        raise request.param

    before = signal.signal(signal.SIGALRM, raise_it)
    yield request.param
    signal.signal(signal.SIGALRM, before)
    until(lambda: not background())


def background() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "rakomi-abandoned"]


def until(done: Callable[[], object], seconds: float = 20) -> None:
    limit = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < limit, "nothing happened in time"
        time.sleep(0.01)


def exchange(client: Any) -> Any:
    return client.exchange_code("c", code_verifier="v", redirect_uri="https://app.test/cb", nonce="n")


def waiting_refresh(client: Any, server: Late) -> list[Any]:
    """Starts, once the request has left, a thread that waits for the same refresh; its outcome lands in the list."""
    outcome: list[Any] = []

    def refresh() -> None:
        try:
            outcome.append(client.refresh_token("rt-1"))
        except BaseException as exc:
            outcome.append(exc)

    def start() -> None:
        threading.Thread(target=refresh, daemon=True).start()
        time.sleep(0.2)

    server.when_sent = start
    return outcome


def test_an_interrupted_code_exchange_returns_at_once_and_its_tokens_are_revoked(
    interrupt: type[BaseException],
) -> None:
    server = Late()
    client = make(server)
    client.discover()
    started = time.monotonic()
    with pytest.raises(interrupt):
        exchange(client)
    assert time.monotonic() - started < 20  # the answer is held for 60 seconds
    assert server.revoked() == []
    server.release.set()
    until(lambda: len(server.revoked()) == 2)
    assert server.revoked() == ["rt-late", "at-1"]
    assert server.count(TOKEN_URL) == 1


def test_an_interrupted_refresh_is_not_sent_again_and_its_new_token_is_revoked(interrupt: type[BaseException]) -> None:
    server = Late()
    client = make(server)
    with pytest.raises(interrupt):
        client.refresh_token("rt-1")
    server.release.set()
    until(lambda: server.revoked() == ["rt-late"])
    assert server.count(TOKEN_URL) == 1
    until(lambda: client._flights == {})


def test_a_thread_waiting_for_an_interrupted_refresh_gets_its_tokens(interrupt: type[BaseException]) -> None:
    server = Late()
    client = make(server)
    outcome = waiting_refresh(client, server)
    with pytest.raises(interrupt):
        client.refresh_token("rt-1")
    server.release.set()
    until(lambda: outcome)
    assert outcome[0].refresh_token == "rt-late"
    until(lambda: not background())
    assert server.revoked() == []
    assert server.count(TOKEN_URL) == 1


@pytest.mark.parametrize(
    "answer", [Response(500), OSError("reset"), NotImplementedError("transport"), SystemExit(1)],
    ids=["500", "OSError", "NotImplementedError", "SystemExit"],
)
def test_a_waiting_thread_gets_an_unknown_outcome_when_no_usable_answer_comes(
    interrupt: type[BaseException], answer: Any
) -> None:
    server = Late(answer)
    client = make(server)
    outcome = waiting_refresh(client, server)
    with pytest.raises(interrupt):
        client.refresh_token("rt-1")
    server.release.set()
    until(lambda: outcome)
    assert type(outcome[0]) is RefreshOutcomeUnknownError
    assert client._flights == {}


def test_an_interrupt_of_the_retry_never_reaches_the_waiting_threads(interrupt: type[BaseException]) -> None:
    # The first answer was lost, so the server may have used the refresh token up, though the retry never left.
    server = Late(Response(500), RequestNotSent())
    client = make(server)
    outcome = waiting_refresh(client, server)
    with pytest.raises(interrupt):
        client.refresh_token("rt-1")
    server.release.set()
    until(lambda: outcome)
    assert type(outcome[0]) is RefreshOutcomeUnknownError


def test_a_failed_revocation_is_tried_once_more_and_logged_without_the_token(
    interrupt: type[BaseException], caplog: pytest.LogCaptureFixture
) -> None:
    server = Late()
    server.answers[REVOKE_URL] = lambda form: Response(500)
    client = make(server)
    with caplog.at_level(logging.WARNING), pytest.raises(interrupt):
        client.refresh_token("rt-1")
    server.release.set()
    until(lambda: any("was not revoked" in line for line in caplog.messages))
    assert server.revoked() == ["rt-late", "rt-late"]
    assert "rt-late" not in caplog.text


def test_a_request_nobody_waits_for_ends_at_its_own_time_limit(interrupt: type[BaseException]) -> None:
    server = Late()
    client = make(server)
    client.discover()
    client._timeout = 2
    with pytest.raises(interrupt):
        client.refresh_token("rt-1")
    assert len(background()) == 1
    until(lambda: not background())
    assert not server.release.is_set()
    server.release.set()


def test_the_number_of_requests_nobody_waits_for_is_limited(
    interrupt: type[BaseException], caplog: pytest.LogCaptureFixture
) -> None:
    servers = [Late() for _ in range(11)]
    with caplog.at_level(logging.WARNING):
        for server in servers:
            with pytest.raises(interrupt):
                make(server, timeout=60).refresh_token("rt-1")
    assert len(background()) == 10
    assert sum("was stopped" in line for line in caplog.messages) == 1
    for server in servers:
        server.release.set()


def test_a_request_that_was_not_sent_ends_with_its_thread(interrupt: type[BaseException]) -> None:
    # The built-in transport, to a port that accepts the connection and never starts TLS: nothing has left.
    from rakomi.client import _TokenCall

    client = make(None)
    with socket.create_server(("127.0.0.1", 0)) as silent:
        threading.Thread(target=lambda: (silent.accept(), time.sleep(0.2), os.kill(os.getpid(), signal.SIGALRM)),
                         daemon=True).start()
        call = _TokenCall()
        with pytest.raises(interrupt):
            client._post_form(f"https://127.0.0.1:{silent.getsockname()[1]}/token", {"a": "b"}, 5, call)
        assert client._hand_over(call, lambda answer: pytest.fail("handed over")) is False
    assert call.request is not None and call.request.connections.started is False
    until(lambda: not [t for t in threading.enumerate() if t.name == "rakomi-discovery-fetch"])


SCRIPT = textwrap.dedent("""
    import os, signal, sys, threading, time
    from test_client import TOKEN_URL, Server, make, tokens
    from rakomi import RefreshOutcomeUnknownError

    class Stop(Exception): pass
    def stop(*_): raise Stop
    signal.signal(signal.SIGALRM, stop)
    def hang(form):
        if form["refresh_token"] == "rt-1":
            os.kill(os.getpid(), signal.SIGALRM)
            time.sleep(60)
        return tokens()
    client = make(Server(token=hang), timeout=60)
""")


def run_script(body: str) -> str:
    done = subprocess.run([sys.executable, "-c", SCRIPT + textwrap.dedent(body)], capture_output=True, text=True,
                          timeout=120, env={**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, sys.path))})
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_a_process_that_ends_does_not_wait() -> None:
    out = run_script("""
        try: client.refresh_token("rt-1")
        except Stop: print(sum(t.name == "rakomi-abandoned" for t in threading.enumerate()), time.time())
    """)
    running, ended = out.split()
    assert running == "1"
    # The request hangs for 60 seconds. Counted from the last line of the script: a busy machine starts it slowly.
    assert time.time() - float(ended) < 20


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork on this platform")
def test_a_forked_process_never_waits_for_a_refresh_of_its_parent() -> None:
    out = run_script("""
        from rakomi import discovery
        try: client.refresh_token("rt-1")
        except Stop: pass
        # Other threads of the parent are inside each lock, and hold every request slot, when it forks.
        for lock in (client._discovery_lock, client._keys_lock, client._flights_lock): lock.acquire()
        while discovery._fetch_slots.acquire(blocking=False): pass
        pid = os.fork()
        if pid == 0:
            signal.alarm(10)
            try: client.refresh_token("rt-1")
            except RefreshOutcomeUnknownError: print("unknown")
            print(client.refresh_token("rt-other").refresh_token, flush=True)
            client._discovery.value = client._keys.value = None
            client.discover()
            print("discovered", flush=True)
            os._exit(0)
        os.waitpid(pid, 0)
        os._exit(0)
    """)
    assert out == "unknown\nrt-2\ndiscovered\n"
