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
import rakomi.discovery as discovery
from rakomi import OAuthError, RefreshOutcomeUnknownError, RequestNotSent, Response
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


@pytest.mark.parametrize("retry", [RequestNotSent(), Response(503)], ids=["not sent", "503"])
def test_an_interrupt_of_the_retry_never_reaches_the_waiting_threads(
    interrupt: type[BaseException], retry: Any
) -> None:
    # The first answer was lost, so the server may have used the refresh token up, though the retry never left or was
    # turned away.
    server = Late(Response(500), retry)
    client = make(server)
    outcome = waiting_refresh(client, server)
    with pytest.raises(interrupt):
        client.refresh_token("rt-1")
    server.release.set()
    until(lambda: outcome)
    assert type(outcome[0]) is RefreshOutcomeUnknownError


def in_thread(call: Callable[[], Any]) -> tuple[threading.Thread, list[Any]]:
    outcome: list[Any] = []

    def run() -> None:
        try:
            outcome.append(call())
        except BaseException as exc:
            outcome.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, outcome


def waiting_for(client: Any) -> int:
    """How many calls want the outcome of the refresh in flight, the one that sent it included."""
    return sum(flight.wanted for flight in client._flights.values())


def test_the_tokens_are_revoked_when_the_waiting_thread_is_interrupted_too(interrupt: type[BaseException]) -> None:
    server = Late()
    client = make(server)
    real, struck = client._token_answer, []

    def interrupted_once(*args: Any, **options: Any) -> Any:
        if not struck:
            struck.append(True)
            raise interrupt
        return real(*args, **options)

    client._token_answer = interrupted_once
    server.when_sent = lambda: until(lambda: waiting_for(client) == 2)
    leader, outcome = in_thread(lambda: client.refresh_token("rt-1"))
    until(lambda: waiting_for(client) == 1)
    with pytest.raises(interrupt):
        client.refresh_token("rt-1")  # waits for the leader's request
    server.release.set()
    leader.join(20)
    assert type(outcome[0]) is interrupt
    until(lambda: server.revoked() == ["rt-late"])
    assert server.count(TOKEN_URL) == 1


def test_the_last_waiting_thread_interrupted_after_the_outcome_revokes_its_tokens(
    interrupt: type[BaseException],
) -> None:
    server = Late()
    client = make(server)
    real = client._wait_for

    def interrupted_at_the_end(*args: Any) -> Any:
        real(*args)
        raise interrupt

    client._wait_for = interrupted_at_the_end
    outcome = waiting_refresh(client, server)
    with pytest.raises(interrupt):
        client.refresh_token("rt-1")
    server.release.set()
    until(lambda: outcome)
    assert type(outcome[0]) is interrupt
    until(lambda: server.revoked() == ["rt-late"])


def test_a_waiting_thread_interrupted_after_the_outcome_leaves_the_tokens_to_the_others() -> None:
    held = threading.Event()

    def answer(form: dict[str, str]) -> Response:
        held.wait(20)
        return tokens("rt-late")

    server = Server(token=answer)
    client = make(server)
    real = client._wait_for

    def interrupted_at_the_end(*args: Any) -> Any:
        real(*args)
        raise Stop

    client._wait_for = interrupted_at_the_end
    leader, first = in_thread(lambda: client.refresh_token("rt-1"))
    until(lambda: waiting_for(client) == 1)
    waiting, second = in_thread(lambda: client.refresh_token("rt-1"))
    until(lambda: waiting_for(client) == 2)
    held.set()
    leader.join(20)
    waiting.join(20)
    assert first[0].refresh_token == "rt-late"
    assert type(second[0]) is Stop
    until(lambda: not background())
    assert server.forms(REVOKE_URL) == []


def test_an_interrupt_before_the_request_leaves_tells_the_waiting_threads_that_nothing_was_sent(
    interrupt: type[BaseException],
) -> None:
    client = make(Server())
    held = threading.Event()

    def interrupted_discovery() -> Any:
        held.wait(20)
        raise interrupt

    client._discover = interrupted_discovery
    leader, first = in_thread(lambda: client.refresh_token("rt-1"))
    until(lambda: waiting_for(client) == 1)
    waiting, second = in_thread(lambda: client.refresh_token("rt-1"))
    until(lambda: waiting_for(client) == 2)
    held.set()
    leader.join(20)
    waiting.join(20)
    assert type(first[0]) is interrupt
    assert type(second[0]) is OAuthError and second[0].code == "oauth/network_error"


def test_an_interrupt_before_the_retry_leaves_is_an_unknown_outcome_for_the_waiting_threads(
    interrupt: type[BaseException],
) -> None:
    # The first request left and its answer was lost: that the retry never left proves nothing.
    client = make(Server(token=lambda form: Response(500)))
    real, held, posts = client._post_form, threading.Event(), []

    def post(url: str, form: Any, timeout: float, call: Any = None) -> Any:
        posts.append(url)
        if len(posts) == 1:
            return real(url, form, timeout, call)
        call.request = None
        held.wait(20)
        raise interrupt

    client._post_form = post
    leader, first = in_thread(lambda: client.refresh_token("rt-1"))
    until(lambda: len(posts) == 2)
    waiting, second = in_thread(lambda: client.refresh_token("rt-1"))
    until(lambda: waiting_for(client) == 2)
    held.set()
    leader.join(20)
    waiting.join(20)
    assert type(first[0]) is interrupt
    assert type(second[0]) is RefreshOutcomeUnknownError


def interrupted_at(
    step: int, function: Any, call: Callable[[], object], spared: Callable[[], bool] = lambda: False
) -> bool:
    """Runs ``call`` and raises at the step-th trace event inside ``function``, its return included, not counting those
    while ``spared``. True when it did."""
    seen = 0

    def trace(frame: Any, event: str, _: Any) -> Any:
        nonlocal seen
        if frame.f_code is not function.__code__:
            return None
        if spared():
            return trace
        seen += 1
        if seen == step:
            raise Stop
        return trace

    before = sys.gettrace()
    sys.settrace(trace)
    try:
        call()
    except Stop:
        pass
    finally:
        sys.settrace(before)
    return seen >= step


def test_an_interrupt_while_a_request_slot_is_taken_loses_no_slot() -> None:
    step, interrupted = 0, True
    while interrupted:
        step += 1
        slots, owner = discovery._Slots(1), object()
        interrupted = interrupted_at(step, discovery._Slots.take, lambda: slots.take(owner))
        slots.give_back(owner)
        assert slots.take(object()), f"no slot after an interrupt at step {step}"
        assert not slots.take(object())
    assert step > 2


def test_an_interrupt_before_the_request_starts_leaves_no_slot_taken() -> None:
    step, interrupted = 0, True
    while interrupted:
        step += 1
        connections = discovery._Connections(connect_timeout=1)
        interrupted = interrupted_at(
            step,
            discovery._within_deadline,
            lambda: discovery._within_deadline(lambda: None, connections, time.monotonic() + 20, 20),
        )
        until(lambda: not discovery._fetch_slots._owners)
    assert step > 5


def test_an_interrupt_of_a_refresh_leaves_no_entry_behind() -> None:
    step, interrupted = 0, True
    while interrupted:
        step += 1
        client = make(Server())
        # Not while the lock is held: Python itself can leave a `with` without the release when the exception lands
        # between its last statement and its end.
        interrupted = interrupted_at(
            step,
            client_module.Client.refresh_token,
            lambda: client.refresh_token("rt-1"),
            client._flights_lock.locked,
        )
        assert client._flights == {}, f"an entry is left after an interrupt at step {step}"
    assert step > 5


def test_an_interrupted_waiting_thread_never_gives_up_the_tokens_of_another_call() -> None:
    step, interrupted = 0, True
    while interrupted:
        step += 1
        client = make(Server())
        # Python can leave a `with` without the release; this lock can then still be taken by the same thread.
        client._flights_lock = threading.RLock()  # type: ignore[assignment]
        flight = client._flights["rt-1"] = client_module._Flight()  # another thread sends it, and wants its tokens
        flight.error = client_module._outcome_unknown()
        flight.done.set()

        def wait() -> None:
            try:
                client.refresh_token("rt-1")
            except RefreshOutcomeUnknownError:
                pass

        interrupted = interrupted_at(step, client_module.Client.refresh_token, wait)
        assert flight.wanted >= 1, f"the other call is no longer counted after an interrupt at step {step}"
    assert step > 5


def test_a_refresh_nobody_ends_does_not_hold_the_next_call_forever() -> None:
    server = Server()
    client = make(server, timeout=0.1)
    client.discover()
    client._refresh_limit = lambda: 0.2  # type: ignore[method-assign]
    client._flights["rt-1"] = client_module._Flight()  # its thread is gone
    waiting, outcome = in_thread(lambda: client.refresh_token("rt-1"))
    waiting.join(10)
    assert type(outcome[0]) is RefreshOutcomeUnknownError
    assert client._flights == {}
    assert server.count(TOKEN_URL) == 0


def test_the_wait_for_a_refresh_is_longer_than_the_refresh() -> None:
    # The discovery waited for and its own, the key set waited for and its own read, the request and its retry; and
    # some seconds for the work in between.
    assert make(Server(), timeout=60)._refresh_limit() == 4 * 60 + 2 * 6 + 5
    assert make(Server(), timeout=2)._refresh_limit() == 6 * 2 + 5


def test_tokens_that_an_unexpected_error_drops_in_the_background_are_revoked(interrupt: type[BaseException]) -> None:
    server = Late()
    client = make(server)
    outcome = waiting_refresh(client, server)

    def broken(*args: Any, **options: Any) -> Any:
        raise ArithmeticError("the app's clock")

    client._token_answer = broken
    with pytest.raises(interrupt):
        client.refresh_token("rt-1")
    server.release.set()
    until(lambda: outcome)
    assert type(outcome[0]) is RefreshOutcomeUnknownError
    until(lambda: server.revoked() == ["rt-late"])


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
    # Long enough for a busy machine to get from the send to the assertion below.
    client._timeout = 6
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
        while discovery._fetch_slots.take(object()): pass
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
