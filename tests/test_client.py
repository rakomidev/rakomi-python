# SPDX-License-Identifier: MIT
"""Behaviour of :class:`rakomi.Client` that the shared conformance vectors cannot express: threads, caches, time
limits, randomness, what is shown, and header and claim shapes the vectors do not sign."""

from __future__ import annotations

import base64
import json
import logging
import pickle
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterator, Mapping, Optional

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import rakomi.discovery as discovery_module
from rakomi import (
    Client,
    ConfigurationError,
    DiscoveryError,
    OAuthError,
    RakomiError,
    RefreshOutcomeUnknownError,
    RequestNotSent,
    Response,
    TokenError,
)
from vectors import as_response, form_of, read

ISSUER = "https://issuer.test/t/tn_test"
METADATA_URL = "https://issuer.test/.well-known/oauth-authorization-server/t/tn_test"
TOKEN_URL = f"{ISSUER}/oauth/token"
REVOKE_URL = f"{ISSUER}/oauth/revoke"
JWKS_URL = f"{ISSUER}/.well-known/jwks.json"
NOW = 1798761600
AUDIENCE = "https://api.example.test"

Answer = Callable[[dict[str, str]], Response]


def tokens(refresh_token: Optional[str] = "rt-2", **more: Any) -> Response:
    body = {"access_token": "at-1", "token_type": "Bearer", "expires_in": 900, "refresh_token": refresh_token, **more}
    return Response(200, {}, json.dumps(body))


class Server:
    """An in-memory issuer: the full discovery fixture, a token endpoint and a revocation endpoint."""

    def __init__(self, token: Answer = lambda form: tokens(), revoke: Answer = lambda form: Response(200)) -> None:
        self.routes = {e["request"]["url"]: as_response(e["response"]) for e in
                       read("discovery/fixtures/full.json")["exchanges"]}
        self.answers = {TOKEN_URL: token, REVOKE_URL: revoke}
        self.requests: list[tuple[str, dict[str, str]]] = []
        self.before: dict[str, Callable[[], None]] = {}

    def __call__(self, method: str, url: str, headers: Mapping[str, str], body: Optional[str]) -> Response:
        form = dict(form_of(body))
        self.requests.append((url, form))
        self.before.get(url, lambda: None)()
        return self.routes[url] if method == "GET" else self.answers[url](form)

    def count(self, url: str) -> int:
        return sum(1 for requested, _ in self.requests if requested == url)

    def forms(self, url: str) -> list[dict[str, str]]:
        return [form for requested, form in self.requests if requested == url]


def make(server: Any, **options: Any) -> Client:
    options = {"client_id": "client-1", "client_secret": "s3cret", "clock": lambda: NOW, **options}
    return Client(ISSUER, http=server, **options)


def vector_token(name: str) -> str:
    return str(read(f"verify/{name}.json")["input"]["token"])


@pytest.fixture
def monotonic(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[float]]:
    offset = [0.0]
    monkeypatch.setattr(discovery_module, "_monotonic", lambda: time.monotonic() + offset[0])
    yield offset


class Signer:
    """Signs tokens the vectors do not have, with a key of its own published by ``server``."""

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def __init__(self, server: Server, **jwk: Any) -> None:
        numbers = self.key.public_key().public_numbers()

        def number(value: int) -> str:
            return self.b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))

        entry = {"kty": "RSA", "kid": "own", "alg": "RS256", "use": "sig", "n": number(numbers.n),
                 "e": number(numbers.e), **jwk}
        server.routes[JWKS_URL] = Response(200, {}, json.dumps({"keys": [entry]}))

    @staticmethod
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    def claims(self, **changes: Any) -> dict[str, Any]:
        claims = {"iss": ISSUER, "sub": "user-1", "aud": AUDIENCE, "tenant_id": "tenant-1", "client_id": "client-1",
                  "email": "user@example.test", "sid": "sid-1", "rkm_env": "live", "iat": NOW - 60, "exp": NOW + 840,
                  "jti": "jti-1", **changes}
        return {name: value for name, value in claims.items() if value is not ...}

    def token(self, header: Optional[dict[str, Any]] = None, payload: Any = None, **claims: Any) -> str:
        head = {"alg": "RS256", "kid": "own", "typ": "at+jwt", **(header or {})}
        body = payload if isinstance(payload, bytes) else json.dumps(self.claims(**claims)).encode()
        signed = f"{self.b64(json.dumps(head).encode())}.{self.b64(body)}"
        return f"{signed}.{self.b64(self.key.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256()))}"


@pytest.fixture
def signed() -> tuple[Signer, Client]:
    server = Server()
    return Signer(server), make(server)


def code_of(call: Callable[[], object]) -> str:
    with pytest.raises(RakomiError) as info:
        call()
    assert info.value.__cause__ is None and info.value.__context__ is None
    return info.value.code


# ── refresh: one flight per token, one retry ────────────────────────────────────────────────────────────────────────


def in_parallel(server: Server, client: Client, asked: list[str], gate: threading.Event) -> list[Any]:
    """Refreshes every token of ``asked`` at once; opens the gate when all of them wait."""
    client.discover()

    def refresh(token: str) -> Any:
        try:
            return client.refresh_token(token)
        except Exception as exc:
            return exc

    with ThreadPoolExecutor(len(asked)) as pool:
        futures = [pool.submit(refresh, token) for token in asked]
        time.sleep(0.3)
        gate.set()
        return [future.result(10) for future in futures]


def test_concurrent_refreshes_of_one_token_send_one_request() -> None:
    gate = threading.Event()
    server = Server(token=lambda form: (gate.wait(5), tokens())[1])
    results = in_parallel(server, make(server), ["rt-1"] * 5, gate)
    assert server.count(TOKEN_URL) == 1
    assert [result.refresh_token for result in results] == ["rt-2"] * 5


def test_concurrent_refreshes_of_one_token_with_different_scopes_send_one_request() -> None:
    gate = threading.Event()
    server = Server(token=lambda form: (gate.wait(5), tokens())[1])
    client = make(server)
    client.discover()
    with ThreadPoolExecutor(3) as pool:
        futures = [pool.submit(client.refresh_token, "rt-1", scope=scope) for scope in (None, "openid", "openid email")]
        time.sleep(0.3)
        gate.set()
        assert [future.result(10).refresh_token for future in futures] == ["rt-2"] * 3
    assert server.count(TOKEN_URL) == 1


def test_two_clients_never_share_the_refresh_of_one_token() -> None:
    both = threading.Barrier(2, timeout=5)  # both requests are in flight before either is answered
    server = Server(token=lambda form: (both.wait(), tokens("for-" + form["client_id"]))[1])
    clients = [Client(ISSUER, client_id=name, http=server) for name in ("client-a", "client-b")]
    for client in clients:
        client.discover()
    with ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(client.refresh_token, "rt-1") for client in clients]
        assert [future.result(10).refresh_token for future in futures] == ["for-client-a", "for-client-b"]


def test_concurrent_refreshes_share_the_error() -> None:
    gate = threading.Event()
    refused = Response(400, {}, '{"error":"invalid_grant"}')
    server = Server(token=lambda form: (gate.wait(5), refused)[1])
    results = in_parallel(server, make(server), ["rt-1"] * 4, gate)
    assert server.count(TOKEN_URL) == 1
    assert [(type(e), e.code, e.status) for e in results] == [(OAuthError, "oauth/invalid_grant", 400)] * 4
    assert len({id(e) for e in results}) == 4  # each thread raises its own


def test_different_tokens_refresh_in_parallel() -> None:
    both = threading.Barrier(2, timeout=5)
    server = Server(token=lambda form: (both.wait(), tokens(form["refresh_token"] + "-next"))[1])
    results = in_parallel(server, make(server), ["a", "b"], threading.Event())
    assert [result.refresh_token for result in results] == ["a-next", "b-next"]


def test_a_later_refresh_sends_a_new_request() -> None:
    server = Server()
    client = make(server)
    client.refresh_token("rt-1")
    client.refresh_token("rt-1")
    assert server.count(TOKEN_URL) == 2


def test_an_interrupted_refresh_leaves_the_waiting_threads_with_an_unknown_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = make(Server())
    started, stop = threading.Event(), threading.Event()

    def interrupted(*_: Any) -> Any:
        started.set()
        stop.wait(5)
        raise KeyboardInterrupt

    monkeypatch.setattr(client, "_refresh_once", interrupted)
    caught: list[BaseException] = []

    def refresh() -> None:
        try:
            client.refresh_token("rt-1")
        except BaseException as exc:
            caught.append(exc)

    threads = [threading.Thread(target=refresh) for _ in range(2)]
    threads[0].start()
    assert started.wait(5)
    threads[1].start()
    time.sleep(0.2)
    stop.set()
    for thread in threads:
        thread.join(5)
    assert sorted(type(exc).__name__ for exc in caught) == ["KeyboardInterrupt", "RefreshOutcomeUnknownError"]
    assert client._flights == {}


def test_a_hung_refresh_is_retried_once() -> None:
    server = Server(token=lambda form: (time.sleep(1), tokens())[1])
    with pytest.raises(RefreshOutcomeUnknownError):
        make(server, timeout=0.1).refresh_token("rt-1")
    assert server.count(TOKEN_URL) == 2


def test_a_refresh_never_takes_longer_than_the_rotation_window_allows(monkeypatch: pytest.MonkeyPatch) -> None:
    client = make(Server(), timeout=60)
    limits: list[float] = []

    def post(url: str, form: Mapping[str, str], timeout: float, *_: Any) -> Response:
        limits.append(timeout)
        return tokens()

    monkeypatch.setattr(client, "_post_form", post)
    client.refresh_token("rt-1")
    client.exchange_code("c", code_verifier="v", redirect_uri="https://app.test/cb", nonce="n")
    assert limits == [6, 60]


def test_a_refresh_that_was_never_sent_keeps_its_token_usable(monkeypatch: pytest.MonkeyPatch) -> None:
    server = Server()
    client = make(server)
    client.discover()
    monkeypatch.setattr(discovery_module, "_fetch_slots", threading.BoundedSemaphore(1))
    discovery_module._fetch_slots.acquire()
    assert code_of(lambda: client.refresh_token("rt-1")) == "oauth/network_error"
    assert server.count(TOKEN_URL) == 0


def raising(*errors: BaseException) -> Answer:
    """A token endpoint whose requests end with these errors, one after another."""
    left = list(errors)

    def answer(_: Any) -> Response:
        raise left.pop(0)

    return answer


def test_a_refresh_the_transport_did_not_send_keeps_its_token() -> None:
    server = Server(token=raising(RequestNotSent()))
    assert code_of(lambda: make(server).refresh_token("rt-1")) == "oauth/network_error"
    assert server.count(TOKEN_URL) == 1


def test_a_lost_refresh_whose_retry_was_not_sent_stays_unknown() -> None:
    server = Server(token=raising(OSError(), RequestNotSent()))
    assert code_of(lambda: make(server).refresh_token("rt-1")) == "auth/refresh_outcome_unknown"
    assert server.count(TOKEN_URL) == 2


def test_the_retry_deadline_counts_the_larger_of_the_two_clocks(monotonic: list[float]) -> None:
    started = (discovery_module._monotonic(), time.time() - 100)
    assert Client(ISSUER)._elapsed_since(started) >= 100  # the monotonic clock stood still
    assert Client(ISSUER, clock=lambda: 50)._elapsed_since((started[0], 41)) == 9
    monotonic[0] = 20
    assert Client(ISSUER, clock=lambda: 50)._elapsed_since((started[0], 41)) >= 20
    assert Client(ISSUER)._elapsed_since((started[0], time.time() + 60)) >= 20  # the system time was set back


# ── code exchange and dropped answers ───────────────────────────────────────────────────────────────────────────────


def exchange(client: Client, **changes: Any) -> Any:
    given = {"code_verifier": "verifier-1", "redirect_uri": "https://app.test/cb", "nonce": "nonce-1", **changes}
    return client.exchange_code(given.pop("code", "code-1"), **given)


@pytest.mark.parametrize("nonce", [None, "", 5])
def test_exchange_code_refuses_a_missing_nonce_before_any_request(nonce: Any) -> None:
    server = Server()
    assert code_of(lambda: exchange(make(server), nonce=nonce)) == "config/missing_nonce"
    assert server.requests == []


@pytest.mark.parametrize("field", ["code", "code_verifier", "redirect_uri"])
@pytest.mark.parametrize("value", [None, "", " ", b"x", "secret\ud800"])
def test_a_value_that_cannot_be_sent_is_refused_without_being_quoted(field: str, value: Any) -> None:
    server = Server()
    with pytest.raises(ConfigurationError) as info:
        exchange(make(server), **{field: value})
    assert info.value.code == "config/invalid_option"
    assert "secret" not in str(info.value) and info.value.__context__ is None
    assert server.count(TOKEN_URL) == 0


def test_a_hung_token_endpoint_is_a_network_error_and_is_not_retried() -> None:
    server = Server(token=lambda form: (time.sleep(1), tokens())[1])
    assert code_of(lambda: exchange(make(server, timeout=0.1))) == "oauth/network_error"
    assert server.count(TOKEN_URL) == 1


@pytest.mark.parametrize("revoke", [
    lambda form: Response(500), lambda form: (_ for _ in ()).throw(RuntimeError(form["token"])),
])
def test_a_failed_revocation_is_logged_without_the_token(revoke: Answer, caplog: pytest.LogCaptureFixture) -> None:
    server = Server(token=lambda form: tokens("rt-secret", access_token="at-secret", token_type="mac"), revoke=revoke)
    with caplog.at_level(logging.WARNING, logger="rakomi"):
        assert code_of(lambda: exchange(make(server))) == "oauth/invalid_token_response"
    assert [form["token"] for form in server.forms(REVOKE_URL)] == ["rt-secret", "at-secret"]
    assert len(caplog.records) == 2
    assert "secret" not in caplog.text


def test_a_dropped_refresh_answer_revokes_only_its_refresh_token() -> None:
    server = Server(token=lambda form: tokens("rt-new", token_type="mac"))
    assert code_of(lambda: make(server).refresh_token("rt-1")) == "oauth/invalid_token_response"
    assert server.forms(REVOKE_URL) == [{"token": "rt-new", "token_type_hint": "refresh_token"}]


def test_a_boolean_expires_in_is_not_an_integer() -> None:
    server = Server(token=lambda form: tokens(expires_in=True))
    assert code_of(lambda: exchange(make(server))) == "oauth/invalid_token_response"


def test_an_answer_that_is_not_json_is_unusable() -> None:
    for body in ("", "[]", "{", "[" * 100_000, b"\xff"):
        server = Server(token=lambda form, body=body: Response(200, {}, body))  # type: ignore[misc]
        assert code_of(lambda: exchange(make(server))) == "oauth/invalid_token_response"


@pytest.mark.parametrize(("value", "seconds"), [
    ("7", 7), ("9999999999", 120), ("Thu, 01 Jan 2026 00:00:00 GMT", 0), ("soon", None), ("-5", None), ("\u0664", None),
    ("9" * 5000, None),
])
def test_retry_after(value: str, seconds: Optional[int]) -> None:
    server = Server(token=lambda form: Response(503, {"Retry-After": value}, ""))
    with pytest.raises(OAuthError) as info:
        exchange(make(server))
    assert (info.value.code, info.value.retry_after_seconds) == ("oauth/temporarily_unavailable", seconds)


# ── authorization request and callback ──────────────────────────────────────────────────────────────────────────────


def test_every_authorization_request_is_fresh() -> None:
    client = make(Server())
    made = [client.build_authorization_request("https://app.test/cb") for _ in range(20)]
    assert len({value for request in made for value in (request.state, request.nonce, request.code_verifier)}) == 60


@pytest.mark.parametrize("uri", [
    "https://", "https://u@app.test/cb", "https://app.test\\@evil.test/", "https://app.test/a b", "https://app.test/\n",
    "http://127.0.0.1.evil.test/cb", "com.example.app:", "com.example.app:/", "com.apple.app:/cb", "ms-app.x:/cb",
    "data.x", "", None,
])
def test_redirect_uris_no_client_can_register(uri: Any) -> None:
    server = Server()
    assert code_of(lambda: make(server).build_authorization_request(uri)) == "oauth/invalid_request"
    assert server.requests == []


@pytest.mark.parametrize("uri", ["https://app.test", "http://[::1]:8080/cb", "com.example.app:/cb", "com.example.app://x"])
def test_redirect_uris_a_client_can_register(uri: str) -> None:
    assert make(Server()).build_authorization_request(uri).url


def test_a_callback_is_read_from_a_query_string() -> None:
    client = make(Server())
    query = f"?code=c%2B1&state=s&iss={ISSUER}&other=1&other=2"
    assert client.validate_callback(query, expected_state="s") == "c+1"


@pytest.mark.parametrize("repeated", ["code=c", "state=s", f"iss={ISSUER}", "c%6Fde=other", "code="])
def test_a_repeated_callback_parameter_is_refused(repeated: str) -> None:
    client = make(Server())
    query = f"code=c&state=s&iss={ISSUER}&{repeated}"
    assert code_of(lambda: client.validate_callback(query, expected_state="s")) == "oauth/invalid_request"


@pytest.mark.parametrize("expected", [None, "", "\ud800"])
@pytest.mark.parametrize("state", [None, "", ["s"], "é", "\udfff"])
def test_a_state_that_was_not_stored_never_matches(expected: Any, state: Any) -> None:
    client = make(Server())
    assert code_of(lambda: client.validate_callback({"code": "c", "state": state}, expected_state=expected)) == (
        "state/mismatch"
    )


# ── caches and time limits ──────────────────────────────────────────────────────────────────────────────────────────


def test_concurrent_misses_share_one_discovery_and_it_is_kept_for_300_seconds(monotonic: list[float]) -> None:
    server = Server()
    server.before[METADATA_URL] = lambda: time.sleep(0.1)
    client = make(server)
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: client.discover(), range(8)))
    assert server.count(METADATA_URL) == 1
    monotonic[0] = 299
    client.discover()
    assert server.count(METADATA_URL) == 1
    monotonic[0] = 301
    client.discover()
    assert server.count(METADATA_URL) == 2


def test_changing_a_discovery_result_does_not_change_the_client() -> None:
    client = make(Server())
    found = client.discover()
    found.metadata["token_endpoint"] = "https://evil.test/token"  # type: ignore[index]
    found.jwks["keys"].clear()
    assert client.discover().token_endpoint == TOKEN_URL
    assert client.verify_access_token(vector_token("user-token-shape"), audience=AUDIENCE).user_id == "user-1"


def test_an_unknown_kid_reads_the_key_set_again_at_most_once_per_30_seconds(monotonic: list[float]) -> None:
    server = Server()
    client = make(server)
    unknown = vector_token("unknown-kid")

    def verify() -> str:
        return code_of(lambda: client.verify_access_token(unknown, audience=AUDIENCE))

    assert [verify(), verify()] == ["jwks/no_matching_key"] * 2
    assert server.count(JWKS_URL) == 1
    monotonic[0] = 31
    assert [verify(), verify()] == ["jwks/no_matching_key"] * 2
    assert server.count(JWKS_URL) == 2
    # A read that fails counts as the read of these 30 seconds, and known keys still verify.
    monotonic[0] = 62
    answered, server.routes[JWKS_URL] = server.routes[JWKS_URL], Response(500)
    # The unknown kid may be a new key's: that is not the token's fault until the key set could be read again.
    assert [verify(), verify()] == ["jwks/fetch_failed"] * 2
    monotonic[0] = 91
    assert verify() == "jwks/fetch_failed"
    assert server.count(JWKS_URL) == 3
    assert client.verify_access_token(vector_token("user-token-shape"), audience=AUDIENCE)
    monotonic[0] = 93
    server.routes[JWKS_URL] = answered
    assert verify() == "jwks/no_matching_key"
    assert server.count(JWKS_URL) == 4


def verify_user(client: Client) -> Any:
    return client.verify_access_token(vector_token("user-token-shape"), audience=AUDIENCE)


def no_answer(*_: Any) -> None:
    raise OSError("no answer")


def test_keys_are_read_again_after_5_minutes_and_outlive_an_issuer_that_does_not_answer(
    monotonic: list[float], caplog: pytest.LogCaptureFixture
) -> None:
    server = Server()
    client = make(server)
    verify_user(client)
    monotonic[0] = 299
    verify_user(client)
    assert server.count(JWKS_URL) == 1
    monotonic[0] = 301
    verify_user(client)
    verify_user(client)
    assert (server.count(JWKS_URL), server.count(METADATA_URL)) == (2, 1)
    assert caplog.records == []
    # From here on the issuer does not answer: the keys read at 301 s are good for their 600 s.
    server.before[JWKS_URL] = server.before[METADATA_URL] = no_answer
    monotonic[0] = 602
    verify_user(client)
    verify_user(client)
    assert server.count(JWKS_URL) == 3  # asked at most once per 30 s
    monotonic[0] = 633
    verify_user(client)
    assert server.count(JWKS_URL) == 4
    assert ["keys kept are used" in record.getMessage() for record in caplog.records] == [True, True]
    monotonic[0] = 902
    asked = server.count(METADATA_URL)
    assert [code_of(lambda: verify_user(client)) for _ in range(2)] == ["discovery/failed"] * 2
    assert server.count(METADATA_URL) == asked + 1


def test_one_thread_reads_old_keys_again_while_the_others_use_them(monotonic: list[float]) -> None:
    server = Server()
    client = make(server)
    verify_user(client)
    server.before[JWKS_URL] = lambda: (time.sleep(0.6), no_answer())[1]
    monotonic[0] = 301

    def took(_: int) -> float:
        started = time.monotonic()
        verify_user(client)
        return time.monotonic() - started

    with ThreadPoolExecutor(8) as pool:
        times = list(pool.map(took, range(8)))
    assert sum(1 for seconds in times if seconds > 0.5) == 1
    assert server.count(JWKS_URL) == 2


def fail_together(call: Callable[[], object], times: int = 10) -> tuple[set[str], int, float]:
    """The codes of ``times`` calls made at once, the number of distinct errors, and the time they took."""

    def one(_: int) -> RakomiError:
        with pytest.raises(RakomiError) as info:
            call()
        return info.value

    started = time.monotonic()
    with ThreadPoolExecutor(times) as pool:
        errors = list(pool.map(one, range(times)))
    return {error.code for error in errors}, len({id(error) for error in errors}), time.monotonic() - started


def test_threads_that_waited_for_a_failed_discovery_share_its_failure(monotonic: list[float]) -> None:
    server = Server()
    server.before[METADATA_URL] = lambda: (time.sleep(0.2), no_answer())[1]
    client = make(server)
    codes, distinct, seconds = fail_together(client.discover)
    assert (codes, distinct) == ({"discovery/failed"}, 10)
    assert seconds < 1 and server.count(METADATA_URL) == 1
    # The issuer is asked again after 5 seconds, not before.
    monotonic[0] = 4
    assert code_of(client.discover) == "discovery/failed"
    assert server.count(METADATA_URL) == 1
    monotonic[0] = 6
    server.before.clear()
    assert client.discover().issuer == ISSUER


def test_a_discovery_error_of_a_refresh_means_that_nothing_was_sent(monotonic: list[float]) -> None:
    server = Server()
    client = make(server)
    client.discover()

    def rotate_then_go_silent(form: dict[str, str]) -> Response:
        client._discovery.value = client._keys.value = None  # both expired while the answer was on its way
        server.before[METADATA_URL] = no_answer
        return tokens("rt-2", id_token=vector_token("user-token-shape"))

    server.answers[TOKEN_URL] = rotate_then_go_silent
    assert code_of(lambda: client.refresh_token("rt-1")) == "jwks/fetch_failed"
    assert len(server.forms(TOKEN_URL)) == 1
    monotonic[0] = 6
    assert code_of(lambda: client.refresh_token("rt-1")) == "discovery/failed"
    assert len(server.forms(TOKEN_URL)) == 1


def test_threads_that_waited_for_expired_keys_share_one_failure(monotonic: list[float]) -> None:
    server = Server()
    server.routes[JWKS_URL] = Response(200, {"cache-control": "max-age=60"}, server.routes[JWKS_URL].body)
    client = make(server)
    verify_user(client)
    monotonic[0] = 61  # discovery is still kept, the keys are not
    server.before[JWKS_URL] = lambda: (time.sleep(0.2), no_answer())[1]
    codes, _, seconds = fail_together(lambda: verify_user(client))
    assert codes == {"jwks/fetch_failed"}
    assert seconds < 1 and server.count(JWKS_URL) == 2
    monotonic[0] = 67
    server.before.clear()
    assert verify_user(client).user_id == "user-1"


def test_new_keys_are_used_as_soon_as_a_token_names_them(monotonic: list[float]) -> None:
    server = Server()
    full = server.routes[JWKS_URL]
    server.routes[JWKS_URL] = Response(200, {}, '{"keys":[{"kty":"RSA","kid":"old","n":"AQAB","e":"AQAB"}]}')
    client = make(server)
    assert code_of(lambda: verify_user(client)) == "jwks/no_matching_key"
    server.routes[JWKS_URL] = full
    monotonic[0] = 31
    assert verify_user(client).user_id == "user-1"


def test_the_timeout_bounds_discovery_and_a_failed_read_is_not_kept(monotonic: list[float]) -> None:
    server = Server()
    server.before[JWKS_URL] = lambda: time.sleep(1)
    client = make(server, timeout=0.2)
    started = time.monotonic()
    assert code_of(client.discover) == "discovery/timeout"
    assert time.monotonic() - started < 0.8
    monotonic[0] = 6
    server.before.clear()
    assert client.discover().issuer == ISSUER


# ── access tokens ───────────────────────────────────────────────────────────────────────────────────────────────────


def test_the_signer_signs_usable_tokens(signed: tuple[Signer, Client]) -> None:
    signer, client = signed
    verified = client.verify_access_token(signer.token(), audience=AUDIENCE)
    assert (verified.user_id, verified.client_id, verified.is_m2m) == ("user-1", "client-1", False)


def test_a_guest_is_anonymous_only_by_the_json_true(signed: tuple[Signer, Client]) -> None:
    signer, client = signed
    guest = client.verify_access_token(signer.token(is_anonymous=True, email=...), audience=AUDIENCE)
    user = client.verify_access_token(signer.token(is_anonymous=1), audience=AUDIENCE)
    assert (guest.is_anonymous, user.is_anonymous) == (True, False)


@pytest.mark.parametrize(("header", "code"), [
    ({"crit": ["exp"]}, "token/malformed"),
    ({"crit": []}, "token/malformed"),
    ({"alg": ["RS256"]}, "token/invalid_algorithm"),
    ({"alg": "rs256"}, "token/invalid_algorithm"),
    ({"alg": "PS256"}, "token/invalid_algorithm"),
    ({"kid": ["own"]}, "token/malformed"),
    ({"kid": ""}, "token/malformed"),
    ({"typ": ["at+jwt"]}, "token/invalid_type"),
])
def test_header_shapes(signed: tuple[Signer, Client], header: dict[str, Any], code: str) -> None:
    signer, client = signed
    assert code_of(lambda: client.verify_access_token(signer.token(header), audience=AUDIENCE)) == code


@pytest.mark.parametrize(("claims", "code"), [
    ({"sub": ""}, "token/missing_claims"),
    ({"sub": 5}, "token/missing_claims"),
    ({"tenant_id": {}}, "token/missing_claims"),
    ({"jti": 5}, "token/missing_claims"),
    ({"sid": ""}, "token/missing_claims"),
    ({"client_id": None, "azp": "client-1"}, "token/missing_claims"),
    ({"m2m": "true", "sid": ...}, "token/missing_claims"),
    ({"m2m": 1, "email": ...}, "token/missing_claims"),
    ({"exp": True}, "token/malformed"),
    ({"exp": "1798762440"}, "token/malformed"),
    ({"exp": None}, "token/missing_claims"),
    ({"exp": -(10**400)}, "token/expired"),
    ({"iat": 10**400}, "token/not_yet_valid"),
    ({"iat": -(10**400)}, "token/expired"),
    ({"nbf": True}, "token/malformed"),
    ({"nbf": 10**400}, "token/not_yet_valid"),
    ({"rkm_env": 1}, "auth/environment_mismatch"),
    ({"aud": None}, "token/invalid_audience"),
    ({"iss": [ISSUER]}, "token/invalid_issuer"),
])
def test_claim_shapes(signed: tuple[Signer, Client], claims: dict[str, Any], code: str) -> None:
    signer, client = signed
    assert code_of(lambda: client.verify_access_token(signer.token(**claims), audience=AUDIENCE)) == code


@pytest.mark.parametrize("exp", ["1e999", "NaN", "Infinity", "9" * 5000])
def test_a_time_json_cannot_hold_never_verifies(signed: tuple[Signer, Client], exp: str) -> None:
    signer, client = signed
    payload = json.dumps(signer.claims(exp="EXP")).replace('"EXP"', exp).encode()
    token = signer.token(payload=payload)
    assert code_of(lambda: client.verify_access_token(token, audience=AUDIENCE)) == "token/malformed"


@pytest.mark.parametrize("change", [
    lambda t: t + "=", lambda t: t + ".", lambda t: t + ".x.y", lambda t: " " + t, lambda t: t + "\n", lambda t: "",
    lambda t: None, lambda t: t.encode(), lambda t: "é.é.é", lambda t: "...", lambda t: "W10.W10.",
    lambda t: "[" * 10, lambda t: Signer.b64(b"[" * 200_000) + ".e30.",
])
def test_what_is_not_a_compact_jws_is_malformed(signed: tuple[Signer, Client], change: Callable[[str], Any]) -> None:
    signer, client = signed
    token = change(signer.token())
    assert code_of(lambda: client.verify_access_token(token, audience=AUDIENCE)) == "token/malformed"


def test_a_second_spelling_of_the_same_signature_is_refused(signed: tuple[Signer, Client]) -> None:
    # 256 bytes leave unused bits in the last base64url character: only the spelling with zeros there is accepted.
    signer, client = signed
    token = signer.token()
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    other = token[:-1] + alphabet[alphabet.index(token[-1]) + 1]
    assert base64.urlsafe_b64decode(other.split(".")[2] + "==") == base64.urlsafe_b64decode(token.split(".")[2] + "==")
    assert code_of(lambda: client.verify_access_token(other, audience=AUDIENCE)) == "token/malformed"


@pytest.mark.parametrize("jwk", [
    {"use": "enc"}, {"alg": "RS512"}, {"alg": None}, {"alg": ["RS256"]}, {"kty": "EC"}, {"n": 5}, {"n": ""},
    {"n": "AQAB"}, {"n": "!"}, {"e": "AQ"}, {"e": "Ag"}, {"e": "Aw"}, {"e": "AP__"}, {"e": "AQAC"},
])
def test_unusable_keys_match_nothing(jwk: dict[str, Any]) -> None:
    server = Server()
    signer = Signer(server, **jwk)
    client = make(server)
    assert code_of(lambda: client.verify_access_token(signer.token(), audience=AUDIENCE)) == "jwks/no_matching_key"


@pytest.mark.parametrize("pin", ["audience", "required_tenant_id", "required_client_id"])
@pytest.mark.parametrize("value", ["", " ", 5])
def test_a_blank_pin_is_refused_not_skipped(signed: tuple[Signer, Client], pin: str, value: Any) -> None:
    signer, client = signed
    pins = {"audience": AUDIENCE, pin: value}
    assert code_of(lambda: client.verify_access_token(signer.token(), **pins)) == "config/invalid_option"


# ── configuration and what is shown ─────────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("given", "kept"), [
    (0, 0), (-5, 0), (500, 120), (float("nan"), 30), (float("inf"), 30), (None, 30), (True, 30), (12.5, 12.5),
])
def test_clock_tolerance_is_kept_within_0_and_120(given: Any, kept: float) -> None:
    assert make(Server(), clock_tolerance=given)._clock_tolerance == kept


@pytest.mark.parametrize("options", [
    {"client_id": ""}, {"client_secret": ""}, {"client_secret": 5}, {"timeout": 0}, {"timeout": None},
    {"client_auth_method": "none"}, {"client_auth_method": ["client_secret_basic"]},
])
def test_invalid_options(options: dict[str, Any]) -> None:
    assert code_of(lambda: make(Server(), **options)) == "config/invalid_option"


def test_nothing_secret_is_shown() -> None:
    server = Server(token=lambda form: tokens("rt-secret", access_token="at-secret"))
    client = make(server, client_secret="cs-secret")
    request = client.build_authorization_request("https://app.test/cb")
    logout = client.build_end_session_url(id_token_hint="id-secret")
    shown = "".join(map(repr, (client, request, logout, exchange(client), Response(200, {}, "body-secret"))))
    secrets = ("rt-secret", "at-secret", "cs-secret", "id-secret", "body-secret")
    for value in (*secrets, request.state, request.nonce, request.code_verifier):
        assert value not in shown


def test_errors_survive_pickling() -> None:
    error = OAuthError("m", code="oauth/invalid_grant", status=400, error="invalid_grant")
    copied = pickle.loads(pickle.dumps(error))
    assert (type(copied), str(copied), copied.code, copied.status) == (OAuthError, "m", "oauth/invalid_grant", 400)


def test_a_transport_failure_in_discovery_shows_only_its_class() -> None:
    def broken(*_: Any) -> Response:
        raise RuntimeError("https://user:pw@host")

    with pytest.raises(DiscoveryError) as info:
        make(broken).discover()
    assert "pw" not in str(info.value) and info.value.__context__ is None


def test_every_error_class_is_a_rakomi_error() -> None:
    for kind in (ConfigurationError, DiscoveryError, OAuthError, RefreshOutcomeUnknownError, TokenError):
        assert issubclass(kind, RakomiError)
