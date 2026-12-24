# SPDX-License-Identifier: MIT
"""Runs every shared conformance vector of the Rakomi server-side SDKs against :class:`rakomi.Client`."""

from __future__ import annotations

import base64
import hashlib
import re
import urllib.parse
from typing import Any, Callable, Mapping, Optional

import pytest

from rakomi import Client, RakomiError, RequestNotSent, Response
from vectors import DIR, Clock, as_response, form_of, read

MANIFEST = read("manifest.json")


class Script:
    """Answers the requests of the discovery fixture any number of times, and every other request with the next
    scripted exchange after checking it."""

    def __init__(self, fixture: Optional[Mapping[str, Any]], exchanges: list[Any], clock: Clock) -> None:
        self.fixture = fixture["exchanges"] if fixture else []
        self.exchanges = list(exchanges)
        self.clock = clock
        self.failures: list[str] = []

    def __call__(self, method: str, url: str, headers: Mapping[str, str], body: Optional[str]) -> Response:
        for served in self.fixture:
            if (served["request"]["method"], served["request"]["url"]) == (method, url):
                return as_response(served["response"])
        if not self.exchanges:
            self.fail(f"unexpected request {method} {url}")
        exchange = self.exchanges.pop(0)
        self.check(exchange["request"], method, url, headers, body)
        response = exchange["response"]
        self.clock.now += response.get("delay_seconds", 0)
        if response.get("not_sent"):
            raise RequestNotSent
        if response.get("network_error"):
            raise OSError("no answer")
        return as_response(response)

    def fail(self, message: str) -> None:
        self.failures.append(message)
        raise OSError(message)

    def check(self, want: Any, method: str, url: str, headers: Mapping[str, str], body: Optional[str]) -> None:
        if (want["method"], want["url"]) != (method, url):
            self.fail(f"expected {want['method']} {want['url']}, got {method} {url}")
        sent = {name.lower(): value for name, value in headers.items()}
        for name, value in want.get("headers", {}).items():
            if sent.get(name.lower()) != value:
                self.fail(f"header {name}: expected {value!r}, got {sent.get(name.lower())!r}")
        for name in want.get("headers_absent", []):
            if name.lower() in sent:
                self.fail(f"header {name} must be absent")
        form = form_of(body)
        for name, value in want.get("form", {}).items():
            values = [v for n, v in form if n == name]
            if values != [value]:
                self.fail(f"form {name}: expected [{value!r}], got {values!r}")
        for name in want.get("form_absent", []):
            if any(n == name for n, _ in form):
                self.fail(f"form {name} must be absent")


def _fields(value: object) -> dict[str, Any]:
    return dict(vars(value))


def _discover(client: Client, _: Any) -> dict[str, Any]:
    found = client.discover()
    names = ("issuer", "authorization_endpoint", "token_endpoint", "revocation_endpoint", "end_session_endpoint",
             "jwks_uri", "userinfo_endpoint", "authorization_response_iss_parameter_supported",
             "code_challenge_methods_supported")
    return {name: getattr(found, name) for name in names}


def _positional(method: str, name: str) -> Callable[[Client, dict[str, Any]], dict[str, Any]]:
    def run(client: Client, given: dict[str, Any]) -> dict[str, Any]:
        rest = {key: value for key, value in given.items() if key != name}
        return _fields(getattr(client, method)(given[name], **rest))

    return run


def _revoke(client: Client, given: dict[str, Any]) -> dict[str, Any]:
    client.revoke_token(**given)
    return {}


OPERATIONS: dict[str, Callable[[Client, dict[str, Any]], dict[str, Any]]] = {
    "new_client": lambda client, given: {},
    "discover": _discover,
    "build_authorization_request": _positional("build_authorization_request", "redirect_uri"),
    "validate_callback": lambda client, given: {
        "code": client.validate_callback(given["query"], expected_state=given["expected_state"])
    },
    "exchange_code": _positional("exchange_code", "code"),
    "refresh_token": _positional("refresh_token", "refresh_token"),
    "revoke_token": _revoke,
    "build_end_session_url": lambda client, given: _fields(client.build_end_session_url(**given)),
    "verify_access_token": _positional("verify_access_token", "token"),
}


def check_value(label: str, want: Any, got: Any, result: Mapping[str, Any]) -> None:
    if isinstance(want, dict) and len(want) == 1 and next(iter(want)).startswith("$"):
        ((kind, argument),) = want.items()
        if kind == "$pattern":
            assert isinstance(got, str) and re.search(argument, got), label
        elif kind == "$s256":
            digest = hashlib.sha256(result[argument].encode()).digest()
            assert got == base64.urlsafe_b64encode(digest).rstrip(b"=").decode(), label
        elif kind == "$result":
            assert got == result[argument], label
        elif kind == "$absent":
            assert got is None, label
        else:
            pytest.fail(f"{label}: unknown matcher {kind}")
    elif isinstance(want, dict):
        assert isinstance(got, Mapping), label
        for name, matcher in want.items():
            check_value(f"{label}.{name}", matcher, got.get(name), result)
    else:
        assert (type(got), got) == (type(want), want), label


def check_url(want: Mapping[str, Any], result: Mapping[str, Any]) -> None:
    base, _, query = result["url"].partition("?")
    assert base == want["base"]
    params = urllib.parse.parse_qsl(query, keep_blank_values=True, strict_parsing=True)
    if want.get("params_exact"):
        assert sorted(name for name, _ in params) == sorted(want["params"])
    for name, matcher in want["params"].items():
        check_value(f"url {name}", matcher, dict(params).get(name), result)


@pytest.mark.parametrize("name", MANIFEST["files"])
def test_vector(name: str) -> None:
    vector = read(name)
    operation = OPERATIONS[vector["operation"]]  # an operation this runner does not know fails the run
    clock = Clock(vector["now"])
    script = Script(read(vector["discovery"]) if vector.get("discovery") else None, vector["exchanges"], clock)
    want = vector["expect"]
    assert set(want) <= {"error", "result", "url"}

    result: Optional[dict[str, Any]] = None
    error: Optional[RakomiError] = None
    try:
        client = Client(**{"issuer": None, **vector["config"]}, http=script, clock=clock)
        result = operation(client, vector["input"])
    except RakomiError as exc:
        error = exc

    assert script.failures == []
    assert [exchange["request"]["url"] for exchange in script.exchanges] == [], "exchanges never requested"
    if "error" in want:
        assert error is not None, f"expected {want['error']['code']}"
        assert error.code == want["error"]["code"], str(error)
        assert set(want["error"]) <= {"code", "status", "error", "error_description", "request_id",
                                      "retry_after_seconds", "message_excludes"}
        for field in set(want["error"]) - {"code", "message_excludes"}:
            assert getattr(error, field) == want["error"][field], field
        for secret in want["error"].get("message_excludes", []):
            assert secret not in str(error) and secret not in repr(error)
    else:
        assert error is None, f"unexpected {error!r}"
        assert result is not None
        for field, matcher in want.get("result", {}).items():
            check_value(field, matcher, result.get(field), result)
        if "url" in want:
            check_url(want["url"], result)


def test_the_manifest_names_every_vector_file() -> None:
    listed = {*MANIFEST["files"], *MANIFEST["fixtures"], *MANIFEST["data"], "manifest.json"}
    assert {path.relative_to(DIR).as_posix() for path in DIR.rglob("*.json")} == listed
    assert len(MANIFEST["files"]) > 200


def test_the_known_error_codes_are_the_shared_ones() -> None:
    from rakomi.client import _OAUTH_ERRORS

    assert _OAUTH_ERRORS == set(read("oauth-errors.json")["errors"])
