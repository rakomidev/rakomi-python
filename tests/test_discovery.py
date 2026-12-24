# SPDX-License-Identifier: MIT
from __future__ import annotations

import http.client
import json
import urllib.error
from typing import Any
import urllib.request

import pytest

import rakomi.discovery as discovery_module
from fake import AS_URL, ISSUER, JWKS, METADATA, OIDC_URL, FakeOpener, FakeResponse, good_routes
from rakomi import ConfigurationError, Discovery, DiscoveryError, discover
from rakomi.discovery import MAX_DOCUMENT_BYTES, _RefuseRedirects, _default_opener, discovery_urls


def test_discover_returns_metadata_and_jwks() -> None:
    opener = FakeOpener(good_routes())
    result = discover(ISSUER, opener=opener, timeout=3.0)
    assert isinstance(result, Discovery)
    assert result.issuer == ISSUER
    assert result.jwks_uri == METADATA["jwks_uri"]
    assert result.jwks == JWKS
    urls = [request.full_url for request, _ in opener.requests]
    assert urls == [AS_URL, OIDC_URL, METADATA["jwks_uri"]]
    assert all(0 < timeout <= 3.0 for _, timeout in opener.requests)


def test_issuer_with_path_keeps_the_path() -> None:
    issuer = f"{ISSUER}/tenant"
    metadata = dict(METADATA, issuer=issuer)
    opener = FakeOpener({f"{issuer}/.well-known/openid-configuration": (200, metadata), METADATA["jwks_uri"]: (200, JWKS)})
    assert discover(issuer, opener=opener).issuer == issuer


@pytest.mark.parametrize(
    "issuer",
    ["http://issuer.example", "ftp://issuer.example", "issuer.example", "", "https://", "https://u:p@issuer.example",
     "https://issuer.example?x=1", "https://issuer.example#f"],
)
def test_refuses_bad_issuer_without_any_request(issuer: str) -> None:
    opener = FakeOpener(good_routes())
    with pytest.raises(ConfigurationError) as info:
        discover(issuer, opener=opener)
    assert opener.requests == []
    assert info.value.code == ("config/invalid_issuer" if issuer else "config/missing_issuer")


def test_refuses_issuer_mismatch() -> None:
    opener = FakeOpener(good_routes(dict(METADATA, issuer="https://other.example")))
    with pytest.raises(DiscoveryError, match="expected"):
        discover(ISSUER, opener=opener)
    assert len(opener.requests) == 2


def test_trailing_slash_issuer_must_match_exactly() -> None:
    opener = FakeOpener(good_routes())
    with pytest.raises(DiscoveryError, match="expected"):
        discover(ISSUER + "/", opener=opener)


@pytest.mark.parametrize("field", ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri",
                                   "response_types_supported", "subject_types_supported",
                                   "id_token_signing_alg_values_supported"])
def test_refuses_missing_required_field(field: str) -> None:
    metadata = {k: v for k, v in METADATA.items() if k != field}
    with pytest.raises(DiscoveryError, match="missing"):
        discover(ISSUER, opener=FakeOpener(good_routes(metadata)))


@pytest.mark.parametrize("field", ["authorization_endpoint", "token_endpoint", "jwks_uri"])
def test_refuses_plain_http_endpoint(field: str) -> None:
    metadata = dict(METADATA, **{field: "http://issuer.example/x"})
    opener = FakeOpener(good_routes(metadata))
    with pytest.raises(DiscoveryError, match="https"):
        discover(ISSUER, opener=opener)
    assert len(opener.requests) == 2


@pytest.mark.parametrize("value", ["code", [1], None, {"a": "code"}])
def test_refuses_bad_supported_list(value: object) -> None:
    metadata = dict(METADATA, response_types_supported=value)
    with pytest.raises(DiscoveryError, match="list"):
        discover(ISSUER, opener=FakeOpener(good_routes(metadata)))


@pytest.mark.parametrize("jwks", [{}, {"keys": "x"}, {"keys": [1]}, {"keys": []}, [1], {"keys": [{"kid": "k1"}]},
                                  {"keys": [{"kty": "RSA"}, {"kty": None}]}, {"keys": [{"kty": 1}]}])
def test_refuses_bad_jwks(jwks: object) -> None:
    with pytest.raises(DiscoveryError):
        discover(ISSUER, opener=FakeOpener(good_routes(jwks=jwks)))


def test_refuses_empty_keys_list() -> None:
    with pytest.raises(DiscoveryError, match="non-empty 'keys'"):
        discover(ISSUER, opener=FakeOpener(good_routes(jwks={"keys": []})))


@pytest.mark.parametrize("member", ["d", "p", "q", "dp", "dq", "qi", "oth", "k"])
def test_refuses_key_set_with_private_member(member: str) -> None:
    """A key set that carries private key material (RFC 7517 section 4, RFC 7518 sections 6.3.2 and 6.4) is refused whole."""
    jwks = {"keys": [{"kty": "RSA", "kid": "ok", "n": "AQAB", "e": "AQAB"},
                     {"kty": "RSA", "kid": "bad", "n": "AQAB", "e": "AQAB", member: "AQAB"}]}
    with pytest.raises(DiscoveryError, match=f"private member '{member}'"):
        discover(ISSUER, opener=FakeOpener(good_routes(jwks=jwks)))


@pytest.mark.parametrize("body", [b"not json", b"\xff\xfe", b"[1, 2]", b'"s"'])
def test_refuses_non_object_metadata(body: bytes) -> None:
    routes = good_routes()
    routes[f"{ISSUER}/.well-known/openid-configuration"] = (200, body)
    with pytest.raises(DiscoveryError, match="JSON"):
        discover(ISSUER, opener=FakeOpener(routes))


def test_refuses_oversized_document() -> None:
    routes = good_routes()
    routes[f"{ISSUER}/.well-known/openid-configuration"] = (200, b" " * (MAX_DOCUMENT_BYTES + 1))
    with pytest.raises(DiscoveryError, match="more than"):
        discover(ISSUER, opener=FakeOpener(routes))


def test_refuses_non_200_status() -> None:
    routes = good_routes()
    routes[f"{ISSUER}/.well-known/openid-configuration"] = (204, b"{}")
    with pytest.raises(DiscoveryError, match="HTTP 204"):
        discover(ISSUER, opener=FakeOpener(routes))


def test_refuses_answer_from_another_url() -> None:
    routes = good_routes()
    routes[f"{ISSUER}/.well-known/openid-configuration"] = (200, METADATA, "http://issuer.example/x")
    with pytest.raises(DiscoveryError, match="another URL"):
        discover(ISSUER, opener=FakeOpener(routes))


@pytest.mark.parametrize("exc", [
    urllib.error.HTTPError(f"{ISSUER}/.well-known/openid-configuration", 404, "nf", {}, None),  # type: ignore[arg-type]
    urllib.error.URLError("down"),
    TimeoutError("timed out"),
    http.client.IncompleteRead(b""),
])
def test_transport_errors_become_discovery_errors(exc: BaseException) -> None:
    routes = good_routes()
    routes[f"{ISSUER}/.well-known/openid-configuration"] = exc
    with pytest.raises(DiscoveryError):
        discover(ISSUER, opener=FakeOpener(routes))


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf"), True, "5"])
def test_refuses_bad_timeout(timeout: object) -> None:
    with pytest.raises(ConfigurationError, match="timeout"):
        discover(ISSUER, opener=FakeOpener(good_routes()), timeout=timeout)  # type: ignore[arg-type]


def test_default_opener_refuses_redirects() -> None:
    opener = _default_opener()
    assert any(isinstance(h, _RefuseRedirects) for h in opener.handlers)
    assert not any(type(h) is urllib.request.HTTPRedirectHandler for h in opener.handlers)
    request = urllib.request.Request(f"{ISSUER}/.well-known/openid-configuration")
    with pytest.raises(DiscoveryError, match="redirect"):
        _RefuseRedirects().redirect_request(request, None, 302, "Found", {}, "http://evil.example/")


def test_discovery_urls() -> None:
    assert discovery_urls("https://issuer.example/t/tn_x") == [
        "https://issuer.example/.well-known/oauth-authorization-server/t/tn_x",
        "https://issuer.example/t/tn_x/.well-known/openid-configuration",
    ]
    assert discovery_urls("https://issuer.example/t/tn_x/") == discovery_urls("https://issuer.example/t/tn_x")
    assert discovery_urls("https://issuer.example:8443") == [
        "https://issuer.example:8443/.well-known/oauth-authorization-server",
        "https://issuer.example:8443/.well-known/openid-configuration",
    ]


AS_METADATA = {k: v for k, v in METADATA.items() if k not in ("subject_types_supported",
                                                              "id_token_signing_alg_values_supported")}


def test_authorization_server_metadata_is_used_first() -> None:
    issuer = f"{ISSUER}/t/tn_x"
    opener = FakeOpener({
        f"{AS_URL}/t/tn_x": (200, dict(AS_METADATA, issuer=issuer)),
        METADATA["jwks_uri"]: (200, JWKS),
    })
    result = discover(issuer, opener=opener)
    assert result.issuer == issuer
    assert [request.full_url for request, _ in opener.requests] == [f"{AS_URL}/t/tn_x", METADATA["jwks_uri"]]


def test_authorization_server_metadata_needs_its_own_required_fields() -> None:
    metadata = {k: v for k, v in AS_METADATA.items() if k != "response_types_supported"}
    with pytest.raises(DiscoveryError, match="missing: response_types_supported"):
        discover(ISSUER, opener=FakeOpener({AS_URL: (200, metadata)}))


@pytest.mark.parametrize("failure", [
    (500, b"{}"),
    (200, b"<html>"),
    urllib.error.URLError("down"),
])
def test_falls_back_to_openid_configuration_after_a_failure(failure: object) -> None:
    routes = good_routes()
    routes[AS_URL] = failure
    opener = FakeOpener(routes)
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert [request.full_url for request, _ in opener.requests][:2] == [AS_URL, OIDC_URL]


@pytest.mark.parametrize("other", ["https://other.example", f"{ISSUER}/"])
def test_authorization_server_metadata_of_another_issuer_stops_discovery(other: str) -> None:
    routes = good_routes()
    routes[AS_URL] = (200, dict(AS_METADATA, issuer=other))
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="expected"):
        discover(ISSUER, opener=opener)
    assert [request.full_url for request, _ in opener.requests] == [AS_URL]


def test_no_discovery_document() -> None:
    with pytest.raises(DiscoveryError, match="no discovery document found"):
        discover(ISSUER, opener=FakeOpener({}))


def test_reports_the_last_failure_other_than_not_found() -> None:
    with pytest.raises(DiscoveryError, match="HTTP 503"):
        discover(ISSUER, opener=FakeOpener({AS_URL: (503, b"{}")}))


# The behaviour every Rakomi SDK shares: a document that cannot be read moves on to the next URL; a JSON
# object that is read must pass every check or discovery stops.


def requested(opener: FakeOpener) -> list[str]:
    return [request.full_url for request, _ in opener.requests]


def as_routes(as_document: object) -> dict[str, object]:
    routes = good_routes()
    routes[AS_URL] = (200, as_document)
    return routes


@pytest.mark.parametrize("body", [b"[]", b'"s"', b"1", b"null", b"<html>", b"{", b"\xff", b"[" * 100_000])
def test_unreadable_authorization_server_metadata_falls_through(body: bytes) -> None:
    routes = good_routes()
    routes[AS_URL] = (200, body)
    opener = FakeOpener(routes)
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert requested(opener) == [AS_URL, OIDC_URL, METADATA["jwks_uri"]]


@pytest.mark.parametrize("body", [b"[]", b"<html>", b"[" * 100_000])
def test_both_documents_unreadable(body: bytes) -> None:
    opener = FakeOpener({AS_URL: (200, body), OIDC_URL: (200, body)})
    with pytest.raises(DiscoveryError):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL, OIDC_URL]


@pytest.mark.parametrize("field, value", [
    ("issuer", 1),
    ("issuer", None),
    ("jwks_uri", 1),
    ("token_endpoint", ["https://issuer.example/token"]),
    ("userinfo_endpoint", None),
    ("response_types_supported", "code"),
    ("scopes_supported", [1]),
    ("grant_types_supported", None),
    ("code_challenge_methods_supported", {"S256": True}),
    ("claims_supported", "sub"),
])
def test_wrong_typed_field_stops_discovery(field: str, value: object) -> None:
    opener = FakeOpener(as_routes(dict(AS_METADATA, **{field: value})))
    with pytest.raises(DiscoveryError):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


def test_unknown_members_are_not_type_checked() -> None:
    document = dict(AS_METADATA, resource_indicators_supported=True, mtls_endpoint_aliases={"x": 1})
    assert discover(ISSUER, opener=FakeOpener(as_routes(document))).issuer == ISSUER


@pytest.mark.parametrize("field", ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri",
                                   "response_types_supported"])
@pytest.mark.parametrize("absent", ["missing", "empty"])
def test_authorization_server_metadata_missing_a_required_field_stops_discovery(field: str, absent: str) -> None:
    document = {k: v for k, v in AS_METADATA.items() if k != field}
    if absent == "empty":
        document[field] = [] if field == "response_types_supported" else ""
    opener = FakeOpener(as_routes(document))
    with pytest.raises(DiscoveryError):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


@pytest.mark.parametrize("field", ["subject_types_supported", "id_token_signing_alg_values_supported"])
def test_openid_configuration_needs_its_own_required_fields(field: str) -> None:
    document = {k: v for k, v in METADATA.items() if k != field}
    with pytest.raises(DiscoveryError, match=field):
        discover(ISSUER, opener=FakeOpener(good_routes(document)))


@pytest.mark.parametrize("field", ["jwks_uri", "authorization_endpoint", "token_endpoint", "userinfo_endpoint",
                                   "revocation_endpoint", "end_session_endpoint", "introspection_endpoint",
                                   "registration_endpoint", "device_authorization_endpoint",
                                   "pushed_authorization_request_endpoint", "some_future_endpoint"])
@pytest.mark.parametrize("url", ["http://issuer.example/x", "http://localhost/x", "ftp://issuer.example/x",
                                 "/relative", "https://", "https:///x", "https://issuer .example/x",
                                 "https://issuer.example\\@evil.example/x", "https://::1/x"])
def test_authorization_server_metadata_with_a_bad_endpoint_url_stops_discovery(field: str, url: str) -> None:
    opener = FakeOpener(as_routes(dict(AS_METADATA, **{field: url})))
    with pytest.raises(DiscoveryError):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


@pytest.mark.parametrize("field", ["userinfo_endpoint", "revocation_endpoint", "end_session_endpoint"])
def test_refuses_plain_http_optional_endpoint(field: str) -> None:
    metadata = dict(METADATA, **{field: "http://issuer.example/x"})
    with pytest.raises(DiscoveryError, match=field):
        discover(ISSUER, opener=FakeOpener(good_routes(metadata)))


@pytest.mark.parametrize("field", ["jwks_uri", "userinfo_endpoint", "end_session_endpoint"])
def test_user_information_in_a_document_url_is_refused_and_never_shown(field: str) -> None:
    metadata = dict(METADATA, **{field: "https://user:s3cret@issuer.example/x"})
    with pytest.raises(DiscoveryError, match="user information") as info:
        discover(ISSUER, opener=FakeOpener(good_routes(metadata)))
    assert "s3cret" not in str(info.value)
    assert "user:" not in str(info.value)


@pytest.mark.parametrize("asked, named", [
    (ISSUER, f"{ISSUER}/"),
    (f"{ISSUER}/", ISSUER),
    (f"{ISSUER}/t/tn_x", f"{ISSUER}/t/tn_x/"),
    (f"{ISSUER}/t/tn_x/", f"{ISSUER}/t/tn_x"),
    (ISSUER, ISSUER.upper()),
])
def test_issuer_mismatch_stops_discovery(asked: str, named: str) -> None:
    as_url = discovery_urls(asked)[0]
    opener = FakeOpener({as_url: (200, dict(AS_METADATA, issuer=named)), METADATA["jwks_uri"]: (200, JWKS)})
    with pytest.raises(DiscoveryError, match="names issuer"):
        discover(asked, opener=opener)
    assert requested(opener) == [as_url]


def test_mismatch_message_cuts_long_issuers_and_hides_user_information() -> None:
    named = "https://user:s3cret@evil.example/" + "x" * 500
    issuer = f"{ISSUER}/" + "t" * 200
    opener = FakeOpener({discovery_urls(issuer)[0]: (200, dict(AS_METADATA, issuer=named))})
    with pytest.raises(DiscoveryError) as info:
        discover(issuer, opener=opener)
    message = str(info.value)
    assert "s3cret" not in message and "user:" not in message
    assert "x" * 81 not in message and "t" * 81 not in message
    assert "…" in message
    assert len(message) < 250


def test_issuer_error_does_not_show_user_information() -> None:
    with pytest.raises(ConfigurationError) as info:
        discover("https://user:s3cret@issuer.example", opener=FakeOpener({}))
    assert "s3cret" not in str(info.value)


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirect_status_is_not_followed(status: int) -> None:
    opener = FakeOpener({AS_URL: (status, b""), OIDC_URL: (status, b"")})
    with pytest.raises(DiscoveryError, match=f"HTTP {status}"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL, OIDC_URL]


def test_redirect_followed_by_a_custom_opener_is_refused() -> None:
    opener = FakeOpener({
        AS_URL: (200, AS_METADATA, "https://evil.example/metadata"),
        OIDC_URL: (200, METADATA, "https://evil.example/metadata"),
    })
    with pytest.raises(DiscoveryError, match="another URL"):
        discover(ISSUER, opener=opener)


def test_jwks_answered_from_another_url_is_refused() -> None:
    routes = good_routes()
    routes[METADATA["jwks_uri"]] = (200, JWKS, "https://evil.example/jwks")
    with pytest.raises(DiscoveryError, match="another URL"):
        discover(ISSUER, opener=FakeOpener(routes))


def test_default_opener_refuses_a_redirect_without_showing_its_target() -> None:
    request = urllib.request.Request(AS_URL)
    with pytest.raises(DiscoveryError) as info:
        _RefuseRedirects().redirect_request(request, None, 302, "Found", {}, "https://u:p@evil.example/")
    assert "evil.example" not in str(info.value)


@pytest.mark.parametrize("issuer", [
    "http://localhost.:3001",
    "http://localhost.example.com",
    "http://127.0.0.2",
    "http://127.0.0.1.evil.com",
    "http://127.0.0.1.evil.com:3001/t/x",
    "http://[::ffff:127.0.0.1]",
    "http://[::ffff:127.0.0.1]:3001",
    "http://[0:0:0:0:0:0:0:1]:3001",
    "http://::1",
    "http://::1:3001/t/x",
    "https://::1/t/x",
    "http://0.0.0.0",
    "http://localhost@issuer.example",
    "http://issuer.example",
])
def test_refuses_issuers_that_only_look_local(issuer: str) -> None:
    opener = FakeOpener({})
    with pytest.raises(ConfigurationError):
        discover(issuer, opener=opener)
    assert opener.requests == []


def loopback_document(base: str, issuer: str, **overrides: str) -> dict[str, object]:
    return dict(
        AS_METADATA,
        issuer=issuer,
        authorization_endpoint=f"{base}/authorize",
        token_endpoint=f"{base}/oauth/token",
        jwks_uri=f"{base}/.well-known/jwks.json",
        **overrides,
    )


@pytest.mark.parametrize("base", ["http://localhost:3001", "http://LOCALHOST:3001", "http://127.0.0.1:3001",
                                  "http://[::1]:3001", "http://[::1]"])
def test_accepts_plain_http_on_a_loopback_issuer(base: str) -> None:
    issuer = f"{base}/t/tn_x"
    as_url = f"{base}/.well-known/oauth-authorization-server/t/tn_x"
    assert discovery_urls(issuer)[0] == as_url
    opener = FakeOpener({
        as_url: (200, loopback_document(base, issuer, end_session_endpoint="http://localhost:3000/logout")),
        f"{base}/.well-known/jwks.json": (200, JWKS),
    })
    assert discover(issuer, opener=opener).issuer == issuer


@pytest.mark.parametrize("url", ["http://issuer.example/x", "http://localhost.:3001/x", "http://127.0.0.2/x",
                                 "http://127.0.0.1.evil.com/x", "http://[::ffff:127.0.0.1]:3001/x"])
def test_loopback_issuer_refuses_http_endpoint_on_another_host(url: str) -> None:
    base = "http://localhost:3001"
    as_url = f"{base}/.well-known/oauth-authorization-server"
    opener = FakeOpener({as_url: (200, loopback_document(base, base, userinfo_endpoint=url))})
    with pytest.raises(DiscoveryError, match="userinfo_endpoint"):
        discover(base, opener=opener)
    assert requested(opener) == [as_url]


def test_https_issuer_refuses_http_loopback_endpoint() -> None:
    opener = FakeOpener(as_routes(dict(AS_METADATA, jwks_uri="http://localhost:3001/jwks")))
    with pytest.raises(DiscoveryError, match="jwks_uri"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fake = FakeClock()
    monkeypatch.setattr(discovery_module, "_monotonic", fake)
    return fake


def test_each_request_gets_the_time_left(clock: FakeClock) -> None:
    routes = good_routes()
    routes[AS_URL] = (500, b"{}")

    class Advancing(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            clock.now += 2.0
            return super().open(request, data, timeout)

    opener = Advancing(routes)
    discover(ISSUER, opener=opener, timeout=10.0)
    assert [timeout for _, timeout in opener.requests] == [10.0, 8.0, 6.0]


def test_deadline_ends_discovery_without_falling_through(clock: FakeClock) -> None:
    class Slow(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            self.requests.append((request, timeout))
            clock.now += timeout
            raise TimeoutError("timed out")

    opener = Slow(good_routes())
    with pytest.raises(DiscoveryError, match="timed out"):
        discover(ISSUER, opener=opener, timeout=5.0)
    assert requested(opener) == [AS_URL]


def test_deadline_passing_while_a_body_is_read_in_chunks(clock: FakeClock) -> None:
    class Dripping(FakeResponse):
        def read(self, size: int = -1) -> bytes:
            clock.now += 1.0
            return super().read(min(size, 10))

        read1 = read

    class DrippingOpener(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            self.requests.append((request, timeout))
            return Dripping(request.full_url, 200, json.dumps(METADATA).encode())

    opener = DrippingOpener({})
    with pytest.raises(DiscoveryError, match="timed out"):
        discover(ISSUER, opener=opener, timeout=5.0)
    assert requested(opener) == [AS_URL]


def test_body_cap_holds_while_reading_without_a_length() -> None:
    reads: list[int] = []

    class Endless(FakeResponse):
        def read(self, size: int = -1) -> bytes:
            assert size > 0
            reads.append(size)
            return b" " * size

        read1 = read

    class EndlessOpener(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            self.requests.append((request, timeout))
            return Endless(request.full_url, 200, b"")

    with pytest.raises(DiscoveryError, match="more than"):
        discover(ISSUER, opener=EndlessOpener({}))
    assert sum(reads) <= 2 * (MAX_DOCUMENT_BYTES + 1)


def test_deadline_bounds_an_opener_that_never_answers() -> None:
    import threading
    import time

    release = threading.Event()

    class Hanging(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            self.requests.append((request, timeout))
            release.wait(30)
            raise TimeoutError("released")

    opener = Hanging(good_routes())
    started = time.monotonic()
    try:
        with pytest.raises(DiscoveryError, match="timed out"):
            discover(ISSUER, opener=opener, timeout=0.5)
    finally:
        release.set()
    # Far below the 30 s the opener would hang, with room for a slow CI machine.
    assert time.monotonic() - started < 5.0
    assert requested(opener) == [AS_URL]


@pytest.mark.parametrize("exc", [TimeoutError("timed out"), urllib.error.URLError(TimeoutError("timed out"))])
def test_socket_timeout_just_before_the_deadline_stops_discovery(exc: BaseException) -> None:
    routes = good_routes()
    routes[AS_URL] = exc
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="timed out"):
        discover(ISSUER, opener=opener, timeout=10.0)
    assert requested(opener) == [AS_URL]


SECRET_JWKS_URI = "https://keys.example/jwks-secret-path?sig=token-in-query"


@pytest.mark.parametrize("failure", [
    (500, b"{}"),
    (302, b""),
    (200, b"not json"),
    (200, b"[1]"),
    (200, JWKS, "https://elsewhere.example/jwks"),
    (200, b" " * (MAX_DOCUMENT_BYTES + 1)),
    urllib.error.URLError("refused"),
    http.client.IncompleteRead(b""),
])
def test_jwks_uri_value_never_appears_in_error_messages(failure: object) -> None:
    routes = as_routes(dict(AS_METADATA, jwks_uri=SECRET_JWKS_URI))
    routes[SECRET_JWKS_URI] = failure
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=FakeOpener(routes))
    message = str(info.value)
    assert "jwks_uri" in message
    assert "keys.example" not in message and "secret" not in message and "token" not in message


def test_redirected_jwks_message_names_the_field_only() -> None:
    request = urllib.request.Request(SECRET_JWKS_URI)
    with pytest.raises(DiscoveryError) as info:
        _RefuseRedirects().redirect_request(request, None, 302, "Found", {}, "https://evil.example/")
    assert "keys.example" not in str(info.value)


def test_member_names_from_the_document_are_escaped_and_cut_in_messages() -> None:
    name = "x\n\x1b[31m" + "a" * 200 + "_endpoint"
    opener = FakeOpener(as_routes(dict(AS_METADATA, **{name: "http://issuer.example/x"})))
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    message = str(info.value)
    assert "\n" not in message and "\x1b" not in message
    assert json.dumps(name[:80], ensure_ascii=False)[:-1] + "…\"" in message
    assert "a" * 81 not in message
    assert requested(opener) == [AS_URL]


def test_list_member_name_is_quoted_in_messages() -> None:
    opener = FakeOpener(as_routes(dict(AS_METADATA, scopes_supported="openid")))
    with pytest.raises(DiscoveryError, match='"scopes_supported" must be a list of strings'):
        discover(ISSUER, opener=opener)


@pytest.mark.parametrize("body", [b'{"a":' * 100_000 + b"1" + b"}" * 100_000, b' \n{"a":' + b"[" * 100_000])
def test_object_nested_too_deep_stops_discovery(body: bytes) -> None:
    routes = good_routes()
    routes[AS_URL] = (200, body)
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="nested too deep"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


def test_object_with_a_nul_key_is_read() -> None:
    opener = FakeOpener(as_routes(dict(AS_METADATA, **{"\u0000": 1, "a\u0000b": "x"})))
    assert discover(ISSUER, opener=opener).metadata["\u0000"] == 1
    opener = FakeOpener(as_routes(dict(AS_METADATA, issuer="https://other.example", **{"\u0000": 1})))
    with pytest.raises(DiscoveryError, match="issuer"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


UNSAFE_CHARACTERS = {
    "\u007f": "\\u007f",  # DEL
    "\u0085": "\\u0085",  # NEL
    "\u009b": "\\u009b",  # CSI, a C1 control
    "\u202e": "\\u202e",  # RIGHT-TO-LEFT OVERRIDE
    "\u2028": "\\u2028",  # LINE SEPARATOR
    "\u2029": "\\u2029",  # PARAGRAPH SEPARATOR
    "\u200e": "\\u200e",  # LEFT-TO-RIGHT MARK
    "\U000e0001": "\\udb40\\udc01",  # LANGUAGE TAG
    "\ue000": "\\ue000",  # private use (Co)
    "\U000f0000": "\\udb80\\udc00",  # supplementary private use (Co)
    "\u0378": "\\u0378",  # unassigned (Cn)
    "\U000e0080": "\\udb40\\udc80",  # unassigned (Cn)
}


def test_a_lone_surrogate_is_escaped_in_messages() -> None:
    from rakomi.discovery import _shown

    assert _shown("a\ud800b\udfff") == '"a\\ud800b\\udfff"'


@pytest.mark.parametrize(("char", "escaped"), UNSAFE_CHARACTERS.items())
def test_messages_escape_control_format_and_separator_characters(char: str, escaped: str) -> None:
    opener = FakeOpener(as_routes(dict(AS_METADATA, issuer=f"https://evil{char}.example")))
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    message = str(info.value)
    assert char not in message
    assert f'"https://evil{escaped}.example"' in message

    opener = FakeOpener(as_routes(dict(AS_METADATA, **{f"a{char}_endpoint": 1})))
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    message = str(info.value)
    assert char not in message
    assert f'"a{escaped}_endpoint"' in message


def test_request_threads_are_bounded_and_held_until_their_request_ends(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    monkeypatch.setattr(discovery_module, "_fetch_slots", threading.BoundedSemaphore(1))
    release = threading.Event()
    ended = threading.Event()

    class Hanging(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            self.requests.append((request, timeout))
            release.wait(30)
            ended.set()
            raise TimeoutError("released")

    hanging = Hanging(good_routes())
    try:
        with pytest.raises(DiscoveryError, match="timed out"):
            discover(ISSUER, opener=hanging, timeout=0.2)

        # The abandoned request still holds the only slot: discovery stops, nothing is requested.
        opener = FakeOpener(good_routes())
        with pytest.raises(DiscoveryError, match="still running"):
            discover(ISSUER, opener=opener)
        assert requested(opener) == []
    finally:
        release.set()
    assert ended.wait(10)
    for _ in range(100):
        opener = FakeOpener(good_routes())
        try:
            assert discover(ISSUER, opener=opener).issuer == ISSUER
            break
        except DiscoveryError:  # the worker has not released its slot yet
            ended.wait(0.05)
    else:
        pytest.fail("the slot was never released")


def test_too_many_running_requests_stop_discovery_instead_of_falling_through(monkeypatch: pytest.MonkeyPatch) -> None:
    class OneSlot:
        def __init__(self) -> None:
            self.free = True

        def acquire(self, blocking: bool = True) -> bool:
            assert not blocking
            free, self.free = self.free, False
            return free

        def release(self) -> None:
            pass  # the slot stays taken, as if another request were still running

    monkeypatch.setattr(discovery_module, "_fetch_slots", OneSlot())
    routes = good_routes()
    routes[AS_URL] = (500, b"{}")
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="still running"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


def test_an_aborted_fetch_opens_no_connection() -> None:
    from rakomi.discovery import _Connections

    connects: list[str] = []

    class Connection:
        sock = None

        def connect(self) -> None:
            connects.append("connect")

        def close(self) -> None:
            connects.append("close")

    connections = _Connections()
    connection = Connection()
    connections.track(connection)  # type: ignore[arg-type]
    connections.abort()
    with pytest.raises(OSError, match="deadline"):
        connection.connect()
    assert "connect" not in connects


def test_connections_are_aborted_when_the_deadline_passes_right_after_the_start(
    clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    from rakomi.discovery import _Connections, _within_deadline

    release = threading.Event()
    aborted: list[bool] = []

    class Recording(_Connections):
        def abort(self) -> None:
            aborted.append(True)
            release.set()
            super().abort()

    real_start = threading.Thread.start

    def start_then_pass_the_deadline(self: threading.Thread) -> None:
        real_start(self)
        clock.now += 100.0

    monkeypatch.setattr(threading.Thread, "start", start_then_pass_the_deadline)
    with pytest.raises(DiscoveryError, match="timed out"):
        _within_deadline(lambda: release.wait(30), Recording(), clock.now + 5.0, 5.0)
    assert aborted == [True]


AS_BODY = json.dumps(dict(AS_METADATA))


@pytest.mark.parametrize("escape", [r"\ud800", r"\udc00", r"\ud800A", r"\udbff\\udc00"])
@pytest.mark.parametrize("template", ['{"x": "{e}", ' + AS_BODY[1:], '{"{e}": 1, ' + AS_BODY[1:], '{"x": , "{e}"'])
def test_object_with_an_unpaired_surrogate_stops_discovery(escape: str, template: str) -> None:
    routes = good_routes()
    routes[AS_URL] = (200, template.replace("{e}", escape).encode())
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="unpaired surrogate"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


@pytest.mark.parametrize("value", [r"\ud83d\ude00", r"\\ud800", "[{" * 600, "\\\\"])
def test_object_without_an_unpaired_surrogate_or_deep_nesting_is_read(value: str) -> None:
    opener = FakeOpener(as_routes(dict(AS_METADATA)))
    body = '{"x": "' + value + '", ' + AS_BODY[1:]
    opener.routes[AS_URL] = (200, body.encode())
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert OIDC_URL not in requested(opener)


@pytest.mark.parametrize("body", [b'{"a":' + b"[" * 600, b'{"a": ,' + b"[" * 600])
def test_object_nested_too_deep_and_malformed_stops_discovery(body: bytes) -> None:
    routes = good_routes()
    routes[AS_URL] = (200, body)
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="nested too deep"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


@pytest.mark.parametrize("body", [b"[" * 600 + b"]" * 600, b'["\\ud800"]', b'{"x": "\xff"}'])
def test_deep_or_surrogate_arrays_and_non_utf8_objects_fall_through(body: bytes) -> None:
    routes = good_routes()
    routes[AS_URL] = (200, body)
    opener = FakeOpener(routes)
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert requested(opener)[:2] == [AS_URL, OIDC_URL]


@pytest.mark.parametrize("body", [b'{"x": "\xff", "a":' + b"[" * 600, b'{"x": "\xff\\ud800"}', b'\xff{"a":' + b"[" * 600])
def test_non_utf8_object_falls_through_even_when_too_deep_or_holding_an_unpaired_surrogate(body: bytes) -> None:
    # The UTF-8 check runs before the scan, so the scan's refusals never apply to a non-UTF-8 body.
    routes = good_routes()
    routes[AS_URL] = (200, body)
    opener = FakeOpener(routes)
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert requested(opener) == [AS_URL, OIDC_URL, METADATA["jwks_uri"]]


@pytest.mark.parametrize("lead", ["\u00a0", "\u3000", "\u2003", "\ufeff", "\x0b", "\x0c"])
def test_object_after_non_json_whitespace_is_not_an_object_start(lead: str) -> None:
    # Only JSON whitespace (space, tab, newline, carriage return) may come before the "{" of an object.
    routes = good_routes()
    routes[AS_URL] = (200, (lead + '{"a":' + "[" * 600).encode())
    opener = FakeOpener(routes)
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert requested(opener) == [AS_URL, OIDC_URL, METADATA["jwks_uri"]]


def test_object_after_json_whitespace_is_an_object_start() -> None:
    routes = good_routes()
    routes[AS_URL] = (200, (' \t\r\n{"a":' + "[" * 600).encode())
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="nested too deep"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


@pytest.mark.parametrize("closers", ["}" * 600, "]" * 600, "}]" * 300])
def test_closing_brackets_at_depth_zero_cannot_hide_the_depth_that_follows(closers: str) -> None:
    # The scan's depth never goes below zero, so 600 extra closers do not buy 600 extra levels.
    routes = good_routes()
    routes[AS_URL] = (200, ("{" + closers + "[" * 501).encode())
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="nested too deep"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


@pytest.mark.parametrize("unit", ["a", "\\n", "\\ud83d\\ude00", '\\"'])
def test_a_string_of_almost_1_mib_is_scanned_in_constant_memory(unit: str) -> None:
    import tracemalloc

    from rakomi.discovery import _refusal

    room = MAX_DOCUMENT_BYTES - len(AS_BODY) - 16
    body = '{"x": "' + unit * (room // len(unit)) + '", ' + AS_BODY[1:]
    assert len(body.encode()) <= MAX_DOCUMENT_BYTES
    tracemalloc.start()
    try:
        assert _refusal(body) is None
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 64 * 1024

    routes = good_routes()
    routes[AS_URL] = (200, body.encode())
    opener = FakeOpener(routes)
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert requested(opener) == [AS_URL, METADATA["jwks_uri"]]


def test_a_thread_that_cannot_start_releases_its_slot_and_stops_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    slots = threading.BoundedSemaphore(2)
    monkeypatch.setattr(discovery_module, "_fetch_slots", slots)

    def cannot_start(self: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", cannot_start)
    opener = FakeOpener(good_routes())
    with pytest.raises(DiscoveryError, match="could not start"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == []
    assert slots._value == 2  # type: ignore[attr-defined]


def test_a_start_interrupted_after_the_thread_began_releases_its_slot_once(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    from rakomi.discovery import _Connections, _within_deadline

    slots = threading.BoundedSemaphore(2)
    monkeypatch.setattr(discovery_module, "_fetch_slots", slots)
    real_start = threading.Thread.start
    started: list[threading.Thread] = []

    def start_then_interrupt(self: threading.Thread) -> None:
        real_start(self)
        started.append(self)
        raise KeyboardInterrupt

    monkeypatch.setattr(threading.Thread, "start", start_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        _within_deadline(lambda: None, _Connections(), discovery_module._monotonic() + 5.0, 5.0)
    started[0].join(5)
    assert not started[0].is_alive()
    # A second release would have raised ValueError on the bounded semaphore or left it above its bound.
    assert slots._value == 2  # type: ignore[attr-defined]
    assert slots.acquire(blocking=False) and slots.acquire(blocking=False)
    assert not slots.acquire(blocking=False)


def test_object_nested_exactly_500_deep_is_read() -> None:
    body = '{"x": ' + "[" * 499 + "]" * 499 + ", " + AS_BODY[1:]
    routes = good_routes()
    routes[AS_URL] = (200, body.encode())
    opener = FakeOpener(routes)
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert requested(opener) == [AS_URL, METADATA["jwks_uri"]]


def test_object_nested_501_deep_stops_discovery() -> None:
    body = '{"x": ' + "[" * 500 + "]" * 500 + ", " + AS_BODY[1:]
    routes = good_routes()
    routes[AS_URL] = (200, body.encode())
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="nested too deep"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


def test_brackets_after_an_escaped_quote_are_inside_the_string() -> None:
    body = '{"x": "\\"' + "[{" * 600 + '\\"", ' + AS_BODY[1:]
    opener = FakeOpener(as_routes(dict(AS_METADATA)))
    opener.routes[AS_URL] = (200, body.encode())
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert requested(opener) == [AS_URL, METADATA["jwks_uri"]]


def test_brackets_after_an_escaped_quote_in_an_unclosed_string_are_not_counted() -> None:
    # The string never closes, so the brackets are inside it: no depth refusal, the body is malformed and
    # falls through like other invalid JSON.
    routes = good_routes()
    routes[AS_URL] = (200, ('{"x": "a\\"' + "[" * 600).encode())
    opener = FakeOpener(routes)
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert requested(opener) == [AS_URL, OIDC_URL, METADATA["jwks_uri"]]


def test_the_slot_is_released_when_the_opener_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(discovery_module, "_fetch_slots", slots)
    routes = good_routes()
    routes[AS_URL] = urllib.error.URLError("down")
    routes[OIDC_URL] = RuntimeError("opener bug")
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="RuntimeError"):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL, OIDC_URL]
    assert slots._value == 1  # type: ignore[attr-defined]


SECRET_URL_TEXT = "https://user:secret@issuer.example/.well-known/x"


@pytest.mark.parametrize("exc", [RuntimeError(SECRET_URL_TEXT), KeyError(SECRET_URL_TEXT), Exception(SECRET_URL_TEXT)])
def test_any_opener_exception_on_a_discovery_url_falls_through_without_its_text_or_chain(exc: Exception) -> None:
    routes = good_routes()
    routes[AS_URL] = exc
    routes[OIDC_URL] = exc
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL, OIDC_URL]
    assert info.value.__cause__ is None
    assert info.value.__context__ is None
    assert "secret" not in str(info.value) and SECRET_URL_TEXT not in str(info.value)
    assert type(exc).__name__ in str(info.value)

    routes = good_routes()
    routes[AS_URL] = exc
    opener = FakeOpener(routes)
    assert discover(ISSUER, opener=opener).issuer == ISSUER
    assert requested(opener) == [AS_URL, OIDC_URL, METADATA["jwks_uri"]]


def test_any_opener_exception_on_jwks_uri_stops_without_its_text_or_chain() -> None:
    routes = good_routes()
    routes[METADATA["jwks_uri"]] = RuntimeError(f"failed {METADATA['jwks_uri']} {SECRET_URL_TEXT}")
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL, OIDC_URL, METADATA["jwks_uri"]]
    assert info.value.__cause__ is None
    assert info.value.__context__ is None
    message = str(info.value)
    assert METADATA["jwks_uri"] not in message and "secret" not in message
    assert message == "could not fetch jwks_uri: RuntimeError"


def test_an_opener_exception_after_the_deadline_is_the_timeout_error(clock: FakeClock) -> None:
    class LateFailure(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            self.requests.append((request, timeout))
            clock.now += 100.0
            raise RuntimeError(request.full_url)

    opener = LateFailure(good_routes())
    with pytest.raises(DiscoveryError, match="timed out") as info:
        discover(ISSUER, opener=opener, timeout=5.0)
    assert requested(opener) == [AS_URL]
    assert ISSUER not in str(info.value)
    assert info.value.__cause__ is None and info.value.__context__ is None


def _chain(exc: BaseException) -> list[BaseException]:
    """The exception and every exception reachable from it through __cause__ and __context__."""
    seen: list[BaseException] = []
    todo: list[BaseException] = [exc]
    while todo:
        current = todo.pop()
        if any(current is known for known in seen):
            continue
        seen.append(current)
        todo.extend(e for e in (current.__cause__, current.__context__) if e is not None)
    return seen


def _assert_no_url_anywhere(exc: BaseException, *texts: str) -> None:
    assert exc.__cause__ is None
    assert exc.__context__ is None
    for linked in _chain(exc):
        shown = f"{linked!s} {linked!r} {linked.args!r}"
        for text in texts:
            assert text not in shown


@pytest.mark.parametrize("where", ["discovery", "jwks_uri"])
def test_a_discovery_error_raised_by_the_opener_shows_only_its_class(where: str) -> None:
    routes = good_routes()
    targets = [AS_URL, OIDC_URL] if where == "discovery" else [METADATA["jwks_uri"]]
    for target in targets:
        routes[target] = DiscoveryError(f"{target} {SECRET_URL_TEXT}")
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    message = str(info.value)
    assert message.endswith(": DiscoveryError")
    assert "issuer.example/.well-known/jwks" not in message and "secret" not in message
    _assert_no_url_anywhere(info.value, "secret", "jwks.json")


@pytest.mark.parametrize("where", ["discovery", "jwks_uri"])
def test_an_http_error_code_of_the_opener_that_is_not_a_number_is_not_shown(where: str) -> None:
    routes = good_routes()
    targets = [AS_URL, OIDC_URL] if where == "discovery" else [METADATA["jwks_uri"]]
    for target in targets:
        routes[target] = urllib.error.HTTPError(target, SECRET_URL_TEXT, "x", {}, None)  # type: ignore[arg-type]
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    assert "secret" not in str(info.value)
    assert str(info.value).endswith(": HTTPError")
    _assert_no_url_anywhere(info.value, "secret", "jwks.json")


@pytest.mark.parametrize("where", ["discovery", "jwks_uri"])
def test_a_response_status_of_the_opener_that_is_not_a_number_is_not_shown(where: str) -> None:
    routes = good_routes()
    targets = [AS_URL, OIDC_URL] if where == "discovery" else [METADATA["jwks_uri"]]
    for target in targets:
        routes[target] = (SECRET_URL_TEXT, b"{}")
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    assert "secret" not in str(info.value)
    assert "answered an HTTP status that is not a number from 100 to 999" in str(info.value)
    _assert_no_url_anywhere(info.value, "secret")


@pytest.mark.parametrize("where", ["discovery", "jwks_uri"])
def test_an_opener_exception_leaves_no_exception_chain(where: str) -> None:
    routes = good_routes()
    targets = [AS_URL, OIDC_URL] if where == "discovery" else [METADATA["jwks_uri"]]
    for target in targets:
        routes[target] = RuntimeError(f"{target} {SECRET_URL_TEXT}")
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="RuntimeError") as info:
        discover(ISSUER, opener=opener)
    _assert_no_url_anywhere(info.value, "secret", "user:", SECRET_URL_TEXT)


@pytest.mark.parametrize("where", ["discovery", "jwks_uri"])
@pytest.mark.parametrize(
    "make", [lambda url: TimeoutError(url), lambda url: urllib.error.URLError(TimeoutError(url))], ids=["timeout", "url"]
)
def test_a_socket_timeout_of_the_opener_is_the_timeout_error_without_context(where: str, make: Any) -> None:
    routes = good_routes()
    target = OIDC_URL if where == "discovery" else METADATA["jwks_uri"]
    routes[target] = make(f"{target} {SECRET_URL_TEXT}")
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="timed out") as info:
        discover(ISSUER, opener=opener)
    _assert_no_url_anywhere(info.value, "secret", "jwks.json", "openid-configuration")


@pytest.mark.parametrize("shown", ["jwks_uri", '"https://issuer.example/.well-known/openid-configuration"'])
def test_an_opener_exception_after_the_deadline_is_the_timeout_error_without_context(
    clock: FakeClock, shown: str
) -> None:
    # _fetch_body is called directly: through discover() the waiting thread may see the deadline first and
    # raise the timeout itself, outside any except block.
    from rakomi.discovery import _Connections, _fetch_body

    class LateFailure(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            self.requests.append((request, timeout))
            clock.now += 100.0
            raise RuntimeError(f"{request.full_url} {SECRET_URL_TEXT}")

    url = METADATA["jwks_uri"]
    with pytest.raises(DiscoveryError, match="timed out") as info:
        _fetch_body(url, shown, LateFailure({}), clock.now + 5.0, 5.0, _Connections())
    _assert_no_url_anywhere(info.value, "secret", "jwks.json")


def test_an_interrupt_before_the_thread_is_started_releases_its_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    from rakomi.discovery import _Connections, _within_deadline

    slots = threading.BoundedSemaphore(2)
    monkeypatch.setattr(discovery_module, "_fetch_slots", slots)

    def interrupted(*args: Any, **kwargs: Any) -> None:
        raise KeyboardInterrupt

    # Stands in for an interrupt landing anywhere between the acquire and the start of the thread.
    monkeypatch.setattr(threading, "Thread", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _within_deadline(lambda: None, _Connections(), discovery_module._monotonic() + 5.0, 5.0)
    assert slots._value == 2  # type: ignore[attr-defined]


def test_an_interrupt_of_start_before_the_thread_runs_releases_its_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    from rakomi.discovery import _Connections, _within_deadline

    slots = threading.BoundedSemaphore(2)
    monkeypatch.setattr(discovery_module, "_fetch_slots", slots)

    def interrupted(self: threading.Thread) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(threading.Thread, "start", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _within_deadline(lambda: None, _Connections(), discovery_module._monotonic() + 5.0, 5.0)
    assert slots._value == 2  # type: ignore[attr-defined]


def test_an_interrupt_of_start_while_the_request_runs_keeps_the_slot_until_it_ends(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading

    from rakomi.discovery import _Connections, _within_deadline

    slots = threading.BoundedSemaphore(2)
    monkeypatch.setattr(discovery_module, "_fetch_slots", slots)
    entered = threading.Event()
    finish = threading.Event()
    real_start = threading.Thread.start
    started: list[threading.Thread] = []

    def request() -> None:
        entered.set()
        finish.wait(5)

    def start_then_interrupt(self: threading.Thread) -> None:
        real_start(self)
        started.append(self)
        assert entered.wait(5)
        raise KeyboardInterrupt

    class Recorded(_Connections):
        aborted = 0

        def abort(self) -> None:
            Recorded.aborted += 1
            super().abort()

    monkeypatch.setattr(threading.Thread, "start", start_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        _within_deadline(request, Recorded(), discovery_module._monotonic() + 5.0, 5.0)
    # The request still runs: its slot stays taken and its connections are shut down.
    assert started[0].is_alive()
    assert slots._value == 1  # type: ignore[attr-defined]
    assert Recorded.aborted == 1
    finish.set()
    started[0].join(5)
    assert not started[0].is_alive()
    assert slots._value == 2  # type: ignore[attr-defined]


DOCUMENT_MARKER = "doc-text-7f3a"


@pytest.mark.parametrize(
    "body",
    [
        ('{"issuer": "' + DOCUMENT_MARKER + '", ').encode(),  # not valid JSON: ValueError
        b'{"issuer": "' + DOCUMENT_MARKER.encode() + b'\xff"}',  # not UTF-8: UnicodeDecodeError
    ],
    ids=["json", "utf8"],
)
@pytest.mark.parametrize("where", ["discovery", "jwks_uri"])
def test_an_unreadable_document_leaves_no_parser_exception_in_the_chain(where: str, body: bytes) -> None:
    routes = good_routes()
    targets = [AS_URL, OIDC_URL] if where == "discovery" else [METADATA["jwks_uri"]]
    for target in targets:
        routes[target] = (200, body)
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="did not return valid JSON") as info:
        discover(ISSUER, opener=opener)
    _assert_no_url_anywhere(info.value, DOCUMENT_MARKER, "jwks.json")


def test_a_document_url_the_url_parser_refuses_leaves_no_parser_exception_in_the_chain() -> None:
    metadata = dict(METADATA)
    metadata["jwks_uri"] = f"https://[{DOCUMENT_MARKER}]/jwks.json"
    opener = FakeOpener(good_routes(metadata))
    try:
        discover(ISSUER, opener=opener)
    except DiscoveryError as exc:
        assert str(exc) == '"jwks_uri" is not a valid URL'
        _assert_no_url_anywhere(exc, DOCUMENT_MARKER, "jwks.json")
    else:
        pytest.skip("this Python's urlsplit accepts a bracketed host that is not an IP address")


def test_an_interrupt_while_the_slot_owner_is_made_takes_no_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    from rakomi.discovery import _Connections, _within_deadline

    slots = threading.BoundedSemaphore(2)
    monkeypatch.setattr(discovery_module, "_fetch_slots", slots)

    def interrupted() -> None:
        raise KeyboardInterrupt

    # Stands in for an interrupt landing while the slot's owner is made: before, that was after the acquire,
    # with nothing yet to give the slot back.
    monkeypatch.setattr(discovery_module, "_Slot", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _within_deadline(lambda: None, _Connections(), discovery_module._monotonic() + 5.0, 5.0)
    assert slots._value == 2  # type: ignore[attr-defined]


@pytest.mark.parametrize("code", [99, 1000, 10**5000], ids=["99", "1000", "5001-digits"])
@pytest.mark.parametrize("where", ["discovery", "jwks_uri"])
def test_an_http_error_code_outside_100_to_999_is_not_shown(where: str, code: int) -> None:
    routes = good_routes()
    targets = [AS_URL, OIDC_URL] if where == "discovery" else [METADATA["jwks_uri"]]
    for target in targets:
        routes[target] = urllib.error.HTTPError(target, code, SECRET_URL_TEXT, {}, None)  # type: ignore[arg-type]
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    assert type(info.value) is not ValueError
    assert str(info.value).endswith(": HTTPError")
    _assert_no_url_anywhere(info.value, "secret", "jwks.json")


@pytest.mark.parametrize("code", [99, 1000, 10**5000], ids=["99", "1000", "5001-digits"])
@pytest.mark.parametrize("where", ["discovery", "jwks_uri"])
def test_a_response_status_outside_100_to_999_is_refused_without_showing_it(where: str, code: int) -> None:
    routes = good_routes()
    targets = [AS_URL, OIDC_URL] if where == "discovery" else [METADATA["jwks_uri"]]
    for target in targets:
        routes[target] = (code, b"{}")
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    assert "answered an HTTP status that is not a number from 100 to 999" in str(info.value)
    _assert_no_url_anywhere(info.value, "secret")


def test_a_redirect_code_outside_100_to_999_is_not_shown() -> None:
    from rakomi.discovery import _Connections, _fetch_body, _Redirected

    class Redirecting(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            exc = _Redirected(301)
            exc.status = 10**5000
            raise exc

    with pytest.raises(DiscoveryError) as info:
        _fetch_body(AS_URL, "AS", Redirecting({}), discovery_module._monotonic() + 5.0, 5.0, _Connections())
    assert str(info.value) == "refused a redirect from AS (HTTP redirect)"
    assert info.value.__context__ is None


class _OpenerBaseException(BaseException):
    """Derives from BaseException only, as some libraries' cancellation exceptions do."""


@pytest.mark.parametrize("where", ["discovery", "jwks_uri"])
def test_a_base_exception_of_the_opener_is_wrapped_without_its_text_or_chain(where: str) -> None:
    routes = good_routes()
    targets = [AS_URL, OIDC_URL] if where == "discovery" else [METADATA["jwks_uri"]]
    for target in targets:
        routes[target] = _OpenerBaseException(f"{target} {SECRET_URL_TEXT}")
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=opener)
    assert str(info.value).endswith(": _OpenerBaseException")
    _assert_no_url_anywhere(info.value, "secret", "jwks.json")


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(3), GeneratorExit()], ids=lambda e: type(e).__name__)
def test_an_interrupt_or_exit_raised_by_the_opener_goes_on_unwrapped(exc: BaseException) -> None:
    routes = good_routes()
    routes[AS_URL] = exc
    opener = FakeOpener(routes)
    with pytest.raises(type(exc)):
        discover(ISSUER, opener=opener)
    assert requested(opener) == [AS_URL]


def _late(clock: FakeClock, route: object) -> FakeOpener:
    """An opener whose answer comes after the deadline: the clock moves 100 s, then ``route`` answers."""

    class Late(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            clock.now += 100.0
            return super().open(request, data, timeout)

    return Late({METADATA["jwks_uri"]: route})


def _redirected() -> Exception:
    from rakomi.discovery import _Redirected

    return _Redirected(302)


@pytest.mark.parametrize(
    "route",
    [
        (500, b"{}"),
        (404, b"{}"),
        (0, b"{}"),
        (200, b"{}", "https://elsewhere.example/"),
        urllib.error.HTTPError(METADATA["jwks_uri"], 503, "x", {}, None),  # type: ignore[arg-type]
        _redirected(),
    ],
    ids=["500", "404", "status-0", "other-url", "http-error", "redirect"],
)
def test_an_answer_after_the_deadline_is_the_timeout_error_whatever_its_status(clock: FakeClock, route: object) -> None:
    # _fetch_body is called directly: through discover() the waiting thread may see the deadline first.
    from rakomi.discovery import _Connections, _fetch_body

    with pytest.raises(DiscoveryError, match="timed out") as info:
        _fetch_body(METADATA["jwks_uri"], "jwks_uri", _late(clock, route), clock.now + 5.0, 5.0, _Connections())
    assert info.value.__context__ is None


@pytest.mark.parametrize("body", [b"[1]", b"not json"], ids=["array", "json"])
def test_an_unreadable_last_document_after_the_deadline_is_the_timeout_error(
    clock: FakeClock, monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    # The deadline passes after the body was read, while it is checked: the last URL then raises the
    # timeout, not its own failure.
    real_refusal = discovery_module._refusal

    def slow_refusal(text: str) -> Any:
        clock.now += 100.0
        return real_refusal(text)

    monkeypatch.setattr(discovery_module, "_refusal", slow_refusal)
    opener = FakeOpener({OIDC_URL: (200, body)})
    with pytest.raises(DiscoveryError, match="timed out") as info:
        discover(ISSUER, opener=opener, timeout=5.0)
    assert requested(opener) == [AS_URL, OIDC_URL]
    assert info.value.__context__ is None


@pytest.mark.parametrize("body", [b"[1]", b"not json"], ids=["array", "json"])
def test_an_unreadable_jwks_after_the_deadline_is_the_timeout_error(
    clock: FakeClock, monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    # The deadline passes after the JWKS body was read, while it is checked.
    real_refusal = discovery_module._refusal

    def slow_refusal(text: str) -> Any:
        if text == body.decode():
            clock.now += 100.0
        return real_refusal(text)

    monkeypatch.setattr(discovery_module, "_refusal", slow_refusal)
    routes = good_routes()
    routes[METADATA["jwks_uri"]] = (200, body)
    opener = FakeOpener(routes)
    with pytest.raises(DiscoveryError, match="timed out") as info:
        discover(ISSUER, opener=opener, timeout=5.0)
    assert requested(opener)[-1] == METADATA["jwks_uri"]
    assert info.value.__context__ is None


@pytest.mark.parametrize(
    "route",
    [(404, b"{}"), (503, b"{}"), (200, b"x" * (MAX_DOCUMENT_BYTES + 1)), RuntimeError("down")],
    ids=["404", "503", "oversize", "opener-error"],
)
def test_a_jwks_request_failing_after_the_deadline_is_the_timeout_error(clock: FakeClock, route: object) -> None:
    routes = good_routes()
    routes[METADATA["jwks_uri"]] = route

    class LateJwks(FakeOpener):
        def open(self, request, data=None, timeout=0):  # type: ignore[no-untyped-def]
            if request.full_url == METADATA["jwks_uri"]:
                clock.now += 100.0
            return super().open(request, data, timeout)

    with pytest.raises(DiscoveryError, match="timed out") as info:
        discover(ISSUER, opener=LateJwks(routes), timeout=5.0)
    assert info.value.__context__ is None


@pytest.mark.parametrize("field", ["jwks_uri", "token_endpoint", "revocation_endpoint", "userinfo_endpoint",
                                   "introspection_endpoint", "some_new_endpoint"])
@pytest.mark.parametrize("url", ["https://cdn.example/x", "https://issuer.example:8443/x", "https://issuer.example:0/x"])
def test_an_endpoint_this_package_talks_to_is_on_the_issuers_origin(field: str, url: str) -> None:
    opener = FakeOpener(good_routes(dict(METADATA, **{field: url})))
    with pytest.raises(DiscoveryError, match="origin") as info:
        discover(ISSUER, opener=opener)
    assert info.value.code == "discovery/invalid_document"
    assert [request.full_url for request, _ in opener.requests] == [AS_URL, OIDC_URL]


@pytest.mark.parametrize("field", ["authorization_endpoint", "end_session_endpoint"])
def test_a_browser_endpoint_may_be_on_another_origin(field: str) -> None:
    opener = FakeOpener(good_routes(dict(METADATA, **{field: "https://login.example/x"})))
    assert discover(ISSUER, opener=opener).metadata[field] == "https://login.example/x"


def test_the_default_port_and_the_host_case_name_the_same_origin() -> None:
    opener = FakeOpener(good_routes(dict(METADATA, token_endpoint="https://ISSUER.example:443/token")))
    assert discover(ISSUER, opener=opener).token_endpoint == "https://ISSUER.example:443/token"


@pytest.mark.parametrize(
    ("route", "code"),
    [
        ((200, dict(METADATA, issuer="https://other.example")), "discovery/issuer_mismatch"),
        ((200, {"issuer": ISSUER}), "discovery/invalid_document"),
        ((200, b"[]"), "discovery/invalid_document"),
        ((200, b" " * (MAX_DOCUMENT_BYTES + 1)), "discovery/too_large"),
        ((500, b""), "discovery/failed"),
        (TimeoutError(), "discovery/timeout"),
    ],
)
def test_refusals_have_their_code(route: Any, code: str) -> None:
    with pytest.raises(DiscoveryError) as info:
        discover(ISSUER, opener=FakeOpener({OIDC_URL: route}))
    assert info.value.code == code
