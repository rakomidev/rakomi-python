# SPDX-License-Identifier: MIT
"""The client of one Rakomi issuer: sign-in, token refresh, revocation, logout and access-token verification."""

from __future__ import annotations

import base64
import copy
import email.utils
import hashlib
import hmac
import io
import json
import logging
import math
import os
import secrets
import threading
import time
import urllib.parse
import urllib.request
import weakref
from dataclasses import dataclass
from datetime import timezone
from typing import Any, Callable, Generic, Iterable, Mapping, Optional, TypeVar, Union

from rakomi import _jwt, _redirect_uri
from rakomi import discovery as _discovery
from rakomi.discovery import DEFAULT_TIMEOUT, Discovery, discover
from rakomi.errors import (
    ConfigurationError,
    DiscoveryError,
    OAuthError,
    RakomiError,
    RefreshOutcomeUnknownError,
    StateMismatchError,
    TokenError,
)
from rakomi.transport import RequestNotSent, Response, Transport, _post, _post_opener

__all__ = ["AuthorizationRequest", "Client", "EndSessionRequest", "TokenSet", "VerifiedAccessToken"]

DEFAULT_SCOPE = "openid profile email"
PLATFORM_AUDIENCE = "https://api.rakomi.com"

_DEFAULT_CLOCK_TOLERANCE = 30
_MAX_CLOCK_TOLERANCE = 120
_DISCOVERY_TTL = 300
_JWKS_MAX_AGE = 3600
_JWKS_REFRESH_AGE = 300  # age at which a key set that is still usable is read again
_JWKS_REFRESH_INTERVAL = 30  # shortest time between two reads of the key set while the one kept is usable
_FAILURE_PAUSE = 5  # time a failed read answers every call that needs its document
_MAX_ACCESS_TOKEN_AGE = 3660
_CONNECT_TIMEOUT = 5.0
# The server hands a rotation whose answer was lost to an identical retry for 10 s: a refresh request ends within
# 6 s, and its one retry starts within 8 s.
_REFRESH_TIMEOUT = 6.0
_RETRY_DEADLINE = 8
_MAX_RETRY_AFTER = 120
# Requests of interrupted threads that may be answered in the background at the same time, in the whole process. One
# more is stopped, and tokens it was issued stay valid until they expire.
_MAX_ABANDONED_REQUESTS = 10

_AUTH_METHODS = ("client_secret_basic", "client_secret_post")
_EXTRA_PARAMETERS = frozenset({"prompt", "login_hint", "resource", "ui_locales", "max_age", "acr_values"})
_TRANSIENT_STATUSES = frozenset({408, 429, 503, 521, 522, 523})
_DEFINITIVE_REFRESH_ERRORS = frozenset({"invalid_grant", "invalid_client", "unauthorized_client", "access_denied"})
_ACCESS_TOKEN_TYPES = frozenset({"at+jwt", "application/at+jwt"})

# RFC 6749 section 5.2, RFC 7009, OpenID Connect Core 3.1.2.6, RFC 8707 and RFC 9449 error codes, kept as
# oauth/<error>; any other value becomes oauth/server_error with the value in ``error``.
_OAUTH_ERRORS = frozenset({
    "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type",
    "invalid_scope", "access_denied", "unsupported_response_type", "server_error", "temporarily_unavailable",
    "unsupported_token_type", "invalid_token", "insufficient_scope", "interaction_required", "login_required",
    "account_selection_required", "consent_required", "invalid_request_uri", "invalid_request_object",
    "request_not_supported", "request_uri_not_supported", "registration_not_supported", "invalid_target",
    "invalid_dpop_proof", "use_dpop_nonce",
})

_logger = logging.getLogger("rakomi")

_NOT_SENT = object()  # what sending a form came to when no byte of it left


@dataclass(frozen=True, repr=False)
class AuthorizationRequest:
    """Redirect the browser to ``url``; keep ``state``, ``nonce`` and ``code_verifier`` on the server side (the
    user's session) until the callback."""

    url: str
    state: str
    nonce: str
    code_verifier: str

    def __repr__(self) -> str:
        return f"AuthorizationRequest(url={self.url.partition('?')[0]!r})"


@dataclass(frozen=True, repr=False)
class EndSessionRequest:
    """Redirect the browser to ``url``; compare ``state`` with the one returned to ``post_logout_redirect_uri``."""

    url: str
    state: str

    def __repr__(self) -> str:
        return f"EndSessionRequest(url={self.url.partition('?')[0]!r})"  # the query may hold the ID token


@dataclass(frozen=True, repr=False)
class TokenSet:
    """The tokens of a code exchange or a refresh. ``id_token_claims`` holds the claims of the verified ID token when
    the answer had one. Its ``repr`` shows no token."""

    access_token: str
    token_type: str
    expires_in: Optional[int] = None
    refresh_token: Optional[str] = None
    id_token: Optional[str] = None
    scope: Optional[str] = None
    id_token_claims: Optional[Mapping[str, Any]] = None

    def __repr__(self) -> str:
        return (
            f"TokenSet(token_type={self.token_type!r}, expires_in={self.expires_in!r}, scope={self.scope!r}, "
            f"refresh_token={'[present]' if self.refresh_token else None})"
        )


@dataclass(frozen=True, repr=False)
class VerifiedAccessToken:
    """A verified access token.

    ``claims`` is its payload. ``client_id`` is the client it was issued to (``client_id``, RFC 9068 section 2.2, else
    ``azp``, OpenID Connect Core section 2). ``user_id`` is ``sub`` for a user token and ``None`` for a
    machine-to-machine token (``is_m2m``), whose ``sub`` names the client, not a user. ``is_anonymous`` is true for a
    guest, who has no ``email`` until the account is claimed.
    """

    claims: Mapping[str, Any]
    client_id: Optional[str]
    user_id: Optional[str]
    is_m2m: bool
    is_anonymous: bool

    def __repr__(self) -> str:
        return (
            f"VerifiedAccessToken(client_id={self.client_id!r}, user_id={self.user_id!r}, is_m2m={self.is_m2m!r}, "
            f"is_anonymous={self.is_anonymous!r})"
        )


class _Flight:
    """One refresh in progress, shared by the threads that ask to refresh the same token at the same time.

    ``wanted`` counts the calls that want its tokens, the one that sent it included. ``unsent``: that one was
    interrupted, and the request certainly never left."""

    def __init__(self) -> None:
        self.done = threading.Event()
        self.value: Optional[TokenSet] = None
        self.error: Optional[RakomiError] = None
        self.wanted = 1
        self.unsent = False
        self.started = False  # _send_refresh sees to its end


class _TokenCall:
    """The token request a call has out, so that an interrupt of the calling thread does not lose its tokens."""

    def __init__(self) -> None:
        self.request: Optional[_discovery._Request] = None
        self.retried = False
        self.unsent = False


@dataclass
class _KeySet:
    keys: list[Any]
    epoch: Optional[int]
    max_age: float
    uri: str
    parsed: dict[str, Optional[tuple[_jwt.PublicKey, str]]]


_T = TypeVar("_T")


class _Kept(Generic[_T]):
    """A document of the issuer and the last failure to read it, each with its time. Both are replaced whole, under
    the lock of the reader, and read without it."""

    def __init__(self) -> None:
        self.value: Optional[tuple[_T, float]] = None
        self.failure: Optional[tuple[RakomiError, float]] = None

    def raise_recent_failure(self) -> None:
        """Raises the failure of a read that ended less than 5 s ago."""
        failure = self.failure
        if failure is not None and _discovery._monotonic() < failure[1] + _FAILURE_PAUSE:
            raise copy.copy(failure[0])

    def last_read(self) -> Optional[float]:
        """When the document was last asked for, whether or not it could be read."""
        return max((kept[1] for kept in (self.value, self.failure) if kept is not None), default=None)


class Client:
    """A client of one Rakomi issuer: the authorization code flow with PKCE, the callback check, the code exchange,
    refresh with rotation, revocation, RP-initiated logout, and access-token verification for an API.

    Build one per issuer and OAuth client and share it: it is safe to use from many threads. Its calls block; from
    asyncio, run them with :func:`asyncio.to_thread`.

    - ``issuer``: required, no default. The exact ``iss`` of the environment: an https URL (plain http only for
      localhost, 127.0.0.1 or [::1]) without user information, query or fragment. Never normalised.
    - ``client_id``: needed by every operation but :meth:`discover` and :meth:`verify_access_token`.
    - ``client_secret``: for a confidential client; without one the client is public.
    - ``client_auth_method``: ``"client_secret_basic"`` (default with a secret) or ``"client_secret_post"``.
    - ``http``: a transport of your own, see :class:`rakomi.Transport`.
    - ``timeout``: seconds one request to the token or revocation endpoint, one discovery (the metadata and the key
      set together) or one later read of the key set may take in all. A refresh request takes at most 6 seconds
      whatever the value, so that its one retry still finds the rotation the server keeps for 10 seconds.
    - ``clock``: a callable returning the current time in seconds since the epoch (default :func:`time.time`).
    - ``clock_tolerance``: seconds of skew accepted on ``exp``, ``nbf`` and ``iat``, kept within 0 to 120.

    An interrupt of the calling thread (a signal handler that raises, for example the time limit of a task queue)
    releases :meth:`exchange_code` and :meth:`refresh_token` at once, and nothing is retried. A request that has begun
    to leave is answered in the background, within its time limit, and the tokens it brings are revoked, unless another
    thread waits for the same refresh. After an interrupted refresh the outcome is unknown: do not present that refresh
    token again; the user may have to sign in again. The process does not wait for such a request when it ends.
    """

    def __init__(
        self,
        issuer: str,
        *,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_auth_method: Optional[str] = None,
        http: Optional[Transport] = None,
        timeout: float = DEFAULT_TIMEOUT,
        clock: Callable[[], float] = time.time,
        clock_tolerance: float = _DEFAULT_CLOCK_TOLERANCE,
    ) -> None:
        _discovery._check_issuer(issuer)
        self._issuer = issuer
        self._client_id = None if client_id is None else _text(client_id, "client_id")
        self._client_secret = None if client_secret is None else _text(client_secret, "client_secret")
        self._auth_method = self._checked_auth_method(client_auth_method)
        self._timeout = _discovery._checked_timeout(timeout)
        self._http = http
        self._post_opener = _post_opener()
        self._clock = clock
        self._clock_tolerance = _tolerance(clock_tolerance)
        self._discovery_lock = threading.Lock()
        self._discovery: _Kept[Discovery] = _Kept()
        self._keys_lock = threading.Lock()  # taken before _discovery_lock, never after it
        self._keys: _Kept[_KeySet] = _Kept()
        self._flights_lock = threading.Lock()
        # By the token alone: it is good for one request, whatever scope that request asks for.
        self._flights: dict[str, _Flight] = {}
        _clients.add(self)

    def _after_fork(self) -> None:
        """In a forked process: the threads that held the locks, or a refresh in progress, exist in the parent only."""
        self._discovery_lock = threading.Lock()
        self._keys_lock = threading.Lock()
        self._flights_lock = threading.Lock()
        for flight in self._flights.values():
            # The parent has sent the token: presented a second time it would end the session, so its outcome stays
            # unknown here.
            flight.done = threading.Event()
            flight.done.set()

    def __repr__(self) -> str:
        return f"Client(issuer={self._issuer!r}, client_id={self._client_id!r}, auth={self._auth_method!r})"

    @property
    def issuer(self) -> str:
        return self._issuer

    @property
    def client_id(self) -> Optional[str]:
        return self._client_id

    # ── operations ──────────────────────────────────────────────────────────────────────────────────────────────

    def discover(self) -> Discovery:
        """The issuer's metadata (RFC 8414, else OpenID Connect discovery) and key set, kept for 300 seconds.

        Concurrent calls that miss share one discovery, and its failure when it fails; the issuer is asked again 5
        seconds later at the earliest. The result is the caller's own copy. Raises :class:`DiscoveryError`."""
        return copy.deepcopy(self._discover())

    def build_authorization_request(
        self, redirect_uri: str, *, scope: str = DEFAULT_SCOPE, extra: Optional[Mapping[str, Union[str, int]]] = None
    ) -> AuthorizationRequest:
        """A new authorization request: the URL to send the browser to, with PKCE S256 and a fresh state and nonce.

        The client keeps none of them: store ``state``, ``nonce`` and ``code_verifier`` on the server side. ``extra``
        may set ``prompt``, ``login_hint``, ``resource``, ``ui_locales``, ``max_age`` and ``acr_values`` only."""
        client_id = self._required_client_id()
        more = _extra_parameters(extra)
        _check_redirect_uri(redirect_uri, "redirect_uri")
        scope = _text(scope, "scope")
        code_verifier, state, nonce = _random_value(), _random_value(), _random_value()
        challenge = _jwt.b64url(hashlib.sha256(code_verifier.encode("ascii")).digest())
        url = _with_query(self._discover().authorization_endpoint, [
            ("response_type", "code"), ("client_id", client_id), ("redirect_uri", redirect_uri), ("scope", scope),
            ("state", state), ("nonce", nonce), ("code_challenge", challenge), ("code_challenge_method", "S256"),
            *more,
        ])
        return AuthorizationRequest(url=url, state=state, nonce=nonce, code_verifier=code_verifier)

    def validate_callback(self, query: Union[str, Mapping[str, Any]], *, expected_state: Optional[str]) -> str:
        """Checks the parameters sent to the redirect URI (a mapping, or the query string) and returns the code.

        ``state`` must equal ``expected_state`` (compared in constant time). ``iss`` must be present when the issuer
        advertises RFC 9207, and must equal the issuer exactly whenever it is present. An ``error`` parameter raises
        :class:`OAuthError` with its code. A ``code``, ``state`` or ``iss`` repeated in a query string is refused
        (RFC 6749, section 3.1)."""
        params = _callback_parameters(query)
        if not expected_state or not _same_secret(params.get("state"), expected_state):
            raise StateMismatchError("the state of the callback is not the one stored for this sign-in")
        iss = params.get("iss")
        if iss != self._issuer if iss is not None else (
            self._discover().authorization_response_iss_parameter_supported
        ):
            raise OAuthError("the callback does not name the configured issuer in iss", code="oauth/issuer_mismatch")
        if "error" in params:
            raise _oauth_error(
                "the authorization server answered with an error", params["error"], params.get("error_description")
            )
        code = params.get("code")
        if not isinstance(code, str) or not code:
            raise OAuthError("the callback carries no authorization code", code="oauth/invalid_request")
        return code

    def exchange_code(self, code: str, *, code_verifier: str, redirect_uri: str, nonce: str) -> TokenSet:
        """Exchanges an authorization code and verifies the ID token of the answer with the nonce you stored.

        A missing ``nonce`` is refused before any request (``config/missing_nonce``)."""
        self._required_client_id()
        if not isinstance(nonce, str) or not nonce:
            raise ConfigurationError(
                "exchange_code needs the nonce stored for this sign-in", code="config/missing_nonce"
            )
        form = {
            "grant_type": "authorization_code",
            "code": _text(code, "code"),
            "redirect_uri": _text(redirect_uri, "redirect_uri"),
            "code_verifier": _text(code_verifier, "code_verifier"),
        }
        call = _TokenCall()
        try:
            response = self._post_form(self._discover().token_endpoint, form, self._timeout, call)
            if response is None:
                raise _network_error()
            return self._token_answer(response, nonce=nonce, refresh=False)
        except RakomiError:
            raise
        except BaseException:  # interrupted
            self._hand_over(call, lambda answer: self._end_tokens(answer(), refresh=False))
            raise

    def refresh_token(self, refresh_token: str, *, scope: Optional[str] = None) -> TokenSet:
        """Refreshes tokens. Rakomi rotates the refresh token on every use: store the new refresh token BEFORE you
        use the new access token.

        Concurrent calls of one client with the same token share one request, also when their scopes differ: the first
        one's scope is asked for. When the answer is lost (none arrived, or a 5xx other than 503 and 521 to 523) within
        8 seconds, the request is sent once more at once; when that does not settle it,
        :class:`RefreshOutcomeUnknownError`: end the session and never present that refresh token again. The same holds
        when the calling thread is interrupted during the call. A request that was never sent (the issuer's name not
        found, no connection) is :class:`OAuthError` ``oauth/network_error``: the refresh token is still good, try
        again later. So it is after a :class:`DiscoveryError`: nothing was sent."""
        self._required_client_id()
        _text(refresh_token, "refresh_token")
        if scope is not None:
            _text(scope, "scope")
        # The flight exists before it is entered, and is entered inside the try: an interrupt in between leaves no entry
        # that nobody lands.
        own = flight = _Flight()
        counted = returned = False
        try:
            with self._flights_lock:
                flight = self._flights.setdefault(refresh_token, own)
                if flight is not own:
                    flight.wanted += 1
                # Only now: a call that is not counted must never take away the count of another one.
                counted = True
            tokens = (
                self._send_refresh(refresh_token, scope, own)
                if flight is own
                else self._wait_for(refresh_token, flight)
            )
            returned = True
            return tokens
        finally:
            if not returned:
                if flight is own and not own.started:
                    own.unsent = True
                    self._land(refresh_token, own)
                if counted:
                    self._leave(flight)

    def _send_refresh(self, refresh_token: str, scope: Optional[str], flight: _Flight) -> TokenSet:
        call = _TokenCall()
        handed_over = False
        try:
            flight.started = True
            flight.value = self._refresh_once(refresh_token, scope, call)
            return flight.value
        except RakomiError as exc:
            flight.error = exc
            raise
        except BaseException:
            # An interrupt says nothing about the refresh token: the threads that wait get the outcome of the request,
            # or an unknown one.
            handed_over = self._hand_over(
                call, lambda answer: self._finish_refresh(refresh_token, flight, answer, call.retried)
            )
            flight.unsent = call.unsent
            raise
        finally:
            if not handed_over:
                self._land(refresh_token, flight)

    def _wait_for(self, refresh_token: str, flight: _Flight) -> TokenSet:
        if not flight.done.wait(self._refresh_limit()):
            # Whoever sent it is gone. The next call must not wait for it too.
            with self._flights_lock:
                gone = not flight.done.is_set()
                if gone and self._flights.get(refresh_token) is flight:
                    del self._flights[refresh_token]
            if gone:
                raise _outcome_unknown()
        if flight.error is not None:
            raise copy.copy(flight.error)
        if flight.value is None:  # the thread that sent the request was interrupted
            raise _not_sent() if flight.unsent else _outcome_unknown()
        return flight.value

    def _refresh_limit(self) -> float:
        """Seconds within which a refresh ends, whatever happens: the discovery of another thread, its own, the key set
        another thread reads, its own read of it, and the request with its retry; and some for the work in between, so
        that a refresh still on its way is not given up."""
        return 4 * self._timeout + 2 * min(self._timeout, _REFRESH_TIMEOUT) + 5

    def _leave(self, flight: _Flight) -> None:
        """A call ends without the tokens of the flight. When they have landed and no other call wants them, they are
        revoked; before that, whoever lands them sees that nobody does."""
        with self._flights_lock:
            flight.wanted -= 1
            last = flight.done.is_set() and flight.wanted == 0
        value = flight.value
        if last and value is not None and value.refresh_token is not None:
            successor = value.refresh_token
            _finish_later(lambda: self._revoke_dropped(successor, "refresh_token", 2))

    def _land(self, refresh_token: str, flight: _Flight) -> int:
        """Ends a refresh. Returns how many calls want its outcome."""
        with self._flights_lock:
            flight.done.set()
            if self._flights.get(refresh_token) is flight:
                del self._flights[refresh_token]
            return flight.wanted

    def revoke_token(self, token: str, *, token_type_hint: Optional[str] = "refresh_token") -> None:
        """Revokes a token (RFC 7009). A 200 is success, for an unknown token too."""
        self._required_client_id()
        form = {"token": _text(token, "token")}
        if token_type_hint is not None:
            form["token_type_hint"] = _text(token_type_hint, "token_type_hint")
        endpoint = self._discover().revocation_endpoint
        if endpoint is None:
            raise ConfigurationError(
                "the issuer publishes no revocation_endpoint", code="config/unsupported_operation"
            )
        response = self._post_form(endpoint, form, self._timeout)
        if response is None:
            raise _network_error()
        if not 200 <= response.status <= 299:
            raise self._endpoint_error(response, "revocation_endpoint")

    def build_end_session_url(
        self,
        *,
        id_token_hint: Optional[str] = None,
        post_logout_redirect_uri: Optional[str] = None,
        state: Optional[str] = None,
        ui_locales: Optional[str] = None,
    ) -> EndSessionRequest:
        """The logout URL to send the browser to (OpenID Connect RP-Initiated Logout 1.0). The URL itself is not
        requested. ``state`` is a fresh random value unless given."""
        params = [("client_id", self._required_client_id())]
        if id_token_hint is not None:
            params.append(("id_token_hint", _text(id_token_hint, "id_token_hint")))
        if post_logout_redirect_uri is not None:
            _check_redirect_uri(post_logout_redirect_uri, "post_logout_redirect_uri")
            params.append(("post_logout_redirect_uri", post_logout_redirect_uri))
        if ui_locales is not None:
            params.append(("ui_locales", _text(ui_locales, "ui_locales")))
        state = _random_value() if state is None else _text(state, "state")
        params.append(("state", state))
        endpoint = self._discover().end_session_endpoint
        if endpoint is None:
            raise ConfigurationError(
                "the issuer publishes no end_session_endpoint", code="config/unsupported_operation"
            )
        return EndSessionRequest(url=_with_query(endpoint, params), state=state)

    def verify_access_token(
        self,
        token: str,
        *,
        audience: Optional[str] = None,
        required_tenant_id: Optional[str] = None,
        required_client_id: Optional[str] = None,
    ) -> VerifiedAccessToken:
        """Verifies an access token for your API.

        With ``audience``, ``aud`` must equal it exactly (the resource your API is registered as). Without it, ``aud``
        must be the Rakomi platform audience and ``required_tenant_id`` is mandatory. ``required_client_id`` pins the
        client the token was issued to.

        The key set is read again every 5 minutes; while the issuer cannot be reached, the keys kept are used until
        their ``max-age`` (at most 1 hour) has passed. Raises :class:`TokenError`, :class:`DiscoveryError` or
        :class:`ConfigurationError`."""
        if audience is None and required_tenant_id is None:
            raise ConfigurationError("without an audience, required_tenant_id is mandatory", code="config/missing_pin")
        for name, pin in (("audience", audience), ("required_tenant_id", required_tenant_id),
                          ("required_client_id", required_client_id)):
            if pin is not None:
                _text(pin, name)

        claims, epoch = self._verified_claims(token, access_token=True)
        # iss and aud first: a token without one has a wrong issuer or audience.
        self._check_issuer(claims)
        aud = claims.get("aud")
        if not isinstance(aud, str) or aud != (PLATFORM_AUDIENCE if audience is None else audience):
            raise TokenError("the token is not for this audience", code="token/invalid_audience")
        client_id = _token_client_id(claims)
        is_m2m, is_anonymous = claims.get("m2m") is True, claims.get("is_anonymous") is True
        if is_m2m and client_id is None:
            raise TokenError("a machine-to-machine token names no client", code="token/missing_claims")
        required = ["sub", "tenant_id", "jti"]
        if not is_m2m:
            required.append("sid")
            # A guest token has no email until the account is claimed.
            if not is_anonymous:
                required.append("email")
        _require_strings(claims, required)
        iat = self._check_times(claims)
        now = self._clock()
        if iat < now - _MAX_ACCESS_TOKEN_AGE - self._clock_tolerance:
            raise TokenError("the token was issued too long ago", code="token/expired")
        environment = claims.get("rkm_env")
        if not isinstance(environment, str) or not environment:
            raise TokenError("the token names no environment", code="auth/environment_mismatch")
        if epoch is not None and epoch <= now and iat < epoch:
            raise TokenError("the token was issued before the issuer's revocation epoch", code="token/revoked")
        confirmation = claims.get("cnf")
        if isinstance(confirmation, dict) and "jkt" in confirmation:
            raise TokenError("DPoP-bound tokens are not verified by this method", code="token/invalid_dpop_proof")
        if required_tenant_id is not None and claims["tenant_id"] != required_tenant_id:
            raise TokenError("the token is for another tenant", code="token/tenant_mismatch")
        if required_client_id is not None and client_id != required_client_id:
            raise TokenError("the token was issued to another client", code="token/client_mismatch")
        return VerifiedAccessToken(
            claims=claims,
            client_id=client_id,
            user_id=None if is_m2m else claims["sub"],
            is_m2m=is_m2m,
            is_anonymous=is_anonymous,
        )

    # ── configuration ───────────────────────────────────────────────────────────────────────────────────────────

    def _checked_auth_method(self, value: Optional[str]) -> str:
        if value is None:
            return "none" if self._client_secret is None else "client_secret_basic"
        if value not in _AUTH_METHODS:
            raise ConfigurationError("client_auth_method must be client_secret_basic or client_secret_post")
        if self._client_secret is None:
            raise ConfigurationError(f"{value} needs a client_secret")
        return value

    def _required_client_id(self) -> str:
        if self._client_id is None:
            raise ConfigurationError("this operation needs a client_id", code="config/missing_client_id")
        return self._client_id

    # ── discovery and keys ──────────────────────────────────────────────────────────────────────────────────────

    def _discover(self) -> Discovery:
        return self._discovered()[0]

    def _discovered(self) -> tuple[Discovery, float]:
        """The discovery kept, or a new one, and when it was read. One thread asks the issuer; the ones that waited
        for it get what it got, its failure included."""

        def kept() -> Optional[tuple[Discovery, float]]:
            found = self._discovery.value
            return found if found is not None and _discovery._monotonic() < found[1] + _DISCOVERY_TTL else None

        found = kept()
        if found is not None:
            return found
        with self._discovery_lock:
            found = kept()
            if found is not None:
                return found
            self._discovery.raise_recent_failure()
            try:
                result = discover(self._issuer, timeout=self._timeout, opener=self._opener())
            except DiscoveryError as exc:
                self._discovery.failure = (exc, _discovery._monotonic())
                raise
            self._discovery.value = found = (result, _discovery._monotonic())
            self._discovery.failure = None
            return found

    def _opener(self) -> Optional[_discovery.Opener]:
        return None if self._http is None else _TransportOpener(self._http)

    def _key_for(self, kid: str) -> tuple[_jwt.PublicKey, str, Optional[int]]:
        """The usable key with this kid, its alg and the key set's revocation epoch. For an unknown kid the key set is
        read again, at most once per 30 s; while the last read is a failed one, the kid may be a new key's, and that
        failure is raised."""
        keys = self._key_set()
        found = _find_key(keys, kid)
        if found is None:
            if not self._keys_read_lately():
                with self._keys_lock:
                    if not self._keys_read_lately():
                        self._read_keys(keys.uri)
            keys = self._usable_keys() or keys  # another thread may have read a newer set meanwhile
            found = _find_key(keys, kid)
        if found is None:
            failure = self._keys.failure
            if failure is not None:
                raise copy.copy(failure[0])
            raise TokenError("the issuer publishes no usable key with the token's kid", code="jwks/no_matching_key")
        return found[0], found[1], keys.epoch

    def _usable_keys(self) -> Optional[_KeySet]:
        """The key set kept while its max-age has not passed."""
        found = self._keys.value
        return found[0] if found is not None and _discovery._monotonic() < found[1] + found[0].max_age else None

    def _keys_read_lately(self) -> bool:
        last = self._keys.last_read()
        return last is not None and _discovery._monotonic() < last + _JWKS_REFRESH_INTERVAL

    def _key_set(self) -> _KeySet:
        found = self._keys.value
        keys = self._usable_keys()
        if keys is not None and found is not None:
            # One thread at a time reads old keys again; the others, and this one when it fails, use the keys kept.
            if _discovery._monotonic() >= found[1] + _JWKS_REFRESH_AGE and self._keys_lock.acquire(blocking=False):
                try:
                    if not self._keys_read_lately():
                        return self._read_keys(keys.uri)
                except TokenError as exc:
                    _warn("%s; the keys kept are used until their max-age has passed", exc)
                finally:
                    self._keys_lock.release()
            return keys
        with self._keys_lock:
            keys = self._usable_keys()
            if keys is not None:
                return keys
            self._keys.raise_recent_failure()
            result, at = self._discovered()
            last = self._keys.last_read()
            if last is None or last < at:
                keys = _key_set(result.jwks, result.jwks_max_age, result.jwks_uri)
                self._keys.value, self._keys.failure = (keys, at), None
                if _discovery._monotonic() < at + keys.max_age:
                    return keys
            return self._read_keys(result.jwks_uri)

    def _read_keys(self, jwks_uri: str) -> _KeySet:
        """Reads the key set. The caller holds ``_keys_lock``."""
        opener = self._opener() or _discovery._default_opener()
        try:
            jwks, max_age = _discovery._fetch_jwks(
                jwks_uri, opener, _discovery._monotonic() + self._timeout, self._timeout
            )
        except DiscoveryError as exc:
            code = exc.code
        else:
            keys = _key_set(jwks, max_age, jwks_uri)
            self._keys.value, self._keys.failure = (keys, _discovery._monotonic()), None
            return keys
        error = TokenError(f"the issuer's key set could not be read ({code})", code="jwks/fetch_failed")
        self._keys.failure = (error, _discovery._monotonic())
        raise error

    # ── verification ────────────────────────────────────────────────────────────────────────────────────────────

    def _verified_claims(self, token: object, *, access_token: bool) -> tuple[dict[str, Any], Optional[int]]:
        """The payload of a token whose signature verifies with a key of the issuer, and the revocation epoch."""
        decoded = _jwt.decode(token)
        header = decoded.header
        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in _jwt.ALGORITHMS:
            raise TokenError("alg must be RS256, PS256 or ES256", code="token/invalid_algorithm")
        if "crit" in header:
            # RFC 7515, section 4.1.11: a critical extension this package does not know must be refused.
            raise _jwt.malformed("the token has a critical header extension (crit)")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise _jwt.malformed("the token names no kid")
        typ = header.get("typ")
        if access_token and not (isinstance(typ, str) and typ.lower() in _ACCESS_TOKEN_TYPES):
            raise TokenError("typ must be at+jwt", code="token/invalid_type")
        key, key_alg, epoch = self._key_for(kid)
        if key_alg != alg:
            raise TokenError("alg differs from the algorithm of the key", code="token/invalid_algorithm")
        if not _jwt.verifies(key_alg, key, decoded.signing_input, decoded.signature):
            raise TokenError("the signature does not verify", code="token/invalid_signature")
        return decoded.payload, epoch

    def _verify_id_token(self, id_token: str, nonce: Optional[str]) -> dict[str, Any]:
        claims, _ = self._verified_claims(id_token, access_token=False)
        self._check_issuer(claims)
        aud = claims.get("aud")
        if isinstance(aud, list):
            for_this_client = self._client_id in aud and claims.get("azp") == self._client_id
        else:
            for_this_client = aud == self._client_id
        if not for_this_client:
            raise TokenError("the ID token is not for this client", code="token/invalid_audience")
        _require_strings(claims, ["sub"])
        self._check_times(claims)
        if nonce is not None and not _same_secret(claims.get("nonce"), nonce):
            raise TokenError(
                "the ID token's nonce is not the one stored for this sign-in", code="token/invalid_nonce"
            )
        return claims

    def _check_issuer(self, claims: Mapping[str, Any]) -> None:
        if claims.get("iss") != self._issuer:
            raise TokenError("the token's iss is not the configured issuer", code="token/invalid_issuer")

    def _check_times(self, claims: Mapping[str, Any]) -> float:
        """Checks exp, nbf and iat; returns iat."""
        missing = [name for name in ("exp", "iat") if claims.get(name) is None]
        if missing:
            raise _missing_claims(missing)
        exp, iat = _numeric_date(claims, "exp"), _numeric_date(claims, "iat")
        # The claims stand alone in each comparison: arithmetic on an integer a float cannot hold would raise.
        now = self._clock()
        if exp < now - self._clock_tolerance:
            raise TokenError("the token has expired", code="token/expired")
        latest = now + self._clock_tolerance
        if iat > latest or (claims.get("nbf") is not None and _numeric_date(claims, "nbf") > latest):
            raise TokenError("the token is not valid yet", code="token/not_yet_valid")
        return iat

    # ── token and revocation endpoints ──────────────────────────────────────────────────────────────────────────

    def _post_form(
        self, url: str, form: Mapping[str, str], timeout: float, call: Optional[_TokenCall] = None
    ) -> Optional[Response]:
        """POSTs a form with the client's authentication (RFC 6749, section 2.3). ``None``: no answer arrived.

        With ``call``, an interrupt leaves the request running for :meth:`_hand_over`; without, it cuts it short.

        Raises ``oauth/network_error`` when the request was certainly not sent."""
        fields = dict(form)
        headers = {"content-type": "application/x-www-form-urlencoded", "accept": "application/json"}
        client_id = self._required_client_id()
        if self._client_secret is None:
            fields["client_id"] = client_id
        elif self._auth_method == "client_secret_post":
            fields.update(client_id=client_id, client_secret=self._client_secret)
        else:
            pair = f"{urllib.parse.quote_plus(client_id)}:{urllib.parse.quote_plus(self._client_secret)}"
            headers["authorization"] = "Basic " + base64.b64encode(pair.encode("ascii")).decode("ascii")
        body = urllib.parse.urlencode(fields)
        connections = _discovery._Connections(connect_timeout=_CONNECT_TIMEOUT)
        custom = self._http

        def send() -> object:
            try:
                if custom is not None:
                    return custom("POST", url, headers, body)
                return _post(self._post_opener, connections, timeout, url, headers, body)
            except (KeyboardInterrupt, SystemExit, GeneratorExit):
                raise
            except RequestNotSent:
                return _NOT_SENT
            except BaseException:  # whatever else a transport raises: no answer arrived
                return None if custom is not None or connections.started else _NOT_SENT

        response: Any = None
        deadline = _discovery._monotonic() + timeout
        request = None
        if call is not None:
            request = call.request = _discovery._Request(connections, deadline, custom is not None)
        try:
            response = _discovery._within_deadline(send, connections, deadline, timeout, request)
        except _discovery._Overloaded:  # too many requests are still running
            response = _NOT_SENT
        except _discovery._TimedOut:
            # The connections are closed by now, so one that was not ready never carries the request.
            if custom is None and not connections.started:
                response = _NOT_SENT
        if response is _NOT_SENT:
            raise _not_sent()
        return _answer_of(response)

    def _hand_over(self, call: _TokenCall, finish: Callable[[Callable[[], Optional[Response]]], None]) -> bool:
        """Leaves the request of an interrupted call to the background, where ``finish`` gets a callable that waits for
        its answer. False when it has not begun to leave, or cannot be finished: it is then stopped."""
        request = call.request
        if request is None or not request.take():
            call.unsent = not call.retried
            return False
        if _finish_later(lambda: finish(lambda: _answer_of(request.result()))):
            return True
        request.connections.abort()
        _warn(
            "a token request of an interrupted thread was stopped; tokens it was issued stay valid until they expire"
        )
        return False

    def _finish_refresh(
        self, refresh_token: str, flight: _Flight, answer: Callable[[], Optional[Response]], retried: bool
    ) -> None:
        """Lands the refresh of an interrupted thread: the threads that wait get its outcome. When none does, its
        tokens are revoked. It is never sent again."""
        response = None
        try:
            response = answer()
            if response is not None and (_is_settled(response) if retried else not _is_lost(response)):
                flight.value = self._token_answer(response, nonce=None, refresh=True)
        except RakomiError as exc:
            flight.error = exc
        finally:
            wanted = self._land(refresh_token, flight)
            # After a RakomiError nothing is left to revoke: see _token_answer. Any other exception, one of the app's
            # clock for example, leaves no value.
            if flight.error is None and (flight.value is None or wanted == 0):
                self._end_tokens(response, refresh=True)

    def _refresh_once(self, refresh_token: str, scope: Optional[str], call: _TokenCall) -> TokenSet:
        form = {"grant_type": "refresh_token", "refresh_token": refresh_token}
        if scope is not None:
            form["scope"] = scope
        timeout = min(self._timeout, _REFRESH_TIMEOUT)
        endpoint = self._discover().token_endpoint
        started = (_discovery._monotonic(), self._clock())
        # Raises when it was not sent: the token is still good.
        response = self._post_form(endpoint, form, timeout, call)
        if _is_lost(response):
            if self._elapsed_since(started) > _RETRY_DEADLINE:
                raise _outcome_unknown()
            call.retried = True
            try:
                response = self._post_form(endpoint, form, timeout, call)
            except OAuthError:  # not sent, but the first one may have rotated the token
                response = None
            if response is None or not _is_settled(response):
                raise _outcome_unknown()
        assert response is not None
        return self._token_answer(response, nonce=None, refresh=True)

    def _elapsed_since(self, started: tuple[float, float]) -> float:
        """Seconds since ``started``: the larger of the monotonic clock's and ``clock``'s answer. The first can stop while
        the machine sleeps, the second can be set back; either alone could allow a retry the server treats as reuse."""
        return max(_discovery._monotonic() - started[0], self._clock() - started[1])

    def _token_answer(self, response: Response, *, nonce: Optional[str], refresh: bool) -> TokenSet:
        if not 200 <= response.status <= 299:
            raise self._endpoint_error(response, "token_endpoint")
        body = _json_body(response)
        successor = _non_empty(body.get("refresh_token"))
        claims: Optional[dict[str, Any]] = None
        try:
            reason = _unusable_reason(body, refresh)
            if reason is not None:
                raise OAuthError(f"the token answer {reason}", code="oauth/invalid_token_response")
            if body.get("id_token") is not None:
                claims = self._verify_new_id_token(body["id_token"], nonce)
        except RakomiError:
            # The session the dropped answer started must not outlive the error. After any other exception, an
            # interrupt above all, _hand_over sees to it.
            self._end_tokens(response, refresh=refresh, tries=1)
            raise
        return TokenSet(
            access_token=body["access_token"],
            token_type=body["token_type"],
            expires_in=body.get("expires_in"),
            refresh_token=successor,
            id_token=body.get("id_token"),
            scope=_non_empty(body.get("scope")),
            id_token_claims=claims,
        )

    def _verify_new_id_token(self, id_token: str, nonce: Optional[str]) -> dict[str, Any]:
        """Verifies the ID token of a token answer. A :class:`DiscoveryError` would say that nothing was sent, so keys
        that cannot be read are a :class:`TokenError` here."""
        try:
            return self._verify_id_token(id_token, nonce)
        except DiscoveryError as exc:
            code = exc.code
        raise TokenError(f"the issuer's key set could not be read ({code})", code="jwks/fetch_failed")

    def _end_tokens(self, response: Optional[Response], *, refresh: bool, tries: int = 2) -> None:
        """Revokes the tokens of an answer that end the session it started: the refresh token and, on a code exchange,
        the access token."""
        if response is None or not 200 <= response.status <= 299:
            return
        body = _json_body(response)
        for kind in ("refresh_token",) if refresh else ("refresh_token", "access_token"):
            token = _non_empty(body.get(kind))
            if token is not None:
                self._revoke_dropped(token, kind, tries)

    def _revoke_dropped(self, token: str, token_type_hint: str, tries: int) -> None:
        """Revokes a token of a dropped answer, asking at most ``tries`` times. A failure is logged without the token
        (only the error code, or the class of an unexpected error) and changes nothing."""
        reason = ""
        for _ in range(tries):
            try:
                self.revoke_token(token, token_type_hint=token_type_hint)
            except Exception as exc:
                reason = exc.code if isinstance(exc, RakomiError) else type(exc).__name__
            else:
                return
        _warn("the %s of a dropped token answer was not revoked (%s)", token_type_hint, reason)

    def _endpoint_error(self, response: Response, endpoint: str) -> OAuthError:
        body = _json_body(response)
        status = response.status
        request_id = _non_empty(_header(response, "x-request-id")) or _non_empty(body.get("request_id"))
        error, description = body.get("error"), body.get("error_description")
        if status in _TRANSIENT_STATUSES:
            return OAuthError(
                f"the {endpoint} is temporarily unavailable (HTTP {status})",
                code="oauth/temporarily_unavailable",
                status=status,
                error=_non_empty(error),
                error_description=description if isinstance(description, str) else None,
                request_id=request_id,
                retry_after_seconds=_retry_after(_header(response, "retry-after"), self._clock()),
            )
        if error is None and status == 401:
            error = "invalid_client"
        return _oauth_error(
            f"the {endpoint} answered HTTP {status}", error, description, status=status, request_id=request_id
        )


class _TransportOpener:
    """The opener discovery takes, over a :class:`Transport`."""

    def __init__(self, transport: Transport) -> None:
        self._transport = transport

    def open(self, request: urllib.request.Request, data: None = None, timeout: float = 0) -> Any:
        return _OpenedResponse(
            request.full_url, self._transport("GET", request.full_url, {"accept": "application/json"}, None)
        )


class _OpenedResponse(io.BytesIO):
    def __init__(self, url: str, response: Response) -> None:
        body = response.body
        super().__init__(body.encode("utf-8") if isinstance(body, str) else body)
        self.status = response.status
        self.headers = {"Cache-Control": _header(response, "cache-control")}
        self._url = url

    def geturl(self) -> str:
        return self._url


# ── requests of interrupted threads, and forked processes ───────────────────────────────────────────────────────────

_clients: weakref.WeakSet[Client] = weakref.WeakSet()
_abandoned: list[threading.Thread] = []
_abandoned_lock = threading.Lock()


def _finish_later(work: Callable[[], None]) -> bool:
    """Runs ``work`` in a thread that does not keep the process from ending. False, and nothing run, when
    ``_MAX_ABANDONED_REQUESTS`` run already or no thread can be started."""

    def quietly() -> None:
        try:
            work()
        except BaseException:  # a transport may raise anything, and nobody is left to tell
            pass

    with _abandoned_lock:
        _abandoned[:] = [thread for thread in _abandoned if thread.is_alive()]
        if len(_abandoned) >= _MAX_ABANDONED_REQUESTS:
            return False
        thread = threading.Thread(target=quietly, name="rakomi-abandoned", daemon=True)
        _abandoned.append(thread)
        try:
            thread.start()
        except RuntimeError:
            return False
    return True


def _after_fork() -> None:
    global _abandoned_lock
    _abandoned_lock = threading.Lock()
    _abandoned.clear()
    for client in list(_clients):
        client._after_fork()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


# ── helpers ─────────────────────────────────────────────────────────────────────────────────────────────────────


def _answer_of(value: Any) -> Optional[Response]:
    """What a transport returned, when it is an answer."""
    return value if type(getattr(value, "status", None)) is int else None


def _warn(message: str, *details: object) -> None:
    try:
        _logger.warning(message, *details)
    except Exception:  # a handler of the caller's; what this package was doing goes on
        pass


def _text(value: object, name: str) -> str:
    """``value`` when it is a string that can be sent: not blank, and encodable as UTF-8. The error never quotes it."""
    if isinstance(value, str) and value.strip():
        try:
            value.encode("utf-8")
            return value
        except UnicodeEncodeError:  # its text would quote the value
            pass
    raise ConfigurationError(f"{name} must be a non-empty string")


def _tolerance(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return _DEFAULT_CLOCK_TOLERANCE
    return min(max(value, 0), _MAX_CLOCK_TOLERANCE)


def _extra_parameters(extra: Optional[Mapping[str, Union[str, int]]]) -> list[tuple[str, str]]:
    params = []
    for name, value in (extra or {}).items():
        if name not in _EXTRA_PARAMETERS:
            raise ConfigurationError(f"extra may only set {', '.join(sorted(_EXTRA_PARAMETERS))}")
        params.append((name, str(value) if type(value) is int else _text(value, f"extra {name}")))
    return params


def _check_redirect_uri(uri: object, name: str) -> None:
    reason = _redirect_uri.shape_error(uri)
    if reason is not None:
        raise OAuthError(f"{name} {reason}", code="oauth/invalid_request")


def _callback_parameters(query: Union[str, Mapping[str, Any]]) -> dict[str, Any]:
    if isinstance(query, Mapping):
        return dict(query.items())
    if not isinstance(query, str):
        raise ConfigurationError("query must be a mapping or a query string")
    params: dict[str, Any] = {}
    for name, value in urllib.parse.parse_qsl(query.removeprefix("?"), keep_blank_values=True):
        if name in params and name in ("code", "state", "iss"):
            raise OAuthError(f"the callback repeats {name}", code="oauth/invalid_request")
        params.setdefault(name, value)
    return params


def _same_secret(value: object, expected: str) -> bool:
    """Constant-time comparison; False unless both are strings."""
    if not isinstance(value, str) or not isinstance(expected, str):
        return False
    return hmac.compare_digest(value.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass"))


def _random_value() -> str:
    return secrets.token_urlsafe(32)


def _with_query(url: str, params: Iterable[tuple[str, str]]) -> str:
    """The URL with its own query kept and ``params`` appended."""
    parts = urllib.parse.urlsplit(url)
    query = "&".join(filter(None, (parts.query, urllib.parse.urlencode(list(params)))))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def _key_set(jwks: Mapping[str, Any], max_age: Optional[int], uri: str) -> _KeySet:
    epoch = jwks.get("revocation_epoch")
    return _KeySet(
        keys=jwks["keys"],
        epoch=epoch if type(epoch) is int and epoch > 0 else None,
        max_age=_JWKS_MAX_AGE if max_age is None else min(max_age, _JWKS_MAX_AGE),
        uri=uri,
        parsed={},
    )


def _find_key(keys: _KeySet, kid: str) -> Optional[tuple[_jwt.PublicKey, str]]:
    if kid in keys.parsed:
        return keys.parsed[kid]
    jwk = next((key for key in keys.keys if key.get("kid") == kid), None)
    if jwk is None:
        return None  # not remembered: the kid is the token's, so remembering it would let tokens fill the memory
    key = _jwt.signing_key(jwk)
    found = keys.parsed[kid] = None if key is None else (key, jwk["alg"])
    return found


def _token_client_id(claims: Mapping[str, Any]) -> Optional[str]:
    """The client the token was issued to: ``client_id``, else ``azp``; ``None`` when it names none. A claim that is
    there (even null) must be a non-empty string, and two different ones conflict."""
    values = [claims[name] for name in ("client_id", "azp") if name in claims]
    if not all(isinstance(value, str) and value for value in values):
        raise TokenError("client_id and azp, when present, must be non-empty strings", code="token/missing_claims")
    if len(set(values)) > 1:
        raise TokenError("client_id and azp name different clients", code="token/client_id_conflict")
    return values[0] if values else None


def _missing_claims(names: Iterable[str]) -> TokenError:
    return TokenError(f"the token lacks a usable {', '.join(names)}", code="token/missing_claims")


def _require_strings(claims: Mapping[str, Any], names: Iterable[str]) -> None:
    missing = [name for name in names if _non_empty(claims.get(name)) is None]
    if missing:
        raise _missing_claims(missing)


def _numeric_date(claims: Mapping[str, Any], name: str) -> float:
    value = claims[name]
    if type(value) is int or (type(value) is float and math.isfinite(value)):
        return value
    raise _jwt.malformed(f"{name} must be a number")


def _non_empty(value: object) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _header(response: Response, name: str) -> Optional[str]:
    headers = getattr(response, "headers", None) or {}
    return next((value for key, value in headers.items() if str(key).lower() == name), None)


def _json_body(response: Response) -> dict[str, Any]:
    body = response.body
    try:
        value = json.loads(body if isinstance(body, str) else body.decode("utf-8"))
    except (ValueError, RecursionError, AttributeError):
        return {}
    return value if isinstance(value, dict) else {}


def _is_lost(response: Optional[Response]) -> bool:
    """No answer, or a 5xx after which the server may have rotated the token."""
    if response is None:
        return True
    return 500 <= response.status <= 599 and response.status not in _TRANSIENT_STATUSES


def _is_settled(response: Response) -> bool:
    """A success, or a rejection that ends the session."""
    if 200 <= response.status <= 299:
        return True
    if response.status >= 500 or response.status in _TRANSIENT_STATUSES:
        return False
    error = _json_body(response).get("error")
    if error is None:
        return response.status == 401
    return isinstance(error, str) and error in _DEFINITIVE_REFRESH_ERRORS


def _unusable_reason(body: Mapping[str, Any], refresh: bool) -> Optional[str]:
    if _non_empty(body.get("access_token")) is None:
        return "has no access_token"
    token_type = body.get("token_type")
    if not isinstance(token_type, str) or token_type.lower() not in ("bearer", "dpop"):
        return "has no usable token_type"
    if body.get("expires_in") is not None and type(body["expires_in"]) is not int:
        return "has an expires_in that is not an integer"
    if body.get("id_token") is not None and not isinstance(body["id_token"], str):
        return "has an id_token that is not a string"
    if refresh and _non_empty(body.get("refresh_token")) is None:
        return "has no new refresh_token"
    return None


def _oauth_error(message: str, error: object, description: object, **details: Any) -> OAuthError:
    name = _non_empty(error)
    known = name is not None and name in _OAUTH_ERRORS
    return OAuthError(
        f"{message} ({name})" if known else message,
        code=f"oauth/{name}" if known else "oauth/server_error",
        error=name,
        error_description=description if isinstance(description, str) else None,
        **details,
    )


def _retry_after(value: Optional[str], now: float) -> Optional[int]:
    """The seconds a Retry-After header names (a number or a date), from 0 to 120, or ``None``."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if value.isascii() and value.isdigit() and len(value) <= 10:
        seconds = int(value)
    else:
        try:
            date = email.utils.parsedate_to_datetime(value)
            seconds = math.ceil((date if date.tzinfo else date.replace(tzinfo=timezone.utc)).timestamp() - now)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
    return min(max(seconds, 0), _MAX_RETRY_AFTER)


def _network_error(message: str = "no answer arrived from the authorization server") -> OAuthError:
    return OAuthError(message, code="oauth/network_error")


def _not_sent() -> OAuthError:
    return _network_error("the request was not sent to the authorization server")


def _outcome_unknown() -> RefreshOutcomeUnknownError:
    return RefreshOutcomeUnknownError(
        "the outcome of the refresh is unknown: end the session and never present this refresh token again"
    )
