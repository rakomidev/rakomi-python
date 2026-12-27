# SPDX-License-Identifier: MIT
"""Authorization server metadata discovery over HTTPS, using only the standard library."""

from __future__ import annotations

import http.client
import json
import math
import os
import re
import socket
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Protocol, TypeVar

from rakomi.errors import ConfigurationError, DiscoveryError

__all__ = [
    "Discovery",
    "DiscoveryError",
    "discover",
    "discovery_urls",
    "DEFAULT_TIMEOUT",
    "MAX_DOCUMENT_BYTES",
]

DEFAULT_TIMEOUT = 10.0
"""Seconds allowed for a whole :func:`discover` call, every request included."""

MAX_DOCUMENT_BYTES = 1024 * 1024
"""Largest metadata or JWKS document accepted, in bytes."""

WELL_KNOWN_PATH = "/.well-known/openid-configuration"

AUTHORIZATION_SERVER_WELL_KNOWN_PATH = "/.well-known/oauth-authorization-server"

REQUIRED_AUTHORIZATION_SERVER_METADATA = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "response_types_supported",
)
"""Fields OAuth 2.0 Authorization Server Metadata (RFC 8414) must carry for this client."""

REQUIRED_METADATA = REQUIRED_AUTHORIZATION_SERVER_METADATA + (
    "subject_types_supported",
    "id_token_signing_alg_values_supported",
)
"""Fields the OpenID provider metadata must carry (OpenID Connect Discovery 1.0, section 3)."""

STRING_LIST_FIELDS = (
    "response_types_supported",
    "subject_types_supported",
    "id_token_signing_alg_values_supported",
    "scopes_supported",
    "grant_types_supported",
    "response_modes_supported",
    "token_endpoint_auth_methods_supported",
    "code_challenge_methods_supported",
    "claims_supported",
)
"""Fields that, when present, must be lists of strings."""

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "[::1]"})
"""The only hosts plain ``http`` is accepted for, and only when the issuer is on one of them."""

_MESSAGE_LIMIT = 80

_MAX_DEPTH = 500
"""Deepest nesting of arrays and objects a document may have; well within what :mod:`json` parses."""

# The scan before parsing looks for these one at a time: outside strings, a quote that opens a string or a
# bracket; inside a string, an escape or the closing quote. Neither pattern repeats a group, so the regex
# engine keeps no backtracking state per character and a 1 MiB body is scanned in linear time and constant
# memory (a pattern matching a whole string, (?:[^"\\]|\\.)* or its unrolled form, keeps one per character
# or per escape).
_OUTSIDE_STRING = re.compile(r'["\[\]{}]')
_INSIDE_STRING = re.compile(r'\\(?:u([0-9a-fA-F]{4})|.)|"', re.S)


class _Slots:
    """A bounded number of slots, each taken by an owner. The semaphores of :mod:`threading` are written in Python over a
    lock: an exception a signal handler raises inside one can leave that lock taken, and every later request would wait
    for it forever. One call into a set cannot be interrupted halfway, and an owner that does not know whether it got its
    slot can give it back either way."""

    def __init__(self, count: int) -> None:
        self._count = count
        self._owners: set[object] = set()

    def take(self, owner: object) -> bool:
        """False when none is free; it never waits. Two threads that ask for the last one can both be refused."""
        self._owners.add(owner)
        if len(self._owners) <= self._count:
            return True
        self._owners.discard(owner)
        return False

    def give_back(self, owner: object) -> None:
        self._owners.discard(owner)


_MAX_FETCH_THREADS = 64
# Requests run in threads (see _within_deadline); a thread holds one slot until its request ends, also
# when discovery stopped waiting for it, so requests a server keeps hanging cannot pile up threads and
# sockets without bound.
_fetch_slots = _Slots(_MAX_FETCH_THREADS)


def _new_fetch_slots() -> None:
    """A forked process has none of the threads that hold the slots of its parent."""
    global _fetch_slots
    _fetch_slots = _Slots(_MAX_FETCH_THREADS)


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_new_fetch_slots)

_READ_CHUNK = 64 * 1024
_DIGITS = frozenset("0123456789")

# The clock the deadline is measured with; tests replace it.
_monotonic = time.monotonic

_T = TypeVar("_T")


class _NotFound(DiscoveryError):
    """The document does not exist (HTTP 404)."""


class _TimedOut(DiscoveryError):
    """The deadline of the discovery call passed."""

    default_code = "discovery/timeout"


class _Overloaded(DiscoveryError):
    """Too many requests are still running; discovery stops rather than trying the next URL."""


class _FetchRefused(DiscoveryError):
    """A request was answered, but not with a usable body (status, redirect, size). Only this module raises it,
    so a :class:`DiscoveryError` an opener passed in raises is never taken for one of ours."""


class _ObjectRefused(DiscoveryError):
    """A JSON object was received but cannot be used; discovery stops rather than trying the next URL."""

    default_code = "discovery/invalid_document"


def _invalid(message: str) -> DiscoveryError:
    return DiscoveryError(message, code="discovery/invalid_document")


class Opener(Protocol):
    """Anything with the ``open`` method of :class:`urllib.request.OpenerDirector`."""

    def open(self, fullurl: urllib.request.Request, data: None = None, timeout: float = ...) -> Any: ...


@dataclass(frozen=True)
class Discovery:
    """The provider metadata of an issuer and the JSON Web Key Set its ``jwks_uri`` serves."""

    metadata: Mapping[str, Any]
    jwks: Mapping[str, Any]
    jwks_max_age: Optional[int] = None
    """The ``max-age`` in seconds of the key set's ``Cache-Control`` header, ``None`` when it has none."""

    @property
    def issuer(self) -> str:
        return str(self.metadata["issuer"])

    @property
    def authorization_endpoint(self) -> str:
        return str(self.metadata["authorization_endpoint"])

    @property
    def token_endpoint(self) -> str:
        return str(self.metadata["token_endpoint"])

    @property
    def jwks_uri(self) -> str:
        return str(self.metadata["jwks_uri"])

    @property
    def revocation_endpoint(self) -> Optional[str]:
        return self.metadata.get("revocation_endpoint")

    @property
    def end_session_endpoint(self) -> Optional[str]:
        return self.metadata.get("end_session_endpoint")

    @property
    def userinfo_endpoint(self) -> Optional[str]:
        return self.metadata.get("userinfo_endpoint")

    @property
    def authorization_response_iss_parameter_supported(self) -> bool:
        """True when the issuer sends ``iss`` with every authorization response (RFC 9207)."""
        return self.metadata.get("authorization_response_iss_parameter_supported") is True

    @property
    def code_challenge_methods_supported(self) -> Optional[list[str]]:
        return self.metadata.get("code_challenge_methods_supported")

    @property
    def revocation_epoch(self) -> Optional[int]:
        """The positive integer the key set names as ``revocation_epoch``, or ``None``: tokens issued before it, once
        it is in the past, are revoked."""
        epoch = self.jwks.get("revocation_epoch")
        return epoch if type(epoch) is int and epoch > 0 else None


_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Cn", "Co", "Zl", "Zp", "Cs"})


def _escape_unsafe(char: str) -> str:
    """``char`` as ``\\uXXXX`` escapes (a surrogate pair above U+FFFF) when it is a control, format,
    unassigned (in this Python's Unicode tables), private-use, line or paragraph separator character or a
    lone surrogate; otherwise unchanged."""
    if unicodedata.category(char) not in _ESCAPED_CATEGORIES:
        return char
    code = ord(char)
    if code > 0xFFFF:
        code -= 0x10000
        return f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}"
    return f"\\u{code:04x}"


def _shown(value: str) -> str:
    """``value`` as it may appear in an error message: no user information, at most 80 characters, quoted,
    and every character of the Unicode categories Cc, Cf, Cn, Co, Zl and Zp (DEL, C1 controls, NEL,
    bidirectional controls, unassigned and private-use code points, U+2028, U+2029) and every lone surrogate
    escaped.

    Used for every value and member name taken from the caller or a fetched document."""
    scheme_end = value.find("://")
    if scheme_end != -1:
        start = scheme_end + 3
        ends = [i for i in (value.find(c, start) for c in "/?#") if i != -1]
        end = min(ends) if ends else len(value)
        at = value.rfind("@", start, end)
        if at != -1:
            value = value[:start] + value[at + 1 :]
    if len(value) > _MESSAGE_LIMIT:
        value = value[:_MESSAGE_LIMIT] + "…"
    return "".join(_escape_unsafe(char) for char in json.dumps(value, ensure_ascii=False))


def _split_url(value: object, what: str, *, issuer: bool) -> tuple[str, str, str, str]:
    """Checks the form of an absolute http(s) URL on the raw string; returns (scheme, authority, host, rest).

    A refused issuer is the caller's :class:`ConfigurationError`, a refused URL of a document a
    :class:`DiscoveryError`."""

    def refused(reason: str) -> Exception:
        if issuer:
            return ConfigurationError(f"{what} {reason}", code="config/invalid_issuer")
        return _invalid(f"{what} {reason}")

    if not isinstance(value, str) or not value:
        raise refused("must be a non-empty string")
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise refused("must not contain whitespace or control characters")
    if issuer and ("?" in value or "#" in value):
        raise refused("must not have a query or fragment")
    if value[:8].lower() == "https://":
        scheme, rest = "https", value[8:]
    elif value[:7].lower() == "http://":
        scheme, rest = "http", value[7:]
    else:
        raise refused("must be an https URL")
    ends = [i for i in (rest.find(c) for c in "/?#") if i != -1]
    end = min(ends) if ends else len(rest)
    authority, rest = rest[:end], rest[end:]
    if "@" in authority:
        raise refused("must not carry user information")
    if "\\" in authority:
        raise refused("has an invalid host")
    host = authority
    colon = authority.rfind(":")
    if colon != -1 and authority[colon + 1 :] and set(authority[colon + 1 :]) <= _DIGITS:
        host = authority[:colon]
    if not host:
        raise refused("has no host")
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        raise refused("has an invalid host")
    # Raised after the except block: the parser's exception (which may quote the value) is not kept as
    # the error's __context__.
    parts = None
    try:
        parts = urllib.parse.urlsplit(value)
        parts.port
    except ValueError:
        parts = None
    if parts is None:
        raise refused("is not a valid URL")
    if not parts.hostname:
        raise refused("has no host")
    return scheme, authority, host, rest


def _is_loopback(host: str) -> bool:
    return host.isascii() and host.lower() in LOOPBACK_HOSTS


def _check_issuer(issuer: object) -> bool:
    """Checks the issuer passed in; returns whether it is on a loopback host."""
    if issuer is None or (isinstance(issuer, str) and not issuer.strip()):
        raise ConfigurationError(
            "issuer is required and has no default: pass the issuer of the environment whose tokens you accept, "
            "the exact iss value they carry (e.g. https://api.rakomi.com/t/tn_…)",
            code="config/missing_issuer",
        )
    scheme, _, host, _ = _split_url(issuer, "issuer", issuer=True)
    loopback = _is_loopback(host)
    if scheme == "http" and not loopback:
        raise ConfigurationError(
            "issuer must be an https URL (http only for localhost, 127.0.0.1 or [::1])", code="config/invalid_issuer"
        )
    return loopback


def _check_document_url(value: object, what: str, issuer_loopback: bool) -> None:
    scheme, _, host, _ = _split_url(value, what, issuer=False)
    if scheme == "http" and not (issuer_loopback and _is_loopback(host)):
        raise _invalid(f"{what} must be an https URL")


class _Redirected(DiscoveryError):
    """A response redirected; the fetch names the URL it asked for (or only the field it came from)."""

    def __init__(self, status: int) -> None:
        super().__init__(f"refused a redirect (HTTP {status})", status=status)


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise _Redirected(code)


class _Connections:
    """The connections one fetch opens, so the caller can close them when the deadline passes."""

    def __init__(self, connect_timeout: Optional[float] = None) -> None:
        self._connect_timeout = connect_timeout
        self._lock = threading.Lock()
        self._open: list[http.client.HTTPConnection] = []
        self._aborted = False
        self.started = False
        """True once a connection was ready (TLS included) for a request to leave on it. Never becomes true after
        :meth:`abort`."""

    def track(self, connection: http.client.HTTPConnection) -> None:
        connect = connection.connect

        def connect_unless_aborted() -> None:
            # No connection starts once the deadline has passed. Name resolution cannot be interrupted;
            # a connection that completes after the deadline is closed at once instead of being used.
            self._raise_if_aborted(connection)
            timeout, limit = connection.timeout, self._connect_timeout
            if limit is not None and isinstance(timeout, (int, float)) and limit < timeout:
                # Connecting (TLS included) has its own, shorter limit; reads and writes keep the request's.
                connection.timeout = limit
                connect()
                connection.timeout = timeout
                if connection.sock is not None:
                    connection.sock.settimeout(timeout)
            else:
                connect()
            self._raise_if_aborted(connection, start=True)

        connection.connect = connect_unless_aborted  # type: ignore[method-assign]
        with self._lock:
            self._open.append(connection)

    def _raise_if_aborted(self, connection: http.client.HTTPConnection, start: bool = False) -> None:
        with self._lock:
            aborted = self._aborted
            if start and not aborted:
                self.started = True
        if aborted:
            connection.close()
            raise OSError("discovery deadline passed")

    def give_up(self) -> bool:
        """True when no request has begun to leave; from then on none does."""
        with self._lock:
            if not self.started:
                self._aborted = True
        if self.started:
            return False
        self.abort()
        return True

    def abort(self) -> None:
        with self._lock:
            self._aborted = True
            connections = list(self._open)
        for connection in connections:
            sock = connection.sock
            if sock is not None:
                try:
                    # shutdown wakes a thread blocked on this socket; close alone may not.
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            connection.close()


class _TrackConnections:
    """Mixin for urllib's HTTP(S) handlers: every connection opened for a request is recorded."""

    def do_open(self, http_class: Any, req: urllib.request.Request, **kwargs: Any) -> Any:
        connections = getattr(req, "_rakomi_connections", None)

        def make(*args: Any, **kw: Any) -> Any:
            connection = http_class(*args, **kw)
            if connections is not None:
                connections.track(connection)
            return connection

        return super().do_open(make, req, **kwargs)  # type: ignore[misc]


class _HTTPHandler(_TrackConnections, urllib.request.HTTPHandler):
    pass


class _HTTPSHandler(_TrackConnections, urllib.request.HTTPSHandler):
    pass


def _default_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_RefuseRedirects(), _HTTPHandler(), _HTTPSHandler())


class _Slot:
    """Who gives back one slot of ``_fetch_slots``: the worker thread once it began its request, otherwise the
    thread that took the slot. Exactly one of them does, whenever start() is interrupted."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._begun = False
        self._cancelled = False

    def begin(self) -> bool:
        """Called first by the worker: True when it now holds the slot, False when it must not run."""
        with self._lock:
            if self._cancelled:
                return False
            self._begun = True
            return True

    def cancel(self) -> bool:
        """True when the slot was given back here (no worker began); False when the worker holds it."""
        with self._lock:
            if self._begun:
                return False
            self._cancelled = True
        _fetch_slots.give_back(self)
        return True


class _Request:
    """One request that may outlive an interrupt of the thread that waits for it: passed to :func:`_within_deadline`,
    which then leaves the request running when it is interrupted. The caller must :meth:`take` it and read its
    :meth:`result`, or abort its connections."""

    def __init__(self, connections: _Connections, deadline: float, custom: bool) -> None:
        self.connections = connections
        self.outcome: dict[str, Any] = {}
        self.running = False
        self.ended = threading.Event()
        self._deadline = deadline
        self._custom = custom  # a transport of the caller's does not say whether the request has left

    def take(self) -> bool:
        """True when the request may have left. Otherwise it never does."""
        return self.running and (self._custom or not self.connections.give_up())

    def result(self) -> Any:
        """Waits for the answer within the time limit of the request. ``None`` when none arrived."""
        if not self.ended.wait(max(0.0, self._deadline - _monotonic())):
            self.connections.abort()
        return self.outcome.get("value")


def _within_deadline(
    work: Callable[[], _T],
    connections: _Connections,
    deadline: float,
    timeout: float,
    request: Optional[_Request] = None,
) -> _T:
    """Runs ``work`` (one whole request: name resolution, connect, TLS, headers and body) and gives up when
    the deadline passes, whichever step it is in.

    A socket timeout bounds one operation only, and name resolution has none, so the request runs in a
    daemon thread that is waited for at most the time left; on expiry its connections are shut down.
    At most ``_MAX_FETCH_THREADS`` such threads run at once, those discovery gave up on included; over
    that, discovery stops with :class:`DiscoveryError` and no request is made.

    An interrupt of the waiting thread cuts the request short, unless ``request`` is given (see there).
    """
    # The slot's owner exists before the slot is taken, and it is taken inside the try, so no interrupt
    # (KeyboardInterrupt, a signal handler raising) up to a running worker can leave the slot taken.
    slot = _Slot()
    could_not_start = False
    try:
        if not _fetch_slots.take(slot):
            raise _Overloaded(f"more than {_MAX_FETCH_THREADS} discovery requests are still running")
        outcome: dict[str, Any] = {} if request is None else request.outcome

        def run() -> None:
            if not slot.begin():
                return  # start() was interrupted and gave the slot back before this thread ran
            try:
                outcome["value"] = work()
            except BaseException as exc:  # handed over to the waiting thread
                outcome["error"] = exc
            finally:
                _fetch_slots.give_back(slot)
                if request is not None:
                    request.ended.set()

        if request is not None:
            request.running = True
        worker = threading.Thread(target=run, name="rakomi-discovery-fetch", daemon=True)
        worker.start()
    except BaseException as exc:
        if slot.cancel():
            if request is not None:
                request.running = False
            # No worker runs: the slot was given back. A RuntimeError means no thread could be started:
            # discovery stops, as when too many requests are running.
            if not isinstance(exc, RuntimeError):
                raise
            could_not_start = True
        else:
            # start() was interrupted after the worker began its request: the worker keeps the slot until
            # the request ends, and the request is cut short.
            if request is None:
                connections.abort()
            raise
    if could_not_start:
        raise _Overloaded("could not start a discovery request thread")
    try:
        worker.join(_time_left(deadline, timeout))
    except BaseException as exc:
        # The deadline passed between start() and join(), or the wait was interrupted.
        if worker.is_alive() and (request is None or isinstance(exc, _TimedOut)):
            connections.abort()
        raise
    if worker.is_alive():
        connections.abort()
        raise _TimedOut(f"discovery timed out after {timeout:g} s")
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]  # type: ignore[no-any-return]


def _time_left(deadline: float, timeout: float) -> float:
    left = deadline - _monotonic()
    if left <= 0:
        raise _TimedOut(f"discovery timed out after {timeout:g} s")
    return left


def _socket_of(response: Any) -> Any:
    # http.client.HTTPResponse keeps its socket at fp.raw._sock (a private attribute). Lowering that socket's
    # timeout to the time left is the only way the standard library offers to bound a single read by the
    # deadline; a response without it (a custom opener) is bounded between reads only.
    sock = getattr(getattr(getattr(response, "fp", None), "raw", None), "_sock", None)
    return sock if callable(getattr(sock, "settimeout", None)) else None


def _read_bounded(response: Any, shown: str, deadline: float, timeout: float) -> bytes:
    # read1 returns what one read of the connection yields, so the deadline is checked between reads even
    # when a chunked body drips in; read would wait for the whole requested amount.
    read = getattr(response, "read1", None) or response.read
    chunks: list[bytes] = []
    size = 0
    while True:
        left = _time_left(deadline, timeout)
        sock = _socket_of(response)
        if sock is not None:
            sock.settimeout(left)
        chunk = read(min(_READ_CHUNK, MAX_DOCUMENT_BYTES + 1 - size))
        _time_left(deadline, timeout)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > MAX_DOCUMENT_BYTES:
            raise _FetchRefused(f"{shown} returned more than {MAX_DOCUMENT_BYTES} bytes", code="discovery/too_large")
        chunks.append(chunk)


def _http_status(value: object) -> Optional[int]:
    """``value`` when it is an HTTP status code (an int from 100 to 999), ``None`` otherwise. Only such a code
    is shown: an int of more than 4300 digits cannot even be turned into text (ValueError)."""
    return value if type(value) is int and 100 <= value <= 999 else None


_MAX_AGE = re.compile(r"(?:^|[,\s])max-age=([0-9]{1,10})(?:$|[,\s;])", re.I)


def _max_age(headers: Any) -> Optional[int]:
    """The ``max-age`` directive of the Cache-Control header, in seconds, or ``None``."""
    value = headers.get("Cache-Control") if headers is not None else None
    match = _MAX_AGE.search(value) if isinstance(value, str) else None
    return int(match.group(1)) if match else None


def _fetch_body(
    url: str, shown: str, opener: Opener, deadline: float, timeout: float, connections: _Connections
) -> tuple[bytes, Optional[int]]:
    """The body of a GET answered HTTP 200 and the max-age of its Cache-Control header."""
    left = _time_left(deadline, timeout)
    request = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    request._rakomi_connections = connections  # type: ignore[attr-defined]
    failure: Optional[DiscoveryError] = None
    try:
        with opener.open(request, timeout=left) as response:
            # An answer that comes after the deadline is the timeout, whatever its status: a deadline never
            # moves on to the next URL.
            _time_left(deadline, timeout)
            status = _http_status(getattr(response, "status", None))
            if status is None:
                raise _FetchRefused(f"{shown} answered an HTTP status that is not a number from 100 to 999")
            if status == 404:
                raise _NotFound(f"{shown} answered HTTP 404")
            if status != 200:
                raise _FetchRefused(f"{shown} answered HTTP {status}")
            if response.geturl() != url:
                raise _FetchRefused(f"{shown} was answered from another URL; redirects are refused")
            max_age = _max_age(getattr(response, "headers", None))
            return _read_bounded(response, shown, deadline, timeout), max_age
    except _Redirected as exc:
        redirect = _http_status(exc.status) or "redirect"
        if deadline - _monotonic() <= 0:
            failure = _TimedOut(f"discovery timed out after {timeout:g} s")  # a deadline never moves on
        else:
            failure = _FetchRefused(f"refused a redirect from {shown} (HTTP {redirect})")
    except (_FetchRefused, _NotFound, _TimedOut):
        # Raised above, by this module: their text names the request only through ``shown``.
        raise
    except (KeyboardInterrupt, SystemExit, GeneratorExit):
        # Requests to stop the program or a generator are not failures of the request: they go on as they are.
        raise
    except BaseException as exc:
        # Any failure of the opener or the read, whatever its class (an opener passed in may raise its own,
        # a DiscoveryError included, or one that derives from BaseException only), becomes a DiscoveryError naming only the exception class, or only an
        # HTTP status that is a number: the exception's text and its attributes may carry the URL, its user
        # information or its host. The error is raised after this block, so it has no __context__ either.
        # Every request is given the time left as its socket timeout, so a socket timeout means the
        # deadline has (all but) passed: it stops discovery like the deadline itself, never a fall-through.
        # Neither is raised here: an exception raised inside this block would keep ``exc`` as its
        # __context__ (``from None`` only hides it from the traceback text).
        code = _http_status(getattr(exc, "code", None)) if isinstance(exc, urllib.error.HTTPError) else None
        if (
            isinstance(exc, TimeoutError)
            or isinstance(getattr(exc, "reason", None), TimeoutError)
            or deadline - _monotonic() <= 0
        ):
            failure = _TimedOut(f"discovery timed out after {timeout:g} s")
        elif code is not None:
            failure = (_NotFound if code == 404 else _FetchRefused)(f"{shown} answered HTTP {code}")
        else:
            failure = _FetchRefused(f"could not fetch {shown}: {type(exc).__name__}")
    raise failure


def _refusal(text: str) -> Optional[str]:
    """Why a body is refused although it may start as a JSON object, found before parsing so the rest may
    be malformed: more than ``_MAX_DEPTH`` arrays and objects inside one another (brackets outside
    strings), or a string holding a ``\\u`` escape of an unpaired UTF-16 surrogate; ``None`` otherwise.

    The depth never goes below zero, so closing brackets before the first opening one hide nothing. A
    string that runs to the end of a malformed body is checked up to there."""
    depth = 0
    pos = 0
    while True:
        match = _OUTSIDE_STRING.search(text, pos)
        if match is None:
            return None
        pos = match.end()
        char = match.group()
        if char == '"':
            high_end = -1  # where the escape of a high surrogate waiting for its low half ends
            while True:
                escape = _INSIDE_STRING.search(text, pos)
                if escape is None:
                    return "holding an unpaired surrogate escape" if high_end != -1 else None
                pos = escape.end()
                if escape.group() == '"':
                    if high_end != -1:
                        return "holding an unpaired surrogate escape"
                    break
                unit = int(escape.group(1), 16) if escape.group(1) else None
                if high_end != -1:
                    if unit is not None and 0xDC00 <= unit <= 0xDFFF and escape.start() == high_end:
                        high_end = -1
                        continue
                    return "holding an unpaired surrogate escape"
                if unit is not None and 0xD800 <= unit <= 0xDBFF:
                    high_end = escape.end()
                elif unit is not None and 0xDC00 <= unit <= 0xDFFF:
                    return "holding an unpaired surrogate escape"
        elif char in "[{":
            depth += 1
            if depth > _MAX_DEPTH:
                return "nested too deep"
        else:
            depth = max(0, depth - 1)


def _fetch_json(
    url: str, shown: str, opener: Opener, deadline: float, timeout: float
) -> tuple[dict[str, Any], Optional[int]]:
    """Fetches one JSON object and its max-age; ``shown`` names it in error messages (never a URL read from a document)."""
    connections = _Connections()
    body, max_age = _within_deadline(
        lambda: _fetch_body(url, shown, opener, deadline, timeout, connections), connections, deadline, timeout
    )
    # Every error below is raised outside the except blocks: an exception of the decoder or the parser
    # holds the document (its bytes or its text) and would otherwise stay reachable as __context__.
    text: Optional[str] = None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if text is None:
        raise _invalid(f"{shown} did not return valid JSON")
    starts_as_object = text.lstrip(" \t\n\r").startswith("{")
    refusal = _refusal(text)
    if refusal is not None:
        # A body that starts as an object was received as one: it counts as read and stops discovery,
        # malformed or not, as in every Rakomi SDK. Any other root moves on like other invalid JSON.
        if starts_as_object:
            raise _ObjectRefused(f"{shown} returned a JSON object {refusal}")
        raise _invalid(f"{shown} did not return valid JSON")
    document: Any = None
    failure: Optional[DiscoveryError] = None
    try:
        document = json.loads(text)
    except RecursionError:
        # The parser gave up on nesting depth only. A root object was still received, so the document
        # counts as read, as in every Rakomi SDK whatever its parser's depth limit.
        if starts_as_object:
            failure = _ObjectRefused(f"{shown} returned a JSON object nested too deep")
        else:
            failure = _invalid(f"{shown} did not return valid JSON")
    except ValueError:
        failure = _invalid(f"{shown} did not return valid JSON")
    if failure is not None:
        raise failure
    if not isinstance(document, dict):
        raise _invalid(f"{shown} did not return a JSON object")
    return document, max_age


BROWSER_ENDPOINTS = frozenset({"authorization_endpoint", "end_session_endpoint"})
"""Endpoints the browser is sent to. ``jwks_uri`` and every other endpoint, which this package may send a
credential, a code or a token to, must be on the issuer's origin (scheme, host, port)."""


def _origin(url: str) -> tuple[str, Optional[str], Optional[int]]:
    parts = urllib.parse.urlsplit(url)
    port = parts.port if parts.port is not None else {"https": 443, "http": 80}.get(parts.scheme)
    return parts.scheme, parts.hostname, port


def _validate_metadata(
    metadata: dict[str, Any], issuer: str, issuer_loopback: bool, required: tuple[str, ...]
) -> None:
    if "issuer" not in metadata:
        raise _invalid("provider metadata is missing: issuer")
    named = metadata["issuer"]
    if not isinstance(named, str):
        raise _invalid("provider metadata member issuer is not a string")
    if named != issuer:
        raise DiscoveryError(
            f"provider metadata names issuer {_shown(named)}, expected {_shown(issuer)}",
            code="discovery/issuer_mismatch",
        )
    missing = [name for name in required if name not in metadata or metadata[name] in ("", [])]
    if missing:
        raise _invalid(f"provider metadata is missing: {', '.join(missing)}")
    for name, value in metadata.items():
        if name == "jwks_uri" or name.endswith("_endpoint"):
            _check_document_url(value, _shown(name), issuer_loopback)
            if name not in BROWSER_ENDPOINTS and _origin(value) != _origin(issuer):
                raise _invalid(f"{_shown(name)} is not on the origin of the issuer")
        elif name in STRING_LIST_FIELDS:
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise _invalid(f"{_shown(name)} must be a list of strings")


PRIVATE_KEY_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
"""Members of a JSON Web Key that carry private or secret key material (RFC 7518, sections 6.3.2 and 6.4)."""


def _validate_jwks(jwks: dict[str, Any]) -> None:
    keys = jwks.get("keys")
    if not isinstance(keys, list) or not keys or not all(isinstance(key, dict) for key in keys):
        raise _invalid("JWKS must carry a non-empty 'keys' list of JSON objects")
    for key in keys:
        for member in PRIVATE_KEY_MEMBERS:
            if member in key:
                raise _invalid(f"A key of the JSON Web Key Set carries the private member '{member}'.")
    if not all(isinstance(key.get("kty"), str) for key in keys):
        raise _invalid("every JWKS key must carry a string 'kty'")


def discovery_urls(issuer: str) -> list[str]:
    """The discovery document URLs of ``issuer``, in the order :func:`discover` tries them.

    1. OAuth 2.0 Authorization Server Metadata (RFC 8414, section 3.1): the well-known segment goes
       between the host and the issuer's path, ``https://host/.well-known/oauth-authorization-server/t/x``
       for the issuer ``https://host/t/x``.
    2. OpenID Connect Discovery 1.0, section 4: the well-known segment is appended,
       ``https://host/t/x/.well-known/openid-configuration``.
    """
    _check_issuer(issuer)
    scheme, authority, _, path = _split_url(issuer, "issuer", issuer=True)
    origin = f"{issuer[: len(scheme)]}://{authority}"
    path = path.rstrip("/")
    return [origin + AUTHORIZATION_SERVER_WELL_KNOWN_PATH + path, origin + path + WELL_KNOWN_PATH]


def _checked_timeout(timeout: object) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ConfigurationError("timeout must be a positive number of seconds")
    return timeout


def _fetch_jwks(url: str, opener: Opener, deadline: float, timeout: float) -> tuple[dict[str, Any], Optional[int]]:
    """Fetches and checks a key set; returns it and its max-age."""
    failure: DiscoveryError
    try:
        jwks, max_age = _fetch_json(url, "jwks_uri", opener, deadline, timeout)
    except (_TimedOut, _Overloaded, _ObjectRefused):
        raise
    except DiscoveryError as exc:
        failure = exc
    else:
        _validate_jwks(jwks)
        return jwks, max_age
    # A JWKS that could not be read after the deadline passed (while its body was checked, say) is the
    # timeout, as for the discovery URLs. Checked here, outside the except blocks: no __context__.
    _time_left(deadline, timeout)
    raise failure


def discover(
    issuer: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    opener: Optional[Opener] = None,
) -> Discovery:
    """Fetch and check the metadata of ``issuer`` and the JWKS it points at.

    ``issuer`` is the exact issuer identifier, for example ``"https://api.rakomi.com/t/tn_…"``: for
    Rakomi, the issuer of the environment whose tokens you accept, as its tokens carry it in ``iss``.
    There is no default; ``"https://api.rakomi.com"`` on its own is the issuer of the Rakomi
    platform, not of your tenant, and its keys never verify your tokens. It must be an ``https`` URL
    without user information, query or fragment; plain ``http`` only on ``localhost``, ``127.0.0.1``
    or ``[::1]``.

    The metadata is read from the first of :func:`discovery_urls` that answers HTTP 200 with a JSON
    object: a URL that cannot be fetched or read (an error status, a redirect, more than
    :data:`MAX_DOCUMENT_BYTES`, invalid JSON, a value that is not an object) moves on to the next
    one. A JSON object that is read must pass every check, or discovery stops without trying the
    next URL: its ``issuer`` must be exactly ``issuer``; RFC 8414 metadata must carry the fields in
    :data:`REQUIRED_AUTHORIZATION_SERVER_METADATA`, an OpenID Connect document those in
    :data:`REQUIRED_METADATA`; ``jwks_uri`` and every ``*_endpoint`` member must be an ``https`` URL
    without user information (``http`` only on a loopback host, when the issuer is on one too), and on
    the issuer's origin except those in :data:`BROWSER_ENDPOINTS`; the
    fields in :data:`STRING_LIST_FIELDS` must be lists of strings. The JWKS must carry a non-empty
    ``keys`` list, and no key may carry a private or secret member (:data:`PRIVATE_KEY_MEMBERS`). A body that starts as a JSON object
    and nests more than 500 levels deep, or holds a ``\\u`` escape of an unpaired UTF-16 surrogate, stops
    discovery too, even when it is malformed; a body that is not UTF-8 moves on.

    ``timeout`` is the deadline in seconds of the whole call, all requests together, every step of
    each request included: name resolution, connecting, TLS, the response headers and the body. Once it
    has passed, discovery stops with the timeout error and never moves on to the next URL, also when a
    response came in late with an error status or a body that cannot be read.

    ``opener`` replaces the default :mod:`urllib.request` opener (for a proxy or tests); it should
    refuse redirects as the default one does. A response answered from another URL is refused. Each
    request runs in a thread; when the deadline passes, the default opener's connections are shut down,
    but a thread blocked in an opener that does not use urllib's HTTP handlers keeps running (and keeps
    its socket) until the server ends the request. At most 64 request threads run at once; over that,
    discovery stops with :class:`DiscoveryError`.

    Raises :class:`ConfigurationError` for a refused ``issuer`` or ``timeout``, before any request, and
    :class:`DiscoveryError` on any other refusal.
    """
    issuer_loopback = _check_issuer(issuer)
    timeout = _checked_timeout(timeout)
    deadline = _monotonic() + timeout
    opener = opener if opener is not None else _default_opener()

    as_url, oidc_url = discovery_urls(issuer)
    last_error: Optional[DiscoveryError] = None
    for url, required in ((as_url, REQUIRED_AUTHORIZATION_SERVER_METADATA), (oidc_url, REQUIRED_METADATA)):
        metadata: Optional[dict[str, Any]] = None
        try:
            metadata, _ = _fetch_json(url, _shown(url), opener, deadline, timeout)
        except (_TimedOut, _Overloaded, _ObjectRefused):
            raise
        except _NotFound:
            pass
        except DiscoveryError as exc:
            last_error = exc
        if metadata is None:
            # A document that could not be read moves on to the next URL, unless the deadline has passed
            # meanwhile (while its body was checked, say): then discovery stops with the timeout. Raised
            # here, outside the except blocks, so it carries no __context__.
            _time_left(deadline, timeout)
            continue
        _validate_metadata(metadata, issuer, issuer_loopback, required)
        break
    else:
        raise last_error or DiscoveryError(f"no discovery document found for {_shown(issuer)}")
    jwks, max_age = _fetch_jwks(metadata["jwks_uri"], opener, deadline, timeout)
    return Discovery(metadata=metadata, jwks=jwks, jwks_max_age=max_age)
