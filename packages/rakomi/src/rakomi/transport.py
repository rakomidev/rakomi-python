# SPDX-License-Identifier: MIT
"""The HTTP transport of :class:`rakomi.Client`."""

from __future__ import annotations

import urllib.request
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Protocol, Union

from rakomi.discovery import (
    MAX_DOCUMENT_BYTES,
    _Connections,
    _HTTPHandler,
    _HTTPSHandler,
    _RefuseRedirects,
    _is_loopback,
    _split_url,
)

__all__ = ["RequestNotSent", "Response", "Transport"]


class RequestNotSent(Exception):
    """Raised by a :class:`Transport` when the request was certainly not sent: the name was not found, or the
    connection or the TLS handshake failed. A refresh token is then still good; after any other exception it may have
    been used."""


@dataclass(frozen=True, repr=False)
class Response:
    """One HTTP answer: its status, its headers and its body."""

    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: Union[bytes, str] = b""

    def __repr__(self) -> str:
        return f"Response(status={self.status!r})"  # the body may hold tokens


class Transport(Protocol):
    """A transport of your own, passed as ``http`` to :class:`rakomi.Client`: any callable with this signature.

    ``method`` is ``"GET"`` or ``"POST"``; ``body`` is a string or ``None``. It returns a :class:`Response`, whatever
    the status, or raises when no answer arrives: :class:`RequestNotSent` when the request was certainly not sent, any
    other exception when it may have been. It must verify TLS certificates, must not follow redirects and must
    not send a request again on its own. It runs in a thread; when the time is up the call ends without waiting for it.
    """

    def __call__(self, method: str, url: str, headers: Mapping[str, str], body: Optional[str]) -> Response: ...


class _KeepStatus(urllib.request.HTTPErrorProcessor):
    """Every status is an answer: an error status raises nothing, and a redirect is returned, not followed."""

    def http_response(self, request: Any, response: Any) -> Any:
        return response

    https_response = http_response


def _post_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_KeepStatus(), _RefuseRedirects(), _HTTPHandler(), _HTTPSHandler())


def _post(
    opener: urllib.request.OpenerDirector,
    connections: _Connections,
    timeout: float,
    url: str,
    headers: Mapping[str, str],
    body: str,
) -> Response:
    """One POST with the standard library: TLS certificates verified, no redirect followed, at most 1 MiB read."""
    scheme, _, host, _ = _split_url(url, "endpoint", issuer=False)
    if scheme == "http" and not _is_loopback(host):
        raise OSError("refusing a non-https URL")
    request = urllib.request.Request(url, data=body.encode("ascii"), headers=dict(headers), method="POST")
    request._rakomi_connections = connections  # type: ignore[attr-defined]
    with opener.open(request, timeout=timeout) as response:
        data = response.read(MAX_DOCUMENT_BYTES + 1)
        if len(data) > MAX_DOCUMENT_BYTES:
            raise OSError("the answer is too large")
        if response.length:
            raise OSError("the answer was cut short")
        return Response(response.status, dict(response.headers.items()), data)
