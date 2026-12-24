# SPDX-License-Identifier: MIT
"""The errors of this package. Every one is a :class:`RakomiError` with a stable ``code``."""

from __future__ import annotations

from typing import Optional

__all__ = [
    "RakomiError",
    "ConfigurationError",
    "DiscoveryError",
    "StateMismatchError",
    "OAuthError",
    "RefreshOutcomeUnknownError",
    "TokenError",
]


class RakomiError(Exception):
    """Every failure of this package.

    ``code`` is stable and is what callers compare: ``"namespace/name"``, for example ``"config/missing_issuer"``,
    ``"oauth/invalid_grant"`` or ``"token/expired"``. The message never holds a client secret, an authorization code,
    a PKCE verifier or a token.

    When the authorization server answered, the error also carries ``status`` (the HTTP status), ``error`` and
    ``error_description`` (RFC 6749, section 5.2), ``request_id`` (the ``X-Request-Id`` header, or ``request_id`` in
    the body) and ``retry_after_seconds`` (the ``Retry-After`` header, at most 120).
    """

    default_code = "rakomi/error"

    def __init__(
        self,
        message: str = "",
        *,
        code: Optional[str] = None,
        status: Optional[int] = None,
        error: Optional[str] = None,
        error_description: Optional[str] = None,
        request_id: Optional[str] = None,
        retry_after_seconds: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.code = code or self.default_code
        self.status = status
        self.error = error
        self.error_description = error_description
        self.request_id = request_id
        self.retry_after_seconds = retry_after_seconds


class ConfigurationError(RakomiError):
    """A missing or invalid option (``config/…``), raised before any network call."""

    default_code = "config/invalid_option"


class DiscoveryError(RakomiError):
    """Discovery failed (``discovery/…``): the metadata or the key set could not be fetched, or failed a check."""

    default_code = "discovery/failed"


class StateMismatchError(RakomiError):
    """The ``state`` returned to the redirect URI is not the one stored for this sign-in (``state/mismatch``)."""

    default_code = "state/mismatch"


class OAuthError(RakomiError):
    """The authorization server refused a request, or sent an answer that cannot be used (``oauth/…``)."""

    default_code = "oauth/server_error"


class RefreshOutcomeUnknownError(RakomiError):
    """The outcome of a refresh is unknown (``auth/refresh_outcome_unknown``): the server may have rotated the refresh
    token and its answer was lost. End the session and sign the user in again; never present that token again."""

    default_code = "auth/refresh_outcome_unknown"


class TokenError(RakomiError):
    """A token failed verification (``token/…``, ``jwks/…`` or ``auth/environment_mismatch``)."""

    default_code = "token/malformed"
