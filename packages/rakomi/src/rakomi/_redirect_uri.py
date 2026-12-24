# SPDX-License-Identifier: MIT
"""The shapes of ``redirect_uri`` and ``post_logout_redirect_uri`` a Rakomi OAuth client can register.

They are checked before a value is put in a URL, so a refused value fails at the call site with its reason instead of
on an error page:

- https with a host;
- http only on 127.0.0.1, [::1] or localhost (RFC 8252, sections 7.3 and 8.3);
- a private-use scheme in reverse-DNS form (RFC 8252, section 7.1, for example ``com.example.app:/callback``) with a
  host or a path beyond "/", outside the script and local-resource schemes and the namespaces of operating-system and
  browser vendors;
- never a fragment (RFC 6749, section 3.1.2) and never a "*".

Whether a client registered the exact value is decided by the server.
"""

from __future__ import annotations

import re
from typing import Optional

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "[::1]", "localhost"})
_DENIED_SCHEMES = frozenset({
    "javascript", "data", "file", "blob", "about", "vbscript", "intent", "filesystem", "chrome", "ms-appx",
    "ms-appx-web",
})
_VENDOR_NAMESPACES = (
    "apple", "com.apple", "microsoft", "com.microsoft", "windows", "com.windows", "google", "com.google", "android",
    "com.android", "chrome", "org.chromium", "mozilla", "org.mozilla",
)
_VENDOR_LABEL_PREFIXES = ("ms-", "x-apple", "android-")
_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):")
_AUTHORITY = re.compile(r"//([^/?#]*)")
_PORT = re.compile(r":[0-9]*\Z")


def shape_error(uri: object) -> Optional[str]:
    """The reason ``uri`` cannot be registered, or ``None`` when its shape can."""
    if not isinstance(uri, str) or not uri:
        return "must be a non-empty string"
    if any(c.isspace() or not c.isprintable() for c in uri):
        return "is not a valid URL"
    if "#" in uri:
        return "must not carry a fragment"
    if "*" in uri:
        return "must not carry a wildcard"
    match = _SCHEME.match(uri)
    if match is None:
        return "is not a valid URL"
    scheme, rest = match.group(1).lower(), uri[match.end() :]
    return _web_error(scheme, rest) if scheme in ("http", "https") else _private_use_error(scheme, rest)


def _web_error(scheme: str, rest: str) -> Optional[str]:
    match = _AUTHORITY.match(rest)
    authority = match.group(1) if match else ""
    if not authority or "@" in authority or "\\" in authority:
        return "is not a valid URL"
    host = _PORT.sub("", authority).lower()
    if not host:
        return "is not a valid URL"
    if scheme == "https" or host in _LOOPBACK_HOSTS:
        return None
    return "must use https (http only on 127.0.0.1, [::1] or localhost)"


def _private_use_error(scheme: str, rest: str) -> Optional[str]:
    if "." not in scheme:
        return "has a private-use scheme that is not a reverse-DNS name, e.g. com.example.app"
    if scheme in _DENIED_SCHEMES:
        return "has a scheme that is not allowed"
    if _is_vendor_scheme(scheme):
        return "has a scheme that belongs to an operating-system or browser vendor"
    match = _AUTHORITY.match(rest)
    if match and match.group(1):
        return None
    path = (rest[match.end() :] if match else rest).partition("?")[0]
    return 'must carry a host or a path beyond "/"' if path in ("", "/") else None


def _is_vendor_scheme(scheme: str) -> bool:
    if any(scheme == ns or scheme.startswith(ns + ".") for ns in _VENDOR_NAMESPACES):
        return True
    return scheme.partition(".")[0].startswith(_VENDOR_LABEL_PREFIXES)
