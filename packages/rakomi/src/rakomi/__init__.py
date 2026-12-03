# SPDX-License-Identifier: MIT
"""Rakomi client for Python: RFC 8414 and OpenID Connect discovery of a Rakomi issuer."""

from rakomi.discovery import Discovery, DiscoveryError, discover, discovery_urls

__all__ = ["Discovery", "DiscoveryError", "discover", "discovery_urls", "__version__"]

__version__ = "0.2.3"
