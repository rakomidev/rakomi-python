# SPDX-License-Identifier: MIT
"""Compact JWS decoding and signature checks. The algorithm is always the key's own ``alg``; the token's header only
has to name the same one."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from typing import Any, Optional, Union

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from rakomi.errors import TokenError

ALGORITHMS = frozenset({"RS256", "PS256", "ES256"})
MIN_RSA_BITS = 2048
MIN_RSA_EXPONENT = 65537  # NIST SP 800-56B Rev. 2, section 6.2
_B64URL = re.compile(r"[A-Za-z0-9_-]*")

PublicKey = Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey]


@dataclass(frozen=True, repr=False)
class Decoded:
    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: bytes
    signature: bytes


def b64url(data: bytes) -> str:
    """base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(part: str) -> Optional[bytes]:
    """``part`` decoded, or ``None`` when it is not the one base64url form without padding of some bytes."""
    if not _B64URL.fullmatch(part) or len(part) % 4 == 1:
        return None
    data = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    return data if b64url(data) == part else None


def _refuse_constant(name: str) -> Any:
    raise ValueError(name)


def _json_object(data: Optional[bytes]) -> Optional[dict[str, Any]]:
    if data is None:
        return None
    try:
        value = json.loads(data.decode("utf-8"), parse_constant=_refuse_constant)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def malformed(message: str = "the token is not a compact JWS") -> TokenError:
    return TokenError(message, code="token/malformed")


def decode(token: object) -> Decoded:
    """Raises ``token/malformed`` unless ``token`` is three base64url parts whose first two are JSON objects."""
    if not isinstance(token, str):
        raise malformed()
    # At most four parts are cut off, however many dots the token has.
    parts = token.split(".", 3)
    if len(parts) != 3:
        raise malformed()
    header, payload = _json_object(_b64url_decode(parts[0])), _json_object(_b64url_decode(parts[1]))
    signature = _b64url_decode(parts[2])
    if header is None or payload is None or signature is None:
        raise malformed()
    return Decoded(header, payload, f"{parts[0]}.{parts[1]}".encode("ascii"), signature)


def signing_key(jwk: dict[str, Any]) -> Optional[PublicKey]:
    """The public key of a JWK this package verifies with, or ``None``: ``use`` absent or "sig", an allowed ``alg``
    and the key type of that alg (RSA of at least 2048 bits with an odd exponent of at least 65537
    for RS256 and PS256, EC P-256 for ES256)."""
    if jwk.get("use") not in (None, "sig"):
        return None
    alg = jwk.get("alg")
    if not isinstance(alg, str) or alg not in ALGORITHMS:
        return None
    try:
        return _ec_key(jwk) if alg == "ES256" else _rsa_key(jwk)
    except (ValueError, UnsupportedAlgorithm):
        return None


def _member(jwk: dict[str, Any], name: str) -> bytes:
    value = jwk.get(name)
    data = _b64url_decode(value) if isinstance(value, str) else None
    if not data:
        raise ValueError(name)
    return data


def _rsa_key(jwk: dict[str, Any]) -> Optional[PublicKey]:
    if jwk.get("kty") != "RSA":
        return None
    n, e = int.from_bytes(_member(jwk, "n"), "big"), int.from_bytes(_member(jwk, "e"), "big")
    if n.bit_length() < MIN_RSA_BITS or e < MIN_RSA_EXPONENT or e % 2 == 0:
        return None
    return rsa.RSAPublicNumbers(e, n).public_key()


def _ec_key(jwk: dict[str, Any]) -> Optional[PublicKey]:
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        return None
    x, y = _member(jwk, "x"), _member(jwk, "y")
    if len(x) != 32 or len(y) != 32:
        return None
    numbers = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1())
    return numbers.public_key()  # refuses a point that is not on the curve


def verifies(alg: str, key: PublicKey, signing_input: bytes, signature: bytes) -> bool:
    """True when ``signature`` over ``signing_input`` verifies with ``key`` under ``alg``, the key's algorithm."""
    sha256 = hashes.SHA256()
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            # A raw r || s signature (RFC 7518, section 3.4).
            if alg != "ES256" or len(signature) != 64:
                return False
            r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            key.verify(utils.encode_dss_signature(r, s), signing_input, ec.ECDSA(sha256))
            return True
        if len(signature) != (key.key_size + 7) // 8:
            return False
        if alg == "RS256":
            key.verify(signature, signing_input, padding.PKCS1v15(), sha256)
            return True
        if alg == "PS256":
            pss = padding.PSS(mgf=padding.MGF1(sha256), salt_length=sha256.digest_size)
            key.verify(signature, signing_input, pss, sha256)
            return True
    except InvalidSignature:
        return False
    return False
