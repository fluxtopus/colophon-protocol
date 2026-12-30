"""Signature algorithms (§4.1, §5.1, §6.5): ML-DSA-65, ML-DSA-44, ES384 (P-384) and Ed25519.

Every algorithm maps cleanly between:
- DNS ``k=`` tag (``mldsa65``, ``mldsa44``, ``es384``, ``ed25519``),
- JWS ``alg`` header (``ML-DSA-65``, ``ML-DSA-44``, ``ES384``, ``EdDSA``),
- JWK representation (``AKP`` per RFC 9964, ``EC`` P-384 per RFC 7518, ``OKP`` per RFC 8037),
- exact public-key and signature octet encodings.
"""

from __future__ import annotations

import enum
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from colophon_protocol._codec import b64url_decode, b64url_encode, b64url_sha256, jcs
from colophon_protocol._ed25519 import small_order
from colophon_protocol._ed25519 import valid_public_key as valid_ed25519_public_key

__all__ = [
    "DEFAULT_ALGORITHM",
    "P384_N",
    "Algorithm",
    "PublicKey",
    "jwk_thumbprint",
    "public_key_from_jwk",
    "public_key_to_jwk",
    "sign_bytes",
    "split_txt_record",
    "valid_public_key",
    "verify_signature",
]

PrivateKeyType = (
    Ed25519PrivateKey
    | ec.EllipticCurvePrivateKey
    | mldsa.MLDSA44PrivateKey
    | mldsa.MLDSA65PrivateKey
)

P384_N = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
    "C7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
    16,
)


class Algorithm(str, enum.Enum):
    """The signature algorithms Colophon v0 supports, named by their DNS ``k=`` tag (§4.1)."""

    MLDSA65 = "mldsa65"
    """NIST FIPS 204 ML-DSA-65 (Category 3 PQC, RFC 9964). Recommended default."""
    MLDSA44 = "mldsa44"
    """NIST FIPS 204 ML-DSA-44 (Category 2 compact PQC, RFC 9964)."""
    ES384 = "es384"
    """ECDSA with NIST P-384 and SHA-384 (Category 3 compact classical interim)."""
    ED25519 = "ed25519"
    """Ed25519 (RFC 8032 / RFC 8037). Deprecated for new keys; kept for backward compatibility."""

    def __str__(self) -> str:
        return self.value

    @property
    def jws_alg(self) -> str:
        """The JWS ``alg`` header parameter value."""
        return _KEY_TO_JWS[self]

    @property
    def public_key_length(self) -> int:
        """Exact raw public-key length in octets (as carried in DNS ``p=``)."""
        return _PUB_LEN[self]

    @property
    def signature_length(self) -> int:
        """Exact raw JWS signature length in octets."""
        return _SIG_LEN[self]

    @classmethod
    def from_jws_alg(cls, alg: object) -> Algorithm | None:
        """Look up an algorithm by its exact JWS ``alg`` value, or None if unsupported."""
        if not isinstance(alg, str):
            return None
        return _JWS_TO_KEY.get(alg)

    @classmethod
    def from_dns_tag(cls, tag: object) -> Algorithm | None:
        """Look up an algorithm by its exact DNS ``k=`` tag, or None if unsupported."""
        if not isinstance(tag, str):
            return None
        return _DNS_TO_KEY.get(tag)

    @classmethod
    def parse(cls, value: Algorithm | str) -> Algorithm:
        """Accept an ``Algorithm``, DNS ``k=`` tag, or JWS ``alg``. ValueError otherwise."""
        if isinstance(value, cls):
            return value
        if not isinstance(value, str):
            raise ValueError(f"unsupported algorithm: {value!r}")
        found = _DNS_TO_KEY.get(value) or _JWS_TO_KEY.get(value)
        if found is None:
            names = ", ".join(a.value for a in cls)
            raise ValueError(f"unsupported algorithm {value!r}; expected one of {names}")
        return found

    @classmethod
    def from_public_key_length(cls, length: int) -> Algorithm | None:
        """Infer the algorithm from an exact raw public-key length (all four are distinct)."""
        return _LEN_TO_KEY.get(length)


DEFAULT_ALGORITHM = Algorithm.MLDSA65
"""Default algorithm for newly generated keys: NIST FIPS 204 ML-DSA-65."""

_KEY_TO_JWS: dict[Algorithm, str] = {
    Algorithm.MLDSA65: "ML-DSA-65",
    Algorithm.MLDSA44: "ML-DSA-44",
    Algorithm.ES384: "ES384",
    Algorithm.ED25519: "EdDSA",
}
_JWS_TO_KEY: dict[str, Algorithm] = {v: k for k, v in _KEY_TO_JWS.items()}
_DNS_TO_KEY: dict[str, Algorithm] = {a.value: a for a in Algorithm}
_PUB_LEN: dict[Algorithm, int] = {
    Algorithm.ED25519: 32,
    Algorithm.ES384: 97,
    Algorithm.MLDSA44: 1312,
    Algorithm.MLDSA65: 1952,
}
_LEN_TO_KEY: dict[int, Algorithm] = {v: k for k, v in _PUB_LEN.items()}
_SIG_LEN: dict[Algorithm, int] = {
    Algorithm.ED25519: 64,
    Algorithm.ES384: 96,
    Algorithm.MLDSA44: 2420,
    Algorithm.MLDSA65: 3309,
}


def valid_public_key(algorithm: Algorithm, data: bytes) -> bool:
    """§6.5: whether ``data`` is a valid raw public key for ``algorithm``."""
    if len(data) != _PUB_LEN[algorithm]:
        return False
    if algorithm is Algorithm.ED25519:
        return valid_ed25519_public_key(data)
    if algorithm is Algorithm.ES384:
        if data[0] != 0x04:
            return False
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), data)
            return True
        except ValueError:
            return False
    if algorithm is Algorithm.MLDSA44:
        try:
            mldsa.MLDSA44PublicKey.from_public_bytes(data)
            return True
        except ValueError:
            return False
    if algorithm is Algorithm.MLDSA65:
        try:
            mldsa.MLDSA65PublicKey.from_public_bytes(data)
            return True
        except ValueError:
            return False
    return False  # pragma: no cover


def public_key_to_jwk(algorithm: Algorithm, public_key: bytes) -> dict[str, str]:
    """The canonical public JWK for ``(algorithm, public_key)``."""
    if algorithm is Algorithm.ED25519:
        return {"crv": "Ed25519", "kty": "OKP", "x": b64url_encode(public_key)}
    if algorithm is Algorithm.ES384:
        return {
            "crv": "P-384",
            "kty": "EC",
            "x": b64url_encode(public_key[1:49]),
            "y": b64url_encode(public_key[49:97]),
        }
    return {
        "alg": algorithm.jws_alg,
        "kty": "AKP",
        "pub": b64url_encode(public_key),
    }


def public_key_from_jwk(jwk: Mapping[str, Any]) -> tuple[Algorithm, bytes]:
    """Parse and validate a public JWK for any supported algorithm. ValueError otherwise."""
    if not isinstance(jwk, Mapping):
        raise ValueError("JWK is not a JSON object")
    kty = jwk.get("kty")
    if kty == "OKP" and jwk.get("crv") == "Ed25519":
        x = jwk.get("x")
        if not isinstance(x, str):
            raise ValueError("Ed25519 JWK lacks x")
        key = b64url_decode(x)
        alg = Algorithm.ED25519
    elif kty == "EC" and jwk.get("crv") == "P-384":
        x, y = jwk.get("x"), jwk.get("y")
        if not isinstance(x, str) or not isinstance(y, str):
            raise ValueError("P-384 JWK lacks x or y")
        xb, yb = b64url_decode(x), b64url_decode(y)
        if len(xb) != 48 or len(yb) != 48:
            raise ValueError("P-384 JWK x and y must each be 48 octets")
        key = b"\x04" + xb + yb
        alg = Algorithm.ES384
    elif kty == "AKP":
        alg_val = Algorithm.from_jws_alg(jwk.get("alg"))
        if alg_val not in (Algorithm.MLDSA44, Algorithm.MLDSA65):
            raise ValueError("unsupported AKP JWK alg")
        pub = jwk.get("pub")
        if not isinstance(pub, str):
            raise ValueError("AKP JWK lacks pub")
        key = b64url_decode(pub)
        alg = alg_val
    else:
        raise ValueError("unsupported JWK key type or curve")
    if not valid_public_key(alg, key):
        raise ValueError(f"not a valid {alg.value} public key (§6.5)")
    return alg, key


def jwk_thumbprint(public_key: bytes, algorithm: Algorithm = Algorithm.ED25519) -> str:
    """RFC 7638 / RFC 8037 / RFC 9964 JWK thumbprint (SHA-256, base64url) of a public key."""
    return b64url_sha256(jcs(public_key_to_jwk(algorithm, public_key)))


def sign_bytes(algorithm: Algorithm, private_key: PrivateKeyType, data: bytes) -> bytes:
    """Sign ``data`` and return the exact raw JWS signature octets."""
    if algorithm is Algorithm.ED25519 and isinstance(private_key, Ed25519PrivateKey):
        return private_key.sign(data)
    if algorithm is Algorithm.ES384 and isinstance(private_key, ec.EllipticCurvePrivateKey):
        der = private_key.sign(data, ec.ECDSA(hashes.SHA384()))
        r, s = decode_dss_signature(der)
        return r.to_bytes(48, "big") + s.to_bytes(48, "big")
    if algorithm is Algorithm.MLDSA44 and isinstance(private_key, mldsa.MLDSA44PrivateKey):
        return private_key.sign(data)
    if algorithm is Algorithm.MLDSA65 and isinstance(private_key, mldsa.MLDSA65PrivateKey):
        return private_key.sign(data)
    raise TypeError(f"private key does not match algorithm {algorithm.value}")  # pragma: no cover


def verify_signature(
    algorithm: Algorithm, public_key: bytes, signature: bytes, data: bytes
) -> bool:
    """Verify ``signature`` over ``data`` under ``(algorithm, public_key)`` (§6.5). Never raises."""
    if len(signature) != _SIG_LEN[algorithm]:
        return False
    try:
        if algorithm is Algorithm.ED25519:
            if small_order(signature[:32]):
                return False
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, data)
            return True
        if algorithm is Algorithm.ES384:
            r = int.from_bytes(signature[:48], "big")
            s = int.from_bytes(signature[48:], "big")
            if not (0 < r < P384_N and 0 < s < P384_N):
                return False
            ec_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), public_key)
            ec_pub.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA384()))
            return True
        if algorithm is Algorithm.MLDSA44:
            mldsa.MLDSA44PublicKey.from_public_bytes(public_key).verify(signature, data)
            return True
        if algorithm is Algorithm.MLDSA65:
            mldsa.MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, data)
            return True
    except (InvalidSignature, ValueError):
        return False
    return False  # pragma: no cover


def public_bytes_from_private(algorithm: Algorithm, private_key: PrivateKeyType) -> bytes:
    """Extract the canonical raw public key octets from a cryptography private key."""
    if algorithm is Algorithm.ED25519 and isinstance(private_key, Ed25519PrivateKey):
        return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if algorithm is Algorithm.ES384 and isinstance(private_key, ec.EllipticCurvePrivateKey):
        return private_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    if algorithm is Algorithm.MLDSA44 and isinstance(private_key, mldsa.MLDSA44PrivateKey):
        return private_key.public_key().public_bytes_raw()
    if algorithm is Algorithm.MLDSA65 and isinstance(private_key, mldsa.MLDSA65PrivateKey):
        return private_key.public_key().public_bytes_raw()
    raise TypeError(f"private key does not match algorithm {algorithm.value}")  # pragma: no cover


def split_txt_record(value: str, max_chunk: int = 255) -> tuple[str, ...]:
    """Split an ASCII DNS TXT record value into character strings of at most ``max_chunk`` octets
    (RFC 1035 §3.3.14). Verifiers join them with nothing between them (§4.1)."""
    if max_chunk < 1:
        raise ValueError("max_chunk must be positive")
    if not value:
        return ("",)
    return tuple(value[i : i + max_chunk] for i in range(0, len(value), max_chunk))


@dataclass(frozen=True, slots=True)
class PublicKey:
    """A validated Colophon public key paired with its algorithm."""

    algorithm: Algorithm
    public_bytes: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.algorithm, Algorithm):
            raise TypeError("algorithm must be an Algorithm")
        if not isinstance(self.public_bytes, bytes):
            raise TypeError("public_bytes must be bytes")
        if not valid_public_key(self.algorithm, self.public_bytes):
            raise ValueError(f"not a valid {self.algorithm.value} public key (§6.5)")

    @classmethod
    def from_jwk(cls, jwk: Mapping[str, Any]) -> PublicKey:
        """Parse a public JWK (OKP Ed25519, EC P-384, or AKP ML-DSA-44/65)."""
        alg, key = public_key_from_jwk(jwk)
        return cls(alg, key)

    @classmethod
    def from_bytes(cls, data: bytes, algorithm: Algorithm | str | None = None) -> PublicKey:
        """From raw public-key octets. Infers the algorithm from the length when omitted."""
        raw = bytes(data)
        if algorithm is None:
            inferred = Algorithm.from_public_key_length(len(raw))
            if inferred is None:
                raise ValueError(
                    f"public key length {len(raw)} does not match any supported algorithm "
                    "(32 for ed25519, 97 for es384, 1312 for mldsa44, 1952 for mldsa65)"
                )
            alg = inferred
        else:
            alg = Algorithm.parse(algorithm)
        return cls(alg, raw)

    def to_jwk(self) -> dict[str, str]:
        return public_key_to_jwk(self.algorithm, self.public_bytes)

    def thumbprint(self) -> str:
        """RFC 7638 / RFC 8037 / RFC 9964 JWK thumbprint (SHA-256, base64url)."""
        return jwk_thumbprint(self.public_bytes, self.algorithm)

    def dns_record(self) -> str:
        """The TXT record value (§4.1): ``v=COLOPHON0; k=<alg>; p=<base64url>``."""
        return f"v=COLOPHON0; k={self.algorithm.value}; p={b64url_encode(self.public_bytes)}"

    def dns_record_chunks(self) -> tuple[str, ...]:
        """The TXT record split into <=255-octet character strings for DNS publishing."""
        return split_txt_record(self.dns_record())
