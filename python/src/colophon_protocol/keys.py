"""Keys for the two roles: the domain key (§4) and the agent key (§5.1 ``cnf``).

Supports ML-DSA-65 (default, NIST FIPS 204 Category 3), ML-DSA-44 (Category 2),
ES384 (NIST P-384, compact classical interim) and Ed25519 (legacy, backward compatibility).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, TypeVar

from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from colophon_protocol._algorithms import (
    DEFAULT_ALGORITHM,
    P384_N,
    Algorithm,
    PrivateKeyType,
    PublicKey,
    jwk_thumbprint,
    public_bytes_from_private,
    public_key_to_jwk,
    sign_bytes,
)
from colophon_protocol._codec import b64url_decode, b64url_encode

__all__ = ["DEFAULT_ALGORITHM", "AgentKey", "Algorithm", "DomainKey", "PublicKey"]

_K = TypeVar("_K", bound="_SigningKey")


class _SigningKey:
    """A private signing key for any Colophon algorithm. ``repr`` never shows private material."""

    __slots__ = ("_algorithm", "_key", "_public")

    def __init__(self, key: PrivateKeyType, algorithm: Algorithm) -> None:
        self._algorithm = algorithm
        self._key = key
        self._public = public_bytes_from_private(algorithm, key)

    @classmethod
    def generate(cls: type[_K], algorithm: Algorithm | str = DEFAULT_ALGORITHM) -> _K:
        """Generate a fresh private key. Defaults to ``Algorithm.MLDSA65``."""
        alg = Algorithm.parse(algorithm)
        key: PrivateKeyType
        if alg is Algorithm.MLDSA65:
            key = mldsa.MLDSA65PrivateKey.generate()
        elif alg is Algorithm.MLDSA44:
            key = mldsa.MLDSA44PrivateKey.generate()
        elif alg is Algorithm.ES384:
            key = ec.generate_private_key(ec.SECP384R1())
        elif alg is Algorithm.ED25519:
            key = Ed25519PrivateKey.generate()
        else:  # pragma: no cover
            raise ValueError(f"unsupported algorithm: {alg}")
        return cls(key, alg)

    @classmethod
    def from_seed(cls: type[_K], seed: bytes, algorithm: Algorithm | str = Algorithm.ED25519) -> _K:
        """From a 32-octet seed (Ed25519 RFC 8032 §5.1.5, or ML-DSA-44/65 FIPS 204 seed).

        ``algorithm`` defaults to ``Algorithm.ED25519`` for compatibility with stored Ed25519 seeds;
        pass ``Algorithm.MLDSA65`` or ``Algorithm.MLDSA44`` for ML-DSA seeds.
        """
        alg = Algorithm.parse(algorithm)
        if alg is Algorithm.ES384:
            raise ValueError("ES384 keys do not use a 32-octet seed; use from_jwk or from_scalar")
        if len(seed) != 32:
            raise ValueError(f"a {alg.value} seed is 32 octets")
        key: PrivateKeyType
        if alg is Algorithm.ED25519:
            key = Ed25519PrivateKey.from_private_bytes(seed)
        elif alg is Algorithm.MLDSA44:
            key = mldsa.MLDSA44PrivateKey.from_seed_bytes(seed)
        elif alg is Algorithm.MLDSA65:
            key = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
        else:  # pragma: no cover
            raise ValueError(f"unsupported algorithm: {alg}")
        return cls(key, alg)

    @classmethod
    def from_scalar(cls: type[_K], scalar: bytes) -> _K:
        """From a 48-octet big-endian NIST P-384 private scalar (ES384)."""
        if len(scalar) != 48:
            raise ValueError("a P-384 private scalar is 48 octets")
        d = int.from_bytes(scalar, "big")
        if not 0 < d < P384_N:
            raise ValueError("P-384 private scalar is out of range")
        return cls(ec.derive_private_key(d, ec.SECP384R1()), Algorithm.ES384)

    @classmethod
    def from_jwk(cls: type[_K], jwk: Mapping[str, Any] | str) -> _K:
        """From a private JWK (AKP ML-DSA-44/65 per RFC 9964, EC P-384 per RFC 7518, or OKP
        Ed25519 per RFC 8037), as a mapping or JSON text. Public members, when present, must match
        the private key."""
        data = json.loads(jwk) if isinstance(jwk, str) else jwk
        if not isinstance(data, Mapping):
            raise ValueError("not a JWK object")
        kty = data.get("kty")
        if kty == "OKP" and data.get("crv") == "Ed25519":
            d = data.get("d")
            if not isinstance(d, str):
                raise ValueError("the JWK has no private part (d)")
            key = cls.from_seed(b64url_decode(d), Algorithm.ED25519)
            x = data.get("x")
            if x is not None and x != b64url_encode(key.public_bytes):
                raise ValueError("the JWK's x does not match its d")
            return key
        if kty == "EC" and data.get("crv") == "P-384":
            d = data.get("d")
            if not isinstance(d, str):
                raise ValueError("the JWK has no private part (d)")
            key = cls.from_scalar(b64url_decode(d))
            pub_jwk = key.public_jwk()
            if data.get("x") is not None and data.get("x") != pub_jwk["x"]:
                raise ValueError("the JWK's x does not match its d")
            if data.get("y") is not None and data.get("y") != pub_jwk["y"]:
                raise ValueError("the JWK's y does not match its d")
            return key
        if kty == "AKP":
            alg = Algorithm.from_jws_alg(data.get("alg"))
            if alg not in (Algorithm.MLDSA44, Algorithm.MLDSA65):
                raise ValueError("not a supported ML-DSA AKP JWK")
            priv = data.get("priv")
            if not isinstance(priv, str):
                raise ValueError("the JWK has no private part (priv)")
            key = cls.from_seed(b64url_decode(priv), alg)
            pub = data.get("pub")
            if pub is not None and pub != b64url_encode(key.public_bytes):
                raise ValueError("the JWK's pub does not match its priv")
            return key
        raise ValueError(
            "not a supported Colophon JWK (expected AKP ML-DSA-44/65, EC P-384, or OKP Ed25519)"
        )

    @property
    def algorithm(self) -> Algorithm:
        """The key's algorithm."""
        return self._algorithm

    @property
    def public_bytes(self) -> bytes:
        """Raw public key octets (32 ed25519, 97 es384, 1312 mldsa44, 1952 mldsa65)."""
        return self._public

    @property
    def public_key(self) -> PublicKey:
        """The public key paired with its algorithm."""
        return PublicKey(self._algorithm, self._public)

    def public_jwk(self) -> dict[str, str]:
        return public_key_to_jwk(self._algorithm, self._public)

    def private_jwk(self) -> dict[str, str]:
        """The private key as a JWK. Store it as a secret."""
        pub = self.public_jwk()
        if self._algorithm is Algorithm.ED25519 and isinstance(self._key, Ed25519PrivateKey):
            seed = self._key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
            return {**pub, "d": b64url_encode(seed)}
        if self._algorithm is Algorithm.ES384 and isinstance(self._key, ec.EllipticCurvePrivateKey):
            d_bytes = self._key.private_numbers().private_value.to_bytes(48, "big")
            return {**pub, "d": b64url_encode(d_bytes)}
        if isinstance(self._key, (mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey)):
            return {**pub, "priv": b64url_encode(self._key.private_bytes_raw())}
        raise TypeError("unexpected private key type")  # pragma: no cover

    def thumbprint(self) -> str:
        """RFC 7638 / RFC 8037 / RFC 9964 JWK thumbprint (SHA-256, base64url) of the public key."""
        return jwk_thumbprint(self._public, self._algorithm)

    def sign(self, data: bytes) -> bytes:
        """Sign ``data`` and return the exact raw JWS signature octets."""
        return sign_bytes(self._algorithm, self._key, data)

    @property
    def private_key(self) -> PrivateKeyType:
        return self._key

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}("
            f"algorithm={self._algorithm.value!r}, thumbprint={self.thumbprint()!r})"
        )

    def __eq__(self, other: object) -> bool:
        return (
            type(other) is type(self)
            and other._algorithm is self._algorithm
            and other._public == self._public
        )

    def __hash__(self) -> int:
        return hash((type(self), self._algorithm, self._public))


class DomainKey(_SigningKey):
    """A domain key: it signs credentials, and its public half is in DNS (§4.1)."""

    __slots__ = ()


class AgentKey(_SigningKey):
    """An agent key: it signs messages, and a credential certifies its public half (§5.1)."""

    __slots__ = ()
