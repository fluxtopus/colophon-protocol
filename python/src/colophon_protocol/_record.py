"""§4.1 and §7.4: the domain key record, written and chosen."""

from __future__ import annotations

from colophon_protocol._algorithms import (
    DEFAULT_ALGORITHM,
    Algorithm,
    PublicKey,
    valid_public_key,
)
from colophon_protocol._codec import b64url_decode, b64url_encode
from colophon_protocol._grammar import parse_tags, remove_whitespace
from colophon_protocol.model import Reason, TxtAnswer

RECORD_VERSION = "COLOPHON0"


def format_record(public_key: bytes, algorithm: Algorithm = Algorithm.ED25519) -> str:
    """The TXT record value for a domain key."""
    return f"v={RECORD_VERSION}; k={algorithm.value}; p={b64url_encode(public_key)}"


def format_revoked_record(algorithm: Algorithm = DEFAULT_ALGORITHM) -> str:
    """The TXT record value that revokes a selector (§4.2): an empty ``p``."""
    return f"v={RECORD_VERSION}; k={algorithm.value}; p="


def select_domain_key(answer: TxtAnswer) -> PublicKey | Reason:
    """§7.4 "Which record is the key": the validated domain ``PublicKey``, or the step 10/11 reason.

    Records are octets, never decoded as text. A record with an octet above 0x7F is not a
    Colophon record (§4.1, §7.4 step 3). The key must be valid for its ``k=`` algorithm (§6.5,
    §7.4 step 7).
    """
    found: list[dict[str, str]] = []
    for record in answer.records:
        if not record.isascii():
            continue
        try:
            tags = parse_tags(remove_whitespace(record.decode("ascii")))
        except ValueError:
            continue
        if tags.get("v") == RECORD_VERSION:
            found.append(tags)
    if len(found) != 1:
        return Reason.KEY_NOT_FOUND
    tags = found[0]
    algorithm = Algorithm.from_dns_tag(tags.get("k"))
    if algorithm is None or "p" not in tags:
        return Reason.KEY_NOT_FOUND
    if tags["p"] == "":
        return Reason.KEY_REVOKED
    try:
        key = b64url_decode(tags["p"])
    except ValueError:
        return Reason.KEY_NOT_FOUND
    if not valid_public_key(algorithm, key):
        return Reason.KEY_NOT_FOUND
    return PublicKey(algorithm, key)
