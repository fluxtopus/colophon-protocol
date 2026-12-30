"""Keys, issuing, composing and signing, checked by verifying what they produce."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from colophon_protocol import (
    DEFAULT_ALGORITHM,
    AgentKey,
    Algorithm,
    Credential,
    DomainKey,
    IssueError,
    Issuer,
    Named,
    NotVerified,
    PublicKey,
    Reason,
    SigningError,
    Verified,
    Withheld,
    issuer,
    revoked_dns_record,
    sign,
    split_txt_record,
    verify,
)
from colophon_protocol._codec import jcs
from colophon_protocol._jose import sign_jws
from colophon_protocol.compose import Attachment, compose_message
from colophon_protocol.dns import StaticResolver
from colophon_protocol.replay import MemoryReplayStore
from colophon_protocol.signer import new_nonce

from helpers import AGENT_KEY, ARRIVED, ISSUED, ISSUER, SIGNED, credential, receipt, resolver


def _message(**changes: object) -> bytes:
    args: dict[str, object] = {
        "sender": "Booking agent <maple-tiger-27@acme.example>",
        "to": ["Reservations <reservations@bistro.example>"],
        "subject": "Table for 2 — Friday",
        "text": "Hello,\n\nA table for 2, please.\n",
        "message_id": "<t-1@acme.example>",
        "date": datetime(2026, 11, 5, 9, 15, tzinfo=timezone.utc),
        **changes,
    }
    return compose_message(**args)  # type: ignore[arg-type]


def _verify(message: bytes, **changes: object) -> Verified | NotVerified:
    return verify(
        message, receipt(**changes), resolver=resolver(), replay_store=MemoryReplayStore()
    )


# ---------------------------------------------------------------- keys


@pytest.mark.parametrize("algorithm", list(Algorithm))
def test_key_repr_hides_the_private_key(algorithm: Algorithm) -> None:
    key = DomainKey.generate(algorithm)
    priv = key.private_jwk()
    secret = priv["priv"] if "priv" in priv else priv["d"]
    assert secret not in repr(key)
    assert "thumbprint" in repr(key)
    assert algorithm.value in repr(key)


def test_default_algorithm_is_mldsa65() -> None:
    assert DEFAULT_ALGORITHM is Algorithm.MLDSA65
    assert DomainKey.generate().algorithm is Algorithm.MLDSA65
    assert AgentKey.generate().algorithm is Algorithm.MLDSA65


@pytest.mark.parametrize("algorithm", list(Algorithm))
def test_jwk_round_trip(algorithm: Algorithm) -> None:
    key = AgentKey.generate(algorithm)
    assert AgentKey.from_jwk(key.private_jwk()) == key
    assert "d" not in key.public_jwk()
    assert "priv" not in key.public_jwk()
    assert PublicKey.from_jwk(key.public_jwk()) == key.public_key
    assert key.public_key.thumbprint() == key.thumbprint()


@pytest.mark.parametrize("algorithm", [Algorithm.ED25519, Algorithm.MLDSA44, Algorithm.MLDSA65])
def test_from_seed_round_trip(algorithm: Algorithm) -> None:
    seed = bytes(range(32))
    k1 = DomainKey.from_seed(seed, algorithm)
    k2 = DomainKey.from_seed(seed, algorithm)
    assert k1 == k2
    assert k1.algorithm is algorithm


def test_from_scalar_round_trip() -> None:
    key = DomainKey.generate(Algorithm.ES384)
    from colophon_protocol._codec import b64url_decode

    scalar = b64url_decode(key.private_jwk()["d"])
    assert DomainKey.from_scalar(scalar) == key


@pytest.mark.parametrize(
    "jwk",
    [
        {"kty": "EC", "crv": "Ed25519", "d": "AA"},
        {"kty": "OKP", "crv": "Ed25519"},
        {"kty": "OKP", "crv": "Ed25519", "d": "not base64url!"},
        {"kty": "OKP", "crv": "Ed25519", "d": "AAAA"},
        {"kty": "EC", "crv": "P-384"},
        {"kty": "EC", "crv": "P-384", "d": "AAAA"},
        {"kty": "AKP", "alg": "ML-DSA-65"},
        {"kty": "AKP", "alg": "ML-DSA-87", "priv": "A" * 43},
    ],
)
def test_bad_jwk(jwk: dict[str, str]) -> None:
    with pytest.raises(ValueError, match=r"."):
        AgentKey.from_jwk(jwk)


def test_jwk_public_must_match_private() -> None:
    ed_jwk = AgentKey.generate(Algorithm.ED25519).private_jwk()
    ed_jwk["x"] = AgentKey.generate(Algorithm.ED25519).public_jwk()["x"]
    with pytest.raises(ValueError, match="does not match"):
        AgentKey.from_jwk(ed_jwk)

    es_jwk = AgentKey.generate(Algorithm.ES384).private_jwk()
    es_jwk["x"] = AgentKey.generate(Algorithm.ES384).public_jwk()["x"]
    with pytest.raises(ValueError, match="does not match"):
        AgentKey.from_jwk(es_jwk)

    ml_jwk = AgentKey.generate(Algorithm.MLDSA65).private_jwk()
    ml_jwk["pub"] = AgentKey.generate(Algorithm.MLDSA65).public_jwk()["pub"]
    with pytest.raises(ValueError, match="does not match"):
        AgentKey.from_jwk(ml_jwk)


# ---------------------------------------------------------------- issuing


def test_dns_record() -> None:
    assert ISSUER.dns_name == "s1._colophon.acme.example"
    assert ISSUER.dns_record.startswith("v=COLOPHON0; k=ed25519; p=")
    assert ISSUER.revoked_record == "v=COLOPHON0; k=ed25519; p="
    assert revoked_dns_record() == "v=COLOPHON0; k=mldsa65; p="
    assert revoked_dns_record("es384") == "v=COLOPHON0; k=es384; p="

    ml_issuer = Issuer("acme.example", "s2", DomainKey.generate(Algorithm.MLDSA65))
    chunks = ml_issuer.dns_record_chunks
    assert len(chunks) > 1
    assert all(len(c) <= 255 for c in chunks)
    assert "".join(chunks) == ml_issuer.dns_record
    assert split_txt_record(ml_issuer.dns_record) == chunks


def test_issued_credential_reads_back() -> None:
    cred = Credential.parse(credential())
    assert cred.selector == "s1"
    assert cred.iss == "acme.example"
    assert cred.address == "maple-tiger-27@acme.example"
    assert cred.expires_at - cred.issued_at == 86400
    assert cred.agent_public_key == AGENT_KEY.public_bytes
    assert str(cred) == cred.token


def test_issue_canonicalises_the_address() -> None:
    cred = ISSUER.issue(
        sub="a1", address="Maple-Tiger-27@ACME.example", agent_key=AGENT_KEY, issued_at=ISSUED
    )
    assert cred.address == "maple-tiger-27@acme.example"
    assert cred.principal == Withheld()


@pytest.mark.parametrize(
    ("changes", "match"),
    [
        ({"sub": "has space"}, "sub"),
        ({"address": "agent@other.example"}, "at acme.example"),
        ({"address": "not an address"}, "subset"),
        ({"agent_key": b"short"}, "length"),
        ({"principal": Named("")}, "§5.3"),
        ({"scope": "x" * 281}, "scope"),
        ({"scope": "line\nbreak"}, "scope"),
        ({"lifetime": 86401}, "lifetime"),
        ({"lifetime": 0}, "lifetime"),
        ({"extensions": {"plain": 1}}, "colon"),
        ({"extensions": {"x:f": 1.5}}, "I-JSON"),
        ({"extensions": {1: 2}}, "colon"),
        ({"agent_key": b"\x01" + bytes(31)}, "not a valid ed25519"),  # the identity point
        ({"agent_key": b"\xff" * 31 + b"\x7f"}, "not a valid ed25519"),  # y = 2**255 - 1
        ({"agent_key": "not a key"}, "AgentKey"),
    ],
)
def test_issue_refuses(changes: dict[str, object], match: str) -> None:
    with pytest.raises(IssueError, match=match):
        credential(**changes)


def test_issue_checks_the_agent_key_before_signing(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_signing(*args: object) -> None:
        raise AssertionError("the domain key signed")

    monkeypatch.setattr(issuer, "sign_jws", no_signing)
    with pytest.raises(IssueError, match="not a valid ed25519"):
        credential(agent_key=b"\x01" + bytes(31))


def _token_without_iss() -> str:
    claims = {
        "sub": "maple-tiger-27",
        "from": "maple-tiger-27@acme.example",
        "cnf": {"jwk": {"crv": "Ed25519", "kty": "OKP", "x": AGENT_KEY.public_jwk()["x"]}},
        "principal": {"mode": "withheld"},
        "iat": ISSUED,
        "exp": ISSUED + 3600,
    }
    header = {"alg": "EdDSA", "kid": ISSUER.selector, "typ": "colophon-cred+jwt"}
    signing_input, signature = sign_jws(
        ISSUER.key.algorithm, ISSUER.key.private_key, header, jcs(claims)
    )
    return f"{signing_input}.{signature}"


def test_credential_without_iss_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="iss"):
        Credential.parse(_token_without_iss())
    with pytest.raises(SigningError):
        sign(_message(), credential=_token_without_iss(), agent_key=AGENT_KEY, signed_at=SIGNED)


def test_issuer_validates_host_and_selector() -> None:
    with pytest.raises(IssueError):
        Issuer("acme.example", "Bad_Selector", DomainKey.generate())
    with pytest.raises(IssueError):
        Issuer("localhost", "s1", DomainKey.generate())


def test_extension_claims_verify() -> None:
    token = credential(extensions={"example.com:tier": "gold"})
    signed = sign(_message(), credential=token, agent_key=AGENT_KEY, signed_at=SIGNED)
    assert isinstance(_verify(signed), Verified)


# ---------------------------------------------------------------- signing


def test_compose_sign_verify() -> None:
    signed = sign(_message(), credential=credential(), agent_key=AGENT_KEY, signed_at=SIGNED)
    verdict = _verify(signed)
    assert isinstance(verdict, Verified), verdict
    assert verdict.agent.scope is not None


def test_attachments_and_cc() -> None:
    message = _message(
        to=[],
        cc=["reservations+web@bistro.example"],
        reply_to=["Desk <desk@acme.example>"],
        attachments=[Attachment(b"a,b\n1,2\n", "text/csv", "t.csv")],
    )
    signed = sign(message, credential=credential(), agent_key=AGENT_KEY, signed_at=SIGNED)
    assert isinstance(_verify(signed), Verified)


def test_compose_refuses_nested_parts() -> None:
    with pytest.raises(ValueError, match="not allowed"):
        _message(attachments=[Attachment(b"", "message/rfc822", "m.eml")])


def test_lf_only_message() -> None:
    message = _message().replace(b"\r\n", b"\n")
    signed = sign(message, credential=credential(), agent_key=AGENT_KEY, signed_at=SIGNED)
    assert b"\r\n" not in signed
    assert isinstance(_verify(signed), Verified)


def test_random_nonces_differ() -> None:
    assert new_nonce() != new_nonce()
    assert len(new_nonce()) == 22


def test_two_signatures_of_one_message_are_not_replays() -> None:
    store = MemoryReplayStore()
    for _ in range(2):
        signed = sign(_message(), credential=credential(), agent_key=AGENT_KEY, signed_at=SIGNED)
        verdict = verify(signed, receipt(), resolver=resolver(), replay_store=store)
        assert isinstance(verdict, Verified)


def test_tampering_is_caught() -> None:
    signed = sign(_message(), credential=credential(), agent_key=AGENT_KEY, signed_at=SIGNED)
    tampered = signed.replace(b"table for 2", b"table for 9")
    assert tampered != signed
    assert _verify(tampered) == NotVerified(Reason.SIGNATURE_INVALID)


def test_late_arrival_is_expired() -> None:
    signed = sign(_message(), credential=credential(), agent_key=AGENT_KEY, signed_at=SIGNED)
    assert _verify(signed, arrival=ISSUED + 86400 + 7200 + 1).reason is Reason.CREDENTIAL_EXPIRED
    assert isinstance(_verify(signed, arrival=ARRIVED), Verified)


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"agent_key": AgentKey.generate()}, None),
        ({"signed_at": ISSUED - 301}, "credential_expired"),
        ({"signed_at": ISSUED + 86400 - 3600}, None),
        ({"nonce": "short"}, None),
        ({"credential": "a.b.c"}, "credential_invalid"),
    ],
)
def test_sign_refuses(kwargs: dict[str, object], reason: str | None) -> None:
    args: dict[str, object] = {
        "credential": credential(),
        "agent_key": AGENT_KEY,
        "signed_at": SIGNED,
        **kwargs,
    }
    with pytest.raises(SigningError) as info:
        sign(_message(), **args)  # type: ignore[arg-type]
    assert info.value.reason == reason


@pytest.mark.parametrize(
    ("message", "reason"),
    [
        (_message(sender="other@acme.example"), "from_mismatch"),
        (_message(to=[]), "not_addressed"),
        (
            b"From: maple-tiger-27@acme.example\r\nTo: a@b.example\r\nContent-Type: text/html\r\n"
            b"\r\n<p>hi</p>\r\n",
            "layout",
        ),
    ],
)
def test_sign_refuses_messages(message: bytes, reason: str) -> None:
    with pytest.raises(SigningError) as info:
        sign(message, credential=credential(), agent_key=AGENT_KEY, signed_at=SIGNED)
    assert info.value.reason == reason


def test_sign_refuses_a_signed_message() -> None:
    signed = sign(_message(), credential=credential(), agent_key=AGENT_KEY, signed_at=SIGNED)
    with pytest.raises(SigningError) as info:
        sign(signed, credential=credential(), agent_key=AGENT_KEY, signed_at=SIGNED)
    assert info.value.reason == "multiple_signatures"


def test_header_is_folded() -> None:
    signed = sign(_message(), credential=credential(), agent_key=AGENT_KEY, signed_at=SIGNED)
    head = signed.split(b"\r\n\r\n", 1)[0]
    assert all(len(line) <= 78 for line in head.split(b"\r\n"))
    assert signed.startswith(b"Colophon-Signature: v=0;\r\n c=")


@pytest.mark.parametrize(
    ("domain_alg", "agent_alg"),
    [
        (Algorithm.MLDSA65, Algorithm.MLDSA65),
        (Algorithm.MLDSA44, Algorithm.MLDSA44),
        (Algorithm.ES384, Algorithm.ES384),
        (Algorithm.ED25519, Algorithm.ED25519),
        (Algorithm.MLDSA65, Algorithm.ES384),
        (Algorithm.ES384, Algorithm.MLDSA44),
    ],
)
def test_end_to_end_all_algorithms(domain_alg: Algorithm, agent_alg: Algorithm) -> None:
    dom_key = DomainKey.generate(domain_alg)
    ag_key = AgentKey.generate(agent_alg)
    iss = Issuer("acme.example", "s1", dom_key)
    cred = iss.issue(
        sub="ag_pqc1",
        address="maple-tiger-27@acme.example",
        agent_key=ag_key.public_key,
        issued_at=ISSUED,
        principal=Named("Maria Ortiz"),
        scope="Books tables.",
    )
    assert cred.domain_algorithm is domain_alg
    assert cred.agent_algorithm is agent_alg
    signed = sign(_message(), credential=cred, agent_key=ag_key, signed_at=SIGNED)
    # Publish as chunked DNS TXT record
    dns_resolver = StaticResolver({iss.dns_name: ["".join(iss.dns_record_chunks)]})
    verdict = verify(signed, receipt(), resolver=dns_resolver, replay_store=MemoryReplayStore())
    assert isinstance(verdict, Verified), verdict
    assert verdict.domain_algorithm is domain_alg
    assert verdict.agent.key_algorithm is agent_alg
    assert verdict.agent.key_thumbprint == ag_key.thumbprint()
    assert verdict.domain_key == dom_key.public_bytes
    assert verdict.to_json()["domain_algorithm"] == domain_alg.value
    assert verdict.agent.to_json()["key_algorithm"] == agent_alg.value

    # Revoking the selector immediately returns key_revoked
    revoked_resolver = StaticResolver({iss.dns_name: [revoked_dns_record(domain_alg)]})
    revoked = verify(signed, receipt(), resolver=revoked_resolver, replay_store=MemoryReplayStore())
    assert revoked == NotVerified(Reason.KEY_REVOKED)
