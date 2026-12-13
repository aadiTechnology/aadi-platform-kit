import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from aadi_platform.tokens import TokenError, TokenVerifier
from tests.conftest import ISSUER, Idp, pem


def verifier(fetch, **kw):
    return TokenVerifier(ISSUER, "video-engine", fetch=fetch, **kw)


def svc(idp, **over):
    return idp.token({"sub": "c1", "aud": "video-engine", "client_id": "c1", "tenant_id": "t1", "scope": "video:read", **over}, typ="at+jwt")


def test_a_valid_service_token_is_accepted(idp, fetch):
    c = verifier(fetch).verify(svc(idp), require_service=True)
    assert c["tenant_id"] == "t1" and c["scope"] == "video:read"


def test_wrong_issuer_audience_expiry_are_refused(idp, fetch):
    v = verifier(fetch)
    for t in (idp.token({"sub": "x", "aud": "other"}), idp.token({"sub": "x", "aud": "video-engine", "iss": "https://evil"}),
              idp.token({"sub": "x", "aud": "video-engine"}, minutes=-5)):
        with pytest.raises(TokenError):
            v.verify(t)


def test_tampered_garbage_alg_none_and_hmac_are_refused(idp, fetch):
    v = verifier(fetch)
    good = svc(idp)
    for t in (good + "x", "a.b.c", "", jwt.encode({"aud": "video-engine"}, key=None, algorithm="none"),
              jwt.encode({"aud": "video-engine", "iss": ISSUER, "sub": "x", "exp": int(time.time()) + 60, "iat": 1}, "secret" * 8, algorithm="HS256", headers={"kid": "k1"})):
        with pytest.raises(TokenError):
            v.verify(t)


def test_a_token_signed_by_another_key_is_refused(idp, fetch):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(TokenError):
        verifier(fetch).verify(idp.token({"sub": "x", "aud": "video-engine"}, key=other))


def test_user_tokens_are_not_service_tokens(idp, fetch):
    user = idp.token({"sub": "u", "aud": "video-engine"})  # no at+jwt type, no company or client
    v = verifier(fetch)
    assert v.verify(user)["sub"] == "u"
    with pytest.raises(TokenError):
        v.verify(user, require_service=True)
    with pytest.raises(TokenError):
        v.verify(svc(idp, tenant_id=""), require_service=True)


def test_nonce_is_checked_when_given(idp, fetch):
    t = idp.token({"sub": "u", "aud": "video-engine", "nonce": "n1"})
    assert verifier(fetch).verify(t, nonce="n1")["nonce"] == "n1"
    with pytest.raises(TokenError):
        verifier(fetch).verify(t, nonce="n2")


def test_keys_are_cached_and_a_rotated_key_is_picked_up(fetch):
    idp1 = Idp("k1")
    docs = {"d": idp1.jwks()}
    calls = []

    def f(url):
        calls.append(1)
        return docs["d"]
    v = TokenVerifier(ISSUER, "video-engine", fetch=f, refetch_seconds=0)
    v.verify(idp1.token({"sub": "x", "aud": "video-engine"}))
    v.verify(idp1.token({"sub": "x", "aud": "video-engine"}))
    assert len(calls) == 1  # cached
    idp2 = Idp("k2")  # rotation: Identity publishes both keys, signs with the new one
    docs["d"] = {"keys": idp1.jwks()["keys"] + idp2.jwks()["keys"]}
    v.verify(idp2.token({"sub": "x", "aud": "video-engine"}))
    assert len(calls) == 2
    with pytest.raises(TokenError):  # a key nobody published
        v.verify(Idp("k9").token({"sub": "x", "aud": "video-engine"}))


def test_refetch_is_rate_limited(idp):
    calls = []

    def f(url):
        calls.append(1)
        return idp.jwks()
    v = TokenVerifier(ISSUER, "video-engine", fetch=f, refetch_seconds=3600)
    v.verify(svc(idp))
    for _ in range(5):
        with pytest.raises(TokenError):
            v.verify(Idp("unknown").token({"sub": "x", "aud": "video-engine"}))
    assert len(calls) == 1  # an attacker sending unknown key ids cannot make us hammer Identity


def test_identity_down_with_no_keys_is_retryable_and_with_keys_keeps_working(idp):
    def down(url):
        raise OSError("down")
    with pytest.raises(TokenError) as e:
        TokenVerifier(ISSUER, "video-engine", fetch=down).verify(svc(idp))
    assert e.value.retryable
    state = {"up": True}

    def flaky(url):
        if not state["up"]:
            raise OSError("down")
        return idp.jwks()
    v = TokenVerifier(ISSUER, "video-engine", fetch=flaky, cache_seconds=0)
    v.verify(svc(idp))
    state["up"] = False
    assert v.verify(svc(idp))["sub"] == "c1"  # the old keys are kept while Identity is unreachable


def test_an_issuer_move_accepts_both_addresses_and_still_refuses_others(idp, fetch):
    """ADR-014: during the move, tokens signed with the old issuer and the new one are both accepted; anything else is refused."""
    old, new = "https://id.old.test", "https://id.new.test"
    v = TokenVerifier(new, "video-engine", fetch=fetch, also_accept=[old, " ", ""])
    assert v.accepted_issuers == [new, old]
    for iss in (old, new, old + "/"[:0]):
        c = v.verify(idp.token({"sub": "x", "aud": "video-engine", "iss": iss}))
        assert c["iss"] == iss
    with pytest.raises(TokenError):
        v.verify(idp.token({"sub": "x", "aud": "video-engine", "iss": "https://evil.test"}))


def test_without_also_accept_only_the_configured_issuer_is_trusted(idp, fetch):
    v = TokenVerifier("https://id.new.test", "video-engine", fetch=fetch)
    assert v.accepted_issuers == ["https://id.new.test"]
    with pytest.raises(TokenError):
        v.verify(idp.token({"sub": "x", "aud": "video-engine", "iss": "https://id.old.test"}))
