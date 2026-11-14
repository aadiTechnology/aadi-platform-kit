import hashlib
import json
import time
import urllib.parse

import httpx
import jwt
import pytest

from aadi_platform import events
from aadi_platform.oidc import RelyingParty, SignInError
from aadi_platform.tokens import TokenVerifier
from tests.conftest import ISSUER, b64u, mock_client

TX = "x" * 40
SECRET = "event-secret"


def make_rp(idp, fetch, token_handler):
    return RelyingParty(ISSUER, "demo-web", "http://app.test/auth/callback", TX, "demo", http=mock_client(token_handler), verifier=TokenVerifier(ISSUER, "demo-web", fetch=fetch))


def idp_token_endpoint(idp, **over):
    """A pretend /token: returns an ID token (aud = client id) and an access token (aud = product key) for one person."""
    seen = {}

    def handler(req: httpx.Request):
        form = dict(urllib.parse.parse_qsl(req.content.decode()))
        seen.update(form)
        base = {"sub": "u1", "email": "Ann@Example.com", "name": "Ann", "tid": "t1", "tenant_slug": "acme", "sid": "s1", "ep": 0}
        idt = idp.token({**base, "aud": "demo-web", "nonce": seen["_nonce"]} if "_nonce" in seen else {**base, "aud": "demo-web"})
        return httpx.Response(200, json={"id_token": over.get("id_token", idt), "access_token": over.get("access_token", idp.token({**base, "aud": "demo"})), "token_type": "Bearer"})
    handler.seen = seen
    return handler


def begin(rp):
    url, tx = rp.begin("t1")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
    return q, tx


# ---- OIDC ----
def test_begin_builds_a_pkce_request_and_a_signed_transaction(idp, fetch):
    rp = make_rp(idp, fetch, lambda r: httpx.Response(500))
    q, tx = begin(rp)
    assert q["response_type"] == "code" and q["code_challenge_method"] == "S256" and q["tenant"] == "t1" and q["client_id"] == "demo-web"
    t = jwt.decode(tx, TX, algorithms=["HS256"])
    assert q["state"] == t["s"] and q["nonce"] == t["n"] and q["code_challenge"] == b64u(hashlib.sha256(t["v"].encode()).digest())
    assert q["redirect_uri"] == "http://app.test/auth/callback"


def test_a_complete_sign_in_returns_a_verified_identity(idp, fetch):
    h = idp_token_endpoint(idp)
    rp = make_rp(idp, fetch, h)
    q, tx = begin(rp)
    h.seen["_nonce"] = q["nonce"]
    who = rp.finish("the-code", q["state"], tx)
    assert (who.sub, who.tenant_id, who.tenant_slug, who.email, who.name, who.session_id) == ("u1", "t1", "acme", "ann@example.com", "Ann", "s1")
    assert h.seen["grant_type"] == "authorization_code" and h.seen["code"] == "the-code" and h.seen["redirect_uri"] == "http://app.test/auth/callback"
    t = jwt.decode(tx, TX, algorithms=["HS256"])
    assert h.seen["code_verifier"] == t["v"]  # PKCE: the verifier goes to Identity only now


def test_every_way_to_fake_a_callback_is_refused(idp, fetch):
    h = idp_token_endpoint(idp)
    rp = make_rp(idp, fetch, h)
    q, tx = begin(rp)
    h.seen["_nonce"] = q["nonce"]
    for kwargs, reason in (({"code": "c", "state": "wrong", "tx_cookie": tx}, "state"), ({"code": "", "state": q["state"], "tx_cookie": tx}, "state"),
                           ({"code": "c", "state": q["state"], "tx_cookie": "garbage"}, "expired"), ({"code": "c", "state": q["state"], "tx_cookie": ""}, "expired"),
                           ({"code": "c", "state": q["state"], "tx_cookie": tx, "error": "access_denied"}, "denied")):
        with pytest.raises(SignInError) as e:
            rp.finish(**kwargs)
        assert e.value.reason == reason, kwargs
    old = jwt.encode({"v": "x", "s": q["state"], "n": q["nonce"], "exp": int(time.time()) - 1}, TX, algorithm="HS256")
    with pytest.raises(SignInError) as e:
        rp.finish("c", q["state"], old)
    assert e.value.reason == "expired"
    other = jwt.encode({"v": "x", "s": q["state"], "n": q["nonce"], "exp": int(time.time()) + 600}, "y" * 40, algorithm="HS256")
    with pytest.raises(SignInError):  # a transaction not signed by this product
        rp.finish("c", q["state"], other)


def test_wrong_nonce_audience_or_person_in_the_tokens_is_refused(idp, fetch):
    base = {"sub": "u1", "tid": "t1", "email": "a@x.com", "name": "A", "sid": "s"}
    rp_args = (idp, fetch)
    q, tx = begin(make_rp(*rp_args, lambda r: httpx.Response(500)))
    cases = {
        "nonce": {"id_token": idp.token({**base, "aud": "demo-web", "nonce": "not-it"}), "access_token": idp.token({**base, "aud": "demo"})},
        "audience": {"id_token": idp.token({**base, "aud": "another-client", "nonce": q["nonce"]}), "access_token": idp.token({**base, "aud": "demo"})},
        "access audience": {"id_token": idp.token({**base, "aud": "demo-web", "nonce": q["nonce"]}), "access_token": idp.token({**base, "aud": "someone-else"})},
        "different person": {"id_token": idp.token({**base, "aud": "demo-web", "nonce": q["nonce"]}), "access_token": idp.token({**base, "sub": "u2", "aud": "demo"})},
        "different company": {"id_token": idp.token({**base, "aud": "demo-web", "nonce": q["nonce"]}), "access_token": idp.token({**base, "tid": "t2", "aud": "demo"})},
        "no company": {"id_token": idp.token({**{k: v for k, v in base.items() if k != "tid"}, "aud": "demo-web", "nonce": q["nonce"]}), "access_token": idp.token({**{k: v for k, v in base.items() if k != "tid"}, "aud": "demo"})},
    }
    for name, tokens in cases.items():
        rp = make_rp(idp, fetch, lambda r, t=tokens: httpx.Response(200, json=t))
        with pytest.raises(SignInError) as e:
            rp.finish("c", q["state"], tx)
        assert e.value.reason == "token", name


def test_identity_refusing_or_unreachable(idp, fetch):
    q, tx = begin(make_rp(idp, fetch, lambda r: httpx.Response(500)))
    with pytest.raises(SignInError) as e:
        make_rp(idp, fetch, lambda r: httpx.Response(400, json={"error": "invalid_grant"})).finish("c", q["state"], tx)
    assert e.value.reason == "token"

    def boom(r):
        raise httpx.ConnectError("down")
    with pytest.raises(SignInError) as e:
        make_rp(idp, fetch, boom).finish("c", q["state"], tx)
    assert e.value.reason == "identity"


def test_a_weak_transaction_secret_is_rejected_and_logout_url_is_built(idp, fetch):
    with pytest.raises(ValueError):
        RelyingParty(ISSUER, "c", "http://a/cb", "short", "demo")
    rp = make_rp(idp, fetch, lambda r: httpx.Response(500))
    assert rp.logout_url("http://app.test/").startswith(f"{ISSUER}/logout?") and "client_id=demo-web" in rp.logout_url("http://app.test/")


# ---- events ----
def body(eid="e1", kind="membership.suspended"):
    return json.dumps({"id": eid, "type": kind, "at": "2026-11-14T00:00:00Z"}, separators=(",", ":"))


def receiver(seen_ids=None, handlers=None):
    seen = seen_ids if seen_ids is not None else set()

    def was_seen(i):
        dup = i in seen
        seen.add(i)
        return dup
    return events.EventReceiver(SECRET, was_seen, handlers)


def test_signature_roundtrip_and_tampering():
    b = body()
    h = events.signature_header(SECRET, b)
    assert events.signature_ok(h, b, SECRET)
    assert not events.signature_ok(h, b + " ", SECRET)  # body changed
    assert not events.signature_ok(h, b, "other-secret")
    for bad in (None, "", "garbage", "t=1", "v1=abc", "t=x,v1=y"):
        assert not events.signature_ok(bad, b, SECRET)


def test_stale_and_future_deliveries_are_refused():
    b = body()
    assert not events.signature_ok(events.signature_header(SECRET, b, now=int(time.time()) - 301), b, SECRET)
    assert not events.signature_ok(events.signature_header(SECRET, b, now=int(time.time()) + 301), b, SECRET)
    assert events.signature_ok(events.signature_header(SECRET, b, now=int(time.time()) - 290), b, SECRET)


def test_receiver_applies_once_and_ignores_repeats_and_unknown_types():
    applied = []
    r = receiver(handlers={"membership.suspended": lambda ev: applied.append(ev["id"]) or "applied"})
    b = body("e1")
    h = events.signature_header(SECRET, b)
    assert r.handle(b, h) == {"event": "e1", "result": "applied"}
    assert r.handle(b, h) == {"event": "e1", "result": "duplicate"} and applied == ["e1"]
    b2 = body("e2", "something.new")
    assert r.handle(b2, events.signature_header(SECRET, b2))["result"] == "ignored"


def test_receiver_refuses_unsigned_and_malformed():
    r = receiver()
    with pytest.raises(events.EventError) as e:
        r.handle(body(), "t=1,v1=bad")
    assert e.value.status == 401
    for raw in ("not json", "[]", json.dumps({"type": "x"})):
        with pytest.raises(events.EventError) as e:
            r.handle(raw, events.signature_header(SECRET, raw))
        assert e.value.status == 400
    with pytest.raises(ValueError):
        events.EventReceiver("", lambda i: False)
