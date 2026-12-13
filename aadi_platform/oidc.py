"""Sign-in through Aadi Identity as a relying party: OpenID Connect authorization code with PKCE (S256). Framework-agnostic.

The product's routes do three things with this class:
  start:    ``url, tx = rp.begin(tenant)``  -> redirect the browser to ``url`` and keep ``tx`` in a short HttpOnly cookie (path of the callback)
  callback: ``who = rp.finish(code, state, tx)``  -> a verified identity: person (``sub``, email, name), company (``tid``, slug), session id
  then:     the PRODUCT maps ``sub``/``tid`` to its own person and company (link columns or Identity ids), REFUSES unknown people, never creates
            a person, role or company from a token, and hands out its own normal session.
Generalised from Project Tracker's routers/sso.py and Academics' oidc.py."""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
import urllib.parse
from dataclasses import dataclass

import httpx
import jwt

from .tokens import TokenError, TokenVerifier

TX_MINUTES = 10


class SignInError(Exception):
    """Why a sign-in could not be completed: ``reason`` is one of expired, state, denied, token, identity."""

    def __init__(self, reason: str, message: str = ""):
        super().__init__(message or reason)
        self.reason = reason


@dataclass(frozen=True)
class Identity:
    sub: str  # Identity's user id
    tenant_id: str  # Identity's company id (tid)
    tenant_slug: str
    email: str
    name: str
    session_id: str
    epoch: int
    claims: dict


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class RelyingParty:
    def __init__(self, issuer: str, client_id: str, redirect_uri: str, tx_secret: str, product_key: str, client_secret: str = "", http: httpx.Client | None = None,
                 verifier: TokenVerifier | None = None, also_accept_issuers: tuple[str, ...] | list[str] = ()):
        if len(tx_secret) < 32:
            raise ValueError("tx_secret must be at least 32 characters")
        self.issuer, self.client_id, self.redirect_uri = issuer.rstrip("/"), client_id, redirect_uri
        self.tx_secret, self.product_key, self.client_secret = tx_secret, product_key, client_secret
        self.http = http or httpx.Client(timeout=15.0)
        self.verifier = verifier or TokenVerifier(self.issuer, client_id, also_accept=also_accept_issuers)

    # ---- step 1 ----
    def begin(self, tenant: str = "") -> tuple[str, str]:
        verifier, state, nonce = secrets.token_urlsafe(48), secrets.token_urlsafe(16), secrets.token_urlsafe(10)
        q = {"response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri, "scope": "openid profile email", "state": state, "nonce": nonce,
             "code_challenge": _b64u(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"}
        if tenant:
            q["tenant"] = tenant
        tx = jwt.encode({"v": verifier, "s": state, "n": nonce, "exp": int(time.time()) + TX_MINUTES * 60}, self.tx_secret, algorithm="HS256")
        return f"{self.issuer}/authorize?{urllib.parse.urlencode(q)}", tx

    # ---- step 2 ----
    def finish(self, code: str, state: str, tx_cookie: str, error: str = "") -> Identity:
        if error:
            raise SignInError("denied", error)
        try:
            tx = jwt.decode(tx_cookie or "", self.tx_secret, algorithms=["HS256"])
        except jwt.PyJWTError as exc:
            raise SignInError("expired", "the sign-in took too long or was not started here") from exc
        if not code or not secrets.compare_digest(state or "", tx["s"]):
            raise SignInError("state", "the sign-in response does not belong to this browser")
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri, "code_verifier": tx["v"], "client_id": self.client_id}
        if self.client_secret:
            data["client_secret"] = self.client_secret
        try:
            r = self.http.post(f"{self.issuer}/token", data=data)
        except httpx.HTTPError as exc:
            raise SignInError("identity", "Aadi Identity could not be reached") from exc
        if r.status_code != 200:
            raise SignInError("token", f"Aadi Identity refused the code ({r.status_code})")
        body = r.json()
        try:
            idc = self.verifier.verify(body["id_token"], audience=self.client_id, nonce=tx["n"])
            acc = self.verifier.verify(body["access_token"], audience=self.product_key)  # the access token is for the PRODUCT
        except (TokenError, KeyError) as exc:
            raise SignInError("token", str(exc)) from exc
        if idc["sub"] != acc["sub"] or idc.get("tid") != acc.get("tid") or not idc.get("tid"):
            raise SignInError("token", "the two tokens do not describe the same person and company")
        return Identity(sub=idc["sub"], tenant_id=idc["tid"], tenant_slug=idc.get("tenant_slug", ""), email=(idc.get("email") or "").lower(), name=idc.get("name", ""),
                        session_id=idc.get("sid", ""), epoch=int(idc.get("ep", 0)), claims=idc)

    def logout_url(self, post_logout_redirect_uri: str) -> str:
        return f"{self.issuer}/logout?" + urllib.parse.urlencode({"client_id": self.client_id, "post_logout_redirect_uri": post_logout_redirect_uri})
