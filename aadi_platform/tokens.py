"""Verifying Aadi Identity tokens (RFC 9068 style JWT access tokens and OpenID Connect ID tokens, RS256).

A product or service trusts only: a signature from a key published at Identity's JWKS address, the configured issuer, the audience it expects, an
unexpired token. JWKS is cached and refetched when a token names an unknown key (rotation), at most once per ``refetch_seconds``. Never "none",
never HMAC. Generalised from the Video Engine's verifier (engine/tokens.py), which is the reference."""
from __future__ import annotations

import json
import logging
import threading
import time
import urllib.request
from typing import Callable

import jwt

log = logging.getLogger("aadi_platform.tokens")


class TokenError(Exception):
    """The token is missing, expired or not valid for this audience. ``retryable`` is True when Identity could not be reached to check."""

    def __init__(self, message: str, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


def fetch_jwks(url: str) -> dict:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "application/json"}), timeout=5) as r:  # noqa: S310
        return json.loads(r.read())


class TokenVerifier:
    def __init__(self, issuer: str, audience: str, jwks_url: str | None = None, fetch: Callable[[str], dict] = fetch_jwks, cache_seconds: float = 600.0,
                 refetch_seconds: float = 30.0, leeway: int = 30, also_accept: tuple[str, ...] | list[str] = ()):
        self.issuer = issuer.rstrip("/")
        # During an issuer move the old address is accepted too (a token's `iss` may be either). Empty = only the configured issuer.
        self.accepted_issuers = [self.issuer, *(i.strip().rstrip("/") for i in also_accept if i and i.strip())]
        self.audience = audience
        self.jwks_url = jwks_url or f"{self.issuer}/.well-known/jwks.json"
        self._fetch, self.cache_seconds, self.refetch_seconds, self.leeway = fetch, cache_seconds, refetch_seconds, leeway
        self._keys: dict[str, object] = {}
        self._loaded_at = 0.0
        self._lock = threading.Lock()

    def _load(self) -> None:
        try:
            doc = self._fetch(self.jwks_url)
        except Exception as exc:  # noqa: BLE001
            log.error("could not fetch the Identity signing keys: %s", exc)
            if not self._keys:
                raise TokenError("Cannot reach the identity service to check the token.", retryable=True) from exc
            self._loaded_at = time.monotonic() - self.cache_seconds + self.refetch_seconds  # keep the old keys, retry soon
            return
        self._keys = {j["kid"]: jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(j)) for j in doc.get("keys", []) if j.get("kty") == "RSA" and j.get("kid")}
        self._loaded_at = time.monotonic()

    def _key(self, kid: str):
        with self._lock:
            if not self._keys or time.monotonic() - self._loaded_at > self.cache_seconds:
                self._load()
            if kid not in self._keys and time.monotonic() - self._loaded_at > self.refetch_seconds:
                self._load()  # a rotated key
            return self._keys.get(kid)

    def verify(self, token: str, audience: str | None = None, nonce: str | None = None, require_service: bool = False) -> dict:
        """The claims of a valid token. ``require_service`` insists on a service token (typ at+jwt with a company and a client id)."""
        bad = TokenError("The token is missing, expired or not valid for this service.")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise bad from exc
        if header.get("alg") != "RS256" or not header.get("kid"):
            raise bad
        key = self._key(header["kid"])
        if key is None:
            raise bad
        try:
            claims = jwt.decode(token, key, algorithms=["RS256"], issuer=self.accepted_issuers, audience=audience or self.audience, leeway=self.leeway,
                                options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        except jwt.PyJWTError as exc:
            raise bad from exc
        if nonce is not None and claims.get("nonce") != nonce:
            raise TokenError("The sign-in response does not match the request (nonce).")
        if require_service and (header.get("typ") != "at+jwt" or not claims.get("client_id") or not claims.get("tenant_id")):
            raise bad
        return claims
