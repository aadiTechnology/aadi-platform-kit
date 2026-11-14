"""Live conformance checks: does a running Aadi Identity behave the way the kit (and every product built on it) expects?
Run them against staging before a product or kit release:  ``python -m aadi_platform.conformance <issuer> <service_client_id> <secret> <tenant_id>``
Not copied into products (tools/vendor.py skips this file)."""
from __future__ import annotations

import sys

import httpx

from .identity_client import IdentityClient
from .tokens import TokenError, TokenVerifier


def run(issuer: str, service_id: str, service_secret: str, tenant_id: str, http: httpx.Client | None = None) -> list[tuple[str, bool, str]]:
    issuer = issuer.rstrip("/")
    http = http or httpx.Client(timeout=15)
    out: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        out.append((name, bool(ok), detail))

    d = http.get(f"{issuer}/.well-known/openid-configuration").json()
    check("discovery: issuer matches", d.get("issuer") == issuer, str(d.get("issuer")))
    check("discovery: authorization code + PKCE S256 + client_credentials", "S256" in d.get("code_challenge_methods_supported", []) and "client_credentials" in d.get("grant_types_supported", []))
    jwks = http.get(d["jwks_uri"]).json()
    check("JWKS publishes RS256 keys with key ids", bool(jwks.get("keys")) and all(k.get("kid") and k.get("alg") == "RS256" for k in jwks["keys"]), f"{len(jwks.get('keys', []))} key(s)")

    client = IdentityClient(issuer, service_id, service_secret, http=http)
    tok, why = client.token("identity:entitlements", tenant_id)
    check("service token is issued for audience identity", tok is not None, why)
    if tok:
        try:
            claims = TokenVerifier(issuer, "identity").verify(tok, require_service=True)
            check("the kit's verifier accepts it (signature, issuer, audience, service type)", claims["tenant_id"] == tenant_id and "identity:entitlements" in claims["scope"].split())
        except TokenError as e:
            check("the kit's verifier accepts it", False, str(e))
        try:
            TokenVerifier(issuer, "video-engine").verify(tok)
            check("a token for audience identity is refused by another audience", False)
        except TokenError:
            check("a token for audience identity is refused by another audience", True)
    bad = IdentityClient(issuer, service_id, "wrong-secret", http=http).token("identity:entitlements", tenant_id)[0]
    check("a wrong client secret gets no token", bad is None)
    ent = client.entitlements(tenant_id)
    check("entitlements answer has the agreed shape", ent is not None and {"entitled", "plan", "features", "limits", "seats"} <= set(ent), str(sorted(ent or {})))
    h = http.get(f"{issuer}/health", headers={"X-Correlation-Id": "conformance-1"})
    check("X-Correlation-Id is echoed", h.headers.get("x-correlation-id") == "conformance-1")
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__)
        return 2
    results = run(*argv)
    for name, ok, detail in results:
        print(("PASS  " if ok else "FAIL  ") + name + (f"  ({detail})" if detail and not ok else ""))
    failed = [n for n, ok, _ in results if not ok]
    print("\nCONFORMANT" if not failed else f"\nNOT CONFORMANT: {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
