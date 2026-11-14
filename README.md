# aadi-platform-kit

The small, boring code every Aadi product and service shares to talk to **Aadi Identity**. No business logic, no web framework, no database. Pinned into each product with checksums (same method as `aadi-org-kit`), so a product build never needs this repository.

Version 0.1.0 (see `aadi_platform/__init__.py`). Decisions: ADR-015 (vendored kit), ADR-004 (Native and Adapter patterns), Service Standard sections 2, 4, 6 and 10.

| Module | What it is | Generalised from |
|---|---|---|
| `tokens.py` | `TokenVerifier`: RS256 only, issuer, audience, expiry, JWKS cached with key rotation and a refetch rate limit, service-token type check | Video Engine `engine/tokens.py` |
| `oidc.py` | `RelyingParty`: PKCE start, state, nonce, code exchange, ID-token and access-token verification, "same person and company" check | Tracker `routers/sso.py`, Academics `oidc.py` |
| `events.py` | Signature check (HMAC, 5-minute window), `EventReceiver` (idempotent by event id) | Tracker `identity_sync.py` |
| `identity_client.py` | A product's server calling Identity: enrol, remove, seats, snapshot, entitlements. Service token per company and action, secret fallback, cache | Tracker and Academics `identity_client.py` |
| `standard.py` | Error envelope, correlation id, JSON logs | Service Standard section 4 and 6 |
| `vendoring.py`, `tools/vendor.py` | Install a pinned copy and verify it was not edited | `aadi-org-kit` |
| `conformance.py` | Live checks of a running Identity (not vendored into products) | new |

## Use

```bash
python tools/vendor.py install --into <product repo>      # creates <product>/aadi_platform/ + KIT_MANIFEST.json
python tools/vendor.py verify  --into <product repo>      # exit 1 if the copy was edited
python -m aadi_platform.conformance <issuer> <service_client_id> <secret> <company_id>    # live check of an Identity
```
A product's tests should assert `vendoring.verify("aadi_platform") == []` (the template does).

## Rules for changing the kit
1. No business logic and no framework imports. If a change needs either, it belongs in the product.
2. Every change needs a test, and a mutation check for anything security-related (remove the check, see a test fail). The 28 tests here were mutation-checked on the sign-in, event and token paths.
3. Bump `VERSION`, run the tests, run the conformance against staging, then update each product with `vendor.py install`.
4. Size: under 2,000 lines (a test enforces it). If it grows, review what should leave.

## Tests
`pip install -e ".[dev]"` then `pytest` (28 tests, offline, a pretend Identity). The live conformance is separate because it needs a running Identity.

## Status
Created in sprint P2-S6 (2026-11-14). **Not yet adopted by Tracker or Academics** (deliberate: replacing their live sign-in code was not worth the risk in this sprint; their clients already share the same logic and tests). Adopt per product with the full product suite green. The repository has no GitHub remote yet (owner step: create `aadiTechnology/aadi-platform-kit` and push).
