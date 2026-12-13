"""A product's SERVER calling Aadi Identity's own API: enrol or remove a person, read seats, the snapshot and the company's entitlements.

Authenticates with a short-lived Identity SERVICE TOKEN (audience ``identity``): a service client created by a platform administrator, one token per
company and action, cached and renewed before it expires. If a product secret is also given, it is the fallback while a product migrates. Generalised
from the clients in Project Tracker and Academics (same behaviour, same tests)."""
from __future__ import annotations

import logging
import threading
import time

import httpx

log = logging.getLogger("aadi_platform.identity")
RENEW_BEFORE_SECONDS = 60
ENTITLEMENT_TTL_SECONDS = 300


class IdentityClient:
    def __init__(self, base: str, service_id: str = "", service_secret: str = "", product_secret: str = "", http: httpx.Client | None = None,
                 correlation_id=lambda: ""):
        self.base = base.rstrip("/")
        self.service_id, self.service_secret, self.secret = service_id, service_secret, product_secret
        self.http = http or httpx.Client(timeout=10.0)
        self.correlation_id = correlation_id  # a function returning the current request's correlation id, passed on to Identity
        self._tokens: dict[tuple, tuple[str, float]] = {}
        self._entitlements: dict[str, tuple[dict, float]] = {}
        self._lock = threading.Lock()

    @property
    def token_mode(self) -> bool:
        return bool(self.service_id and self.service_secret)

    @property
    def enabled(self) -> bool:
        return bool(self.base and (self.secret or self.token_mode))

    def token(self, scope: str, tenant_id: str = "", audience: str = "identity") -> tuple[str | None, str]:
        """A cached service token, or (None, why not). ``audience`` is "identity" or a shared service key (e.g. "email"). ``tenant_id`` may be empty only for the snapshot scope."""
        key = (scope, tenant_id) if audience == "identity" else (scope, tenant_id, audience)
        with self._lock:
            got = self._tokens.get(key)
            if got and got[1] - time.monotonic() > RENEW_BEFORE_SECONDS:
                return got[0], ""
        data = {"grant_type": "client_credentials", "client_id": self.service_id, "client_secret": self.service_secret, "audience": audience, "scope": scope}
        if tenant_id:
            data["tenant_id"] = tenant_id
        try:
            r = self.http.post(f"{self.base}/token", data=data)
        except httpx.HTTPError:
            log.exception("identity unreachable (token)")
            return None, "Aadi Identity could not be reached."
        if r.status_code != 200:
            try:
                why = r.json().get("error_description") or r.json().get("error") or ""
            except ValueError:
                why = ""
            return None, why or f"Aadi Identity would not issue a token ({r.status_code})."
        body = r.json()
        with self._lock:
            self._tokens[key] = (body["access_token"], time.monotonic() + int(body.get("expires_in", 600)))
        return body["access_token"], ""

    def _headers(self, scope: str, tenant_id: str) -> tuple[dict | None, bool, str]:
        extra = {"X-Correlation-Id": self.correlation_id()} if self.correlation_id() else {}
        if self.token_mode:
            tok, why = self.token(scope, tenant_id)
            if tok:
                return {"Authorization": f"Bearer {tok}", **extra}, True, ""
            if not self.secret:
                return None, False, why
            log.warning("identity service token unavailable (%s); using the product secret", why)
        return {"Authorization": f"Bearer {self.secret}", **extra}, False, ""

    def _call(self, method: str, path: str, scope: str, tenant_id: str, body: dict | None = None, params: dict | None = None) -> dict:
        headers, v1, why = self._headers(scope, tenant_id)
        if headers is None:
            return {"ok": False, "status": 0, "message": why}
        if v1 and path.startswith("/api/") and not path.startswith("/api/v1/"):
            path = path.replace("/api/", "/api/v1/", 1)
        try:
            r = self.http.request(method, f"{self.base}{path}", json=body, params=params, headers=headers)
        except httpx.HTTPError:
            log.exception("identity unreachable")
            return {"ok": False, "status": 0, "message": "Aadi Identity could not be reached."}
        try:
            data = r.json()
        except ValueError:
            data = {}
        if r.status_code >= 400:
            detail = data.get("detail", "") if isinstance(data, dict) else ""
            return {"ok": False, "status": r.status_code, "message": detail if isinstance(detail, str) and detail else f"Aadi Identity refused ({r.status_code})."}
        return {"ok": True, "status": r.status_code, **data}

    def enrol(self, tenant_id: str, email: str, name: str = "", actor: str = "") -> dict:
        return self._call("POST", "/api/products/enrol", "identity:enrol", tenant_id, {"tenant_id": tenant_id, "email": email, "name": name, "actor": actor})

    def remove(self, tenant_id: str, email: str, actor: str = "") -> dict:
        return self._call("POST", "/api/products/remove", "identity:remove", tenant_id, {"tenant_id": tenant_id, "email": email, "actor": actor})

    def seats(self, tenant_id: str) -> dict:
        return self._call("GET", "/api/products/seats", "identity:seats", tenant_id, params={"tenant_id": tenant_id})

    def snapshot(self, product: str) -> dict:
        return self._call("GET", "/api/sync/snapshot", "identity:snapshot", "", params={"product": product})

    def entitlements(self, tenant_id: str) -> dict | None:
        """What the company may use of THIS product (plan, features, limits, seats). Cached 5 minutes; if Identity cannot answer the last known answer is
        returned (stale is better than locking people out); None only if there never was one."""
        now = time.monotonic()
        with self._lock:
            got = self._entitlements.get(tenant_id)
            if got and now - got[1] < ENTITLEMENT_TTL_SECONDS:
                return got[0]
        r = self._call("GET", "/api/v1/entitlements", "identity:entitlements", tenant_id, params={"tenant_id": tenant_id})
        with self._lock:
            if r.get("ok"):
                answer = {k: v for k, v in r.items() if k not in ("ok", "status")}
                self._entitlements[tenant_id] = (answer, now)
                return answer
            got = self._entitlements.get(tenant_id)
            return got[0] if got else None
