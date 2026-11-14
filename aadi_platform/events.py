"""Receiving Identity's change events (membership.*, user.*, subscription.changed, tenant.status_changed) safely.

Identity signs each delivery: header ``X-Aadi-Signature: t=<unix>,v1=<hex>`` where hex = HMAC-SHA256(secret, f"{t}.{raw body}"). A receiver must
(1) check the signature and that the timestamp is within five minutes, (2) ignore an event id it has already seen, (3) apply it idempotently, and
(4) only ever RESTRICT from a reconcile, never restore. This module does 1 and 2; the product does 3 and 4 with its own rules.
Generalised from Project Tracker's identity_sync.py."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Callable

TOLERANCE_SECONDS = 300
HEADER = "X-Aadi-Signature"


class EventError(Exception):
    """Reject the delivery. ``status`` is the HTTP code to answer with."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def sign(secret: str, timestamp: int, body: str) -> str:
    return hmac.new(secret.encode(), f"{timestamp}.{body}".encode(), hashlib.sha256).hexdigest()


def signature_header(secret: str, body: str, now: int | None = None) -> str:
    """What Identity sends (used by tests and by services that emit events in the same format)."""
    ts = int(now if now is not None else time.time())
    return f"t={ts},v1={sign(secret, ts, body)}"


def signature_ok(header: str | None, body: str, secret: str, now: float | None = None) -> bool:
    try:
        parts = dict(p.split("=", 1) for p in (header or "").split(","))
        ts, sig = int(parts["t"]), parts["v1"]
    except (ValueError, KeyError):
        return False
    if abs((now if now is not None else time.time()) - ts) > TOLERANCE_SECONDS:
        return False
    return hmac.compare_digest(sig, sign(secret, ts, body))


class EventReceiver:
    """``seen(event_id) -> bool`` must record the id and say whether it was already there (store it in the product's database, in the same transaction
    as the change). ``handlers`` maps an event type to a function(event) -> str."""

    def __init__(self, secret: str, seen: Callable[[str], bool], handlers: dict[str, Callable[[dict], str]] | None = None):
        if not secret:
            raise ValueError("an event secret is required")
        self.secret, self.seen, self.handlers = secret, seen, handlers or {}

    def handle(self, raw_body: str, header: str | None, now: float | None = None) -> dict:
        if not signature_ok(header, raw_body, self.secret, now):
            raise EventError("bad or stale signature", 401)
        try:
            ev = json.loads(raw_body)
            event_id, kind = ev["id"], ev["type"]
        except (ValueError, KeyError, TypeError) as exc:
            raise EventError("not an Identity event", 400) from exc
        if self.seen(event_id):
            return {"event": event_id, "result": "duplicate"}
        fn = self.handlers.get(kind)
        return {"event": event_id, "result": fn(ev) if fn else "ignored"}
