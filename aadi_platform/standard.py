"""The Aadi Service Standard's error envelope, correlation id and JSON logging. No web framework is imported: a product wires these into its own.

Error envelope (Aadi_Service_Standard_v1.md section 4.5, as the Video Engine already does):  {"error": {"code", "message", "details"}, "correlation_id"}.
No stack traces. 404 for anything outside the caller's company."""
from __future__ import annotations

import json
import logging
import uuid
from contextvars import ContextVar

HEADER = "X-Correlation-Id"
_current: ContextVar[str] = ContextVar("aadi_correlation_id", default="")


def correlation_id_from(headers) -> str:
    """The id sent by the caller (trimmed) or a new one. ``headers`` is any mapping, case-insensitive or not."""
    got = ""
    for k in (HEADER, HEADER.lower()):
        try:
            got = headers.get(k) or got
        except AttributeError:
            break
    return (got or "")[:64] or uuid.uuid4().hex


def set_correlation_id(value: str) -> None:
    _current.set(value)


def current_correlation_id() -> str:
    return _current.get()


def error_body(code: str, message: str, details: list | None = None, correlation_id: str | None = None) -> dict:
    return {"error": {"code": code, "message": message, "details": details or []}, "correlation_id": correlation_id or current_correlation_id()}


class JsonFormatter(logging.Formatter):
    """One JSON object per line: ts, level, service, logger, message, correlation_id, plus any ``extra`` fields. Never put tokens or passwords in a message."""

    RESERVED = set(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}

    def __init__(self, service: str):
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        out = {"ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"), "level": record.levelname, "service": self.service, "logger": record.name,
               "message": record.getMessage(), "correlation_id": current_correlation_id()}
        out.update({k: v for k, v in record.__dict__.items() if k not in self.RESERVED and not k.startswith("_")})
        if record.exc_info:
            out["exception"] = self.formatException(record.exc_info).splitlines()[-1]  # the last line only: no stack in logs shipped elsewhere
        return json.dumps(out, default=str)


def setup_json_logging(service: str, level: int = logging.INFO) -> None:
    h = logging.StreamHandler()
    h.setFormatter(JsonFormatter(service))
    root = logging.getLogger()
    root.handlers[:] = [h]
    root.setLevel(level)
