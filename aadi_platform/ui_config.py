"""A company's look and feel (Aadi UI libraries): the same validation the web and mobile apps use, so a server and an app accept exactly the same settings.

Pure functions, no framework and no database: ``validate("tenant", config)`` returns every problem with a configuration (empty when valid). Presentation only:
what a person may DO is decided by roles and capabilities, never by this configuration. Unknown keys, values outside the allowed set and keys a layer may not
set are problems; an unknown rule type accepts nothing."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .ui_schema import SCHEMA

_COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")
MAX_BYTES = 4000


def _ok(rule: dict, v) -> bool:
    t = rule["type"]
    if t == "enum":
        return v in rule["values"] and not isinstance(v, bool)
    if t == "int":
        return isinstance(v, int) and not isinstance(v, bool) and rule.get("min", v) <= v <= rule.get("max", v)
    if t == "text":
        return isinstance(v, str) and 0 < len(v) <= rule["max"]
    if t == "color":
        return isinstance(v, str) and bool(_COLOR.match(v))
    if t == "font":
        return isinstance(v, str) and v in SCHEMA["approvedFonts"]
    if t == "https_url":
        if not isinstance(v, str) or not v or len(v) > rule["max"] or re.search(r"\s", v):
            return False
        try:
            u = urlsplit(v)
        except ValueError:
            return False
        return u.scheme == "https" and bool(u.hostname) and u.username is None and u.password is None
    return False


def flatten(obj, prefix=""):
    if not isinstance(obj, dict):
        return [(prefix, obj)]
    out = []
    for k, v in obj.items():
        out.extend(flatten(v, f"{prefix}.{k}" if prefix else str(k)))
    return out


def validate(layer: str, config) -> list[dict]:
    if config is None:
        return []
    if not isinstance(config, dict):
        return [{"path": "", "message": "A configuration must be an object."}]
    problems = []
    for path, value in flatten(config):
        entry = SCHEMA["settings"].get(path)
        if entry is None:
            problems.append({"path": path, "message": "Unknown setting."})
        elif layer not in entry["layers"]:
            problems.append({"path": path, "message": f"The {layer} layer may not set this."})
        elif not _ok(entry["rule"], value):
            problems.append({"path": path, "message": "Value not allowed."})
    return problems


def problems_text(problems: list[dict]) -> str:
    return "These settings are not allowed: " + "; ".join(f"{p['path'] or 'configuration'} ({p['message']})" for p in problems[:5])
