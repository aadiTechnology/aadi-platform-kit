import json
import logging
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from aadi_platform import VERSION, standard, vendoring
from aadi_platform.identity_client import IdentityClient

BASE = "http://identity.test"
ROOT = Path(__file__).resolve().parents[1]


class Fake:
    def __init__(self, token_status=200, expires_in=600):
        self.calls, self.token_status, self.expires_in, self.n, self.reads = [], token_status, expires_in, 0, 0

    def __call__(self, req: httpx.Request):
        self.calls.append((req.method, req.url.path, dict(req.headers), req.content.decode(), str(req.url.query)))
        if req.url.path == "/token":
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"error": "access_denied", "error_description": "no subscription"})
            self.n += 1
            return httpx.Response(200, json={"access_token": f"tok-{self.n}", "expires_in": self.expires_in})
        if req.url.path.endswith("/entitlements"):
            self.reads += 1
            return httpx.Response(200, json={"entitled": True, "plan": None, "features": [], "limits": {}, "seats": None, "tenant_id": "t1", "product": "demo"})
        return httpx.Response(200, json={"invited": True})


def client(f, **kw):
    return IdentityClient(BASE, http=httpx.Client(transport=httpx.MockTransport(f)), **kw)


# ---- Identity client ----
def test_token_mode_uses_v1_paths_company_tokens_and_caches():
    f = Fake()
    c = client(f, service_id="i", service_secret="s")
    assert c.enrol("t1", "a@x.com", "A", "boss")["ok"]
    assert c.enrol("t1", "b@x.com")["ok"] and f.n == 1  # cached
    c.enrol("t2", "c@x.com")
    c.remove("t1", "a@x.com")
    assert f.n == 3  # per company and action
    enrol = next(call for call in f.calls if call[1] == "/api/v1/products/enrol")
    assert enrol[2]["authorization"] == "Bearer tok-1"
    assert "audience=identity" in f.calls[0][3] and "scope=identity%3Aenrol" in f.calls[0][3] and "tenant_id=t1" in f.calls[0][3]


def test_secret_mode_is_the_old_way_and_fallback_works():
    f = Fake()
    c = client(f, product_secret="old")
    assert not c.token_mode and c.enrol("t1", "a@x.com")["ok"]
    assert f.calls[0][1] == "/api/products/enrol" and f.calls[0][2]["authorization"] == "Bearer old"
    f2 = Fake(token_status=400)
    c2 = client(f2, service_id="i", service_secret="bad", product_secret="old")
    assert c2.enrol("t1", "a@x.com")["ok"] and f2.calls[-1][2]["authorization"] == "Bearer old"
    out = client(Fake(token_status=400), service_id="i", service_secret="bad").enrol("t1", "a@x.com")
    assert out["ok"] is False and "no subscription" in out["message"]


def test_the_snapshot_token_is_company_free_and_seats_use_their_scope():
    f = Fake()
    c = client(f, service_id="i", service_secret="s")
    c.snapshot("demo")
    assert "tenant_id" not in f.calls[0][3] and "scope=identity%3Asnapshot" in f.calls[0][3]
    c.seats("t1")
    assert any("scope=identity%3Aseats" in call[3] for call in f.calls)


def test_entitlements_cache_stale_on_error_and_never_known():
    f = Fake()
    c = client(f, service_id="i", service_secret="s")
    assert c.entitlements("t1")["entitled"] and c.entitlements("t1") and f.reads == 1
    key = "t1"
    ans, at = c._entitlements[key]
    c._entitlements[key] = (ans, at - 400)

    def down(req):
        raise httpx.ConnectError("down")
    c.http = httpx.Client(transport=httpx.MockTransport(down))
    assert c.entitlements("t1") == ans  # stale beats locked out
    assert c.entitlements("never-seen") is None


def test_correlation_id_is_passed_on_and_unreachable_does_not_raise():
    f = Fake()
    c = client(f, product_secret="old", correlation_id=lambda: "cid-1")
    c.enrol("t1", "a@x.com")
    assert f.calls[0][2]["x-correlation-id"] == "cid-1"

    def boom(req):
        raise httpx.ConnectError("down")
    assert client(boom, product_secret="old").enrol("t1", "a@x.com")["ok"] is False
    assert not client(Fake()).enabled


# ---- standard: errors, correlation id, JSON logs ----
def test_error_envelope_and_correlation_id():
    standard.set_correlation_id("abc")
    assert standard.error_body("not_found", "No such job") == {"error": {"code": "not_found", "message": "No such job", "details": []}, "correlation_id": "abc"}
    assert standard.correlation_id_from({"X-Correlation-Id": "x" * 200}) == "x" * 64
    assert standard.correlation_id_from({"x-correlation-id": "low"}) == "low"
    made = standard.correlation_id_from({})
    assert len(made) == 32 and made != standard.correlation_id_from({})


def test_json_logs_have_the_standard_fields_and_no_stack(capsys):
    standard.setup_json_logging("demo-service")
    standard.set_correlation_id("cid-9")
    log = logging.getLogger("t")
    try:
        raise ValueError("boom")
    except ValueError:
        log.error("it failed", extra={"tenant_id": "t1"}, exc_info=True)
    line = json.loads(capsys.readouterr().err.strip().splitlines()[-1])
    assert line["service"] == "demo-service" and line["correlation_id"] == "cid-9" and line["tenant_id"] == "t1" and line["level"] == "ERROR"
    assert line["exception"] == "ValueError: boom" and "Traceback" not in json.dumps(line)


# ---- vendoring ----
def test_vendor_install_verify_and_tamper_detection(tmp_path):
    run = lambda *a: subprocess.run([sys.executable, str(ROOT / "tools/vendor.py"), *a], capture_output=True, text=True)
    assert run("install", "--into", str(tmp_path)).returncode == 0
    dest = tmp_path / "aadi_platform"
    assert not (dest / "conformance.py").exists() and (dest / "tokens.py").exists()
    assert json.loads((dest / vendoring.MANIFEST).read_text())["version"] == VERSION
    assert run("verify", "--into", str(tmp_path)).returncode == 0
    (dest / "tokens.py").write_text((dest / "tokens.py").read_text() + "\n# hand edit\n")
    r = run("verify", "--into", str(tmp_path))
    assert r.returncode == 1 and "tokens.py was edited" in r.stdout
    (dest / "extra.py").write_text("x = 1\n")
    assert "extra.py is not part of kit" in run("verify", "--into", str(tmp_path)).stdout
    assert vendoring.verify(tmp_path / "nowhere")[0].endswith("install the kit with tools/vendor.py")
    assert vendoring.verify(dest, "9.9.9")[0].startswith("the copy is kit")


def test_the_kit_stays_small():
    lines = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (ROOT / "aadi_platform").glob("*.py"))
    assert lines < 2000, f"{lines} lines: review the kit (Service Standard section 10)"
