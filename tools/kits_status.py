"""Which products carry an out-of-date or edited copy of an Aadi kit?

    python tools/kits_status.py [workspace folder]        (default: the folder that holds the kit repositories and the products)

Finds every vendored copy (KIT_MANIFEST.json for aadi-platform-kit and aadi-org-kit, UI_KIT_MANIFEST.json for the UI libraries), compares it with the kit's
current version in this workspace, and re-checks the checksums. Exit 1 when any copy is behind or was edited, so it can run in a scheduled check."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

WORK = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
SKIP = {"node_modules", ".git", ".venv", "dist", "_worktrees", "__pycache__"}


def latest() -> dict[str, str]:
    out = {}
    got = re.search(r'VERSION = "([^"]+)"', (WORK / "aadi-platform-kit" / "aadi_platform" / "__init__.py").read_text(encoding="utf-8"))
    if got:
        out["aadi-platform-kit"] = got.group(1)
    v = WORK / "aadi-org-kit" / "VERSION"
    if v.is_file():
        out["aadi-org-kit"] = v.read_text(encoding="utf-8").strip()
    ui = WORK / "aadi-ui-libraries" / "packages" / "web-ui" / "package.json"
    if ui.is_file():
        out["aadi-ui"] = json.loads(ui.read_text(encoding="utf-8"))["version"]
    return out


def digest(p: Path) -> str:
    return hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def manifests():
    for name in ("KIT_MANIFEST.json", "UI_KIT_MANIFEST.json"):
        for p in WORK.rglob(name):
            if not (set(p.relative_to(WORK).parts) & SKIP):
                yield p


def main() -> int:
    now, bad = latest(), 0
    print(f"{'copy':70} {'kit':20} {'has':8} {'now':8} state")
    for mf in sorted(manifests()):
        rec = json.loads(mf.read_text(encoding="utf-8"))
        if mf.name == "UI_KIT_MANIFEST.json":
            pk = rec.get("packages") or {}
            kit, ver, files = "aadi-ui", next((v for k, v in pk.items() if k.endswith("-ui")), rec.get("version", "?")), rec.get("files", {})
        else:
            kit, ver, files = rec["kit"], rec["version"], rec.get("files", {})
        problems = []
        if now.get(kit) and ver != now[kit]:
            problems.append("BEHIND")
        if mf.name == "KIT_MANIFEST.json":
            for n, h in files.items():
                f = mf.parent / n
                if not f.is_file() or digest(f) != h:
                    problems.append(f"EDITED {n}")
                    break
        bad += bool(problems)
        print(f"{str(mf.parent.relative_to(WORK)):70} {kit:20} {ver:8} {now.get(kit, '?'):8} {'; '.join(problems) or 'ok'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
