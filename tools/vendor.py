"""Copy a pinned version of the kit into a product.

    python tools/vendor.py install --into <product>/app        (creates <product>/app/aadi_platform/ with KIT_MANIFEST.json)
    python tools/vendor.py verify  --into <product>/app        (exit 1 when the copy was edited or is not the recorded version)

A product's tests should call aadi_platform.vendoring.verify on its copy, so a hand edit fails the build."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from aadi_platform import VERSION, vendoring  # noqa: E402

SKIP = {"conformance.py"}  # the live conformance checks stay in the kit repository


def install(into: Path) -> None:
    dest = into / "aadi_platform"
    dest.mkdir(parents=True, exist_ok=True)
    for old in dest.glob("*.py"):
        old.unlink()
    for src in sorted((ROOT / "aadi_platform").glob("*.py")):
        if src.name not in SKIP:
            shutil.copyfile(src, dest / src.name)
    (dest / vendoring.MANIFEST).write_text(json.dumps(vendoring.build(dest, VERSION), indent=1), encoding="utf-8")
    print(f"kit {VERSION} copied to {dest}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["install", "verify"])
    ap.add_argument("--into", required=True, type=Path)
    a = ap.parse_args()
    if a.command == "install":
        install(a.into)
        return
    problems = vendoring.verify(a.into / "aadi_platform", VERSION)
    print("\n".join(problems) or f"the copy is exactly kit {VERSION}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
