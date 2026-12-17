import json
from pathlib import Path

import pytest

from aadi_platform import ui_config
from aadi_platform.ui_schema import SCHEMA

LIB = Path(__file__).resolve().parents[2] / "aadi-ui-libraries" / "packages" / "theme-engine" / "src" / "schema.json"


@pytest.mark.skipif(not LIB.is_file(), reason="the UI library is not next to the kit")
def test_generated_schema_matches_the_library():
    assert json.loads(LIB.read_text(encoding="utf-8")) == SCHEMA, "run python tools/sync_ui_schema.py"


def test_accepts_a_good_company_theme():
    assert ui_config.validate("tenant", {"branding": {"name": "Example School", "logoUrl": "https://e.com/l.png"}, "theme": {"primaryColor": "#7b1fa2", "borderRadius": 16, "fontFamily": "Inter"},
                                         "components": {"Button": {"shape": "pill"}}}) == []


@pytest.mark.parametrize("cfg", [
    {"theme": {"primaryColor": "red"}}, {"branding": {"logoUrl": "http://e.com/l.png"}}, {"branding": {"logoUrl": "javascript:alert(1)"}}, {"theme": {"fontFamily": "Comic Evil"}},
    {"theme": {"borderRadius": 99}}, {"theme": {"borderRadius": True}}, {"css": "body{}"}, {"theme": {"nope": 1}},
])
def test_refuses_anything_outside_the_schema(cfg):
    assert ui_config.validate("tenant", cfg)


def test_refuses_non_objects_and_allows_none():
    assert ui_config.validate("tenant", None) == []
    assert ui_config.validate("tenant", [1])
