import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.DARWIN,
        os_name="macOS",
        os_version="15.2",
        architecture="arm64",
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "notifications_config")




# Shape of the real ~/Library/DoNotDisturb/DB/Assertions.json (values removed):
# with no Focus on it has only invalidation records; with one on, it also has
# "storeAssertionRecords".
OFF = {"data": [{"storeInvalidationRequestRecords": [{}], "storeInvalidationRecords": [{}]}], "header": {}}
ON = {"data": [{"storeAssertionRecords": [{}], "storeInvalidationRecords": [{}]}], "header": {}}


def _run(tmp_path, content):
    import json
    p = tmp_path / "Assertions.json"
    if content is not None:
        p.write_text(content if isinstance(content, str) else json.dumps(content))
    mod = _get_module()
    with patch.object(type(mod), "_assertions_path", lambda self: p):
        return mod, mod.check(_make_profile())


def test_notifications_config_discovered():
    mod = _get_module()
    assert mod.name == "notifications_config"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_focus_off_is_info_only(tmp_path):
    _, result = _run(tmp_path, OFF)
    assert result.supported
    assert not any(f.severity != Severity.INFO for f in result.findings)
    assert "No Focus mode" in result.findings[0].description
    assert "Notification Center" not in result.findings[0].description


def test_focus_on_is_reported_but_not_a_warning(tmp_path):
    _, result = _run(tmp_path, ON)
    assert any(f.data.get("check") == "warning_dnd_enabled" for f in result.findings)
    assert all(f.severity == Severity.INFO for f in result.findings)


def test_unreadable_state_is_not_reported_as_off(tmp_path):
    for content in (None, "not json", {"data": "x"}):
        _, result = _run(tmp_path, content)
        assert result.supported is False
        assert not result.findings


def test_notifications_config_fix_is_informational(tmp_path):
    mod, result = _run(tmp_path, ON)
    fix = mod.fix(result, Mode.MANUAL)
    assert fix.all_succeeded and fix.actions
