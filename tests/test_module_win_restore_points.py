import json
import sys
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.WIN32,
        os_name="Windows 11",
        os_version="10.0.22621",
        architecture="AMD64",
        cpu_model="Intel(R) Core(TM) i7-9700K",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "win_restore_points")


def _res(stdout="", rc=0):
    r = MagicMock()
    r.stdout = stdout
    r.stderr = ""
    r.returncode = rc
    return r


_HEAD = (
    "vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\n"
    "(C) Copyright 2001-2013 Microsoft Corp.\n\n"
)
STORAGE_C = _HEAD + r"""Shadow Copy Storage association
   For volume: (C:)\\?\Volume{cccccccc-0000-0000-0000-000000000001}\
   Shadow Copy Storage volume: (C:)\\?\Volume{cccccccc-0000-0000-0000-000000000001}\
   Used Shadow Copy Storage space: 1.234 GB (0%)
   Allocated Shadow Copy Storage space: 1.500 GB (0%)
   Maximum Shadow Copy Storage space: 24.99 GB (5%)
"""
NO_STORAGE = _HEAD + "No items found that satisfy the query.\n"


def _points(*days_ago):
    """The ISO text the module's own PowerShell prints (DMTF dates converted there), newest first."""
    now = datetime.now()
    return json.dumps([
        {"SequenceNumber": i, "Description": f"Point {i}",
         "CreationTime": (now - timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%S")}
        for i, d in enumerate(days_ago, 1)
    ])


def _fake_run(storage=STORAGE_C, storage_rc=0, points=None, points_rc=0):
    if points is None:
        points = _points(0.1, 5, 15)

    def fake(cmd, **kwargs):
        if cmd[0] == "vssadmin":
            return _res(storage, storage_rc)
        if cmd[0] == "powershell":
            return _res(points, points_rc)
        raise AssertionError(cmd)
    return fake


def _check(**kw):
    with patch("subprocess.run", side_effect=_fake_run(**kw)):
        return _get_module().check(_make_profile())


def _checks(result):
    return [f.data.get("check") for f in result.findings]


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_restore_points"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.WIN32 in mod.platforms


def test_enabled_with_points_is_all_info():
    result = _check()
    assert not [f for f in result.findings if f.severity != Severity.INFO]
    f = next(f for f in result.findings if f.data["check"] == "restore_points_available")
    assert f.data["point_count"] == 3


def test_storage_line_comes_from_shadow_storage_not_disk_usage():
    result = _check()
    f = next(f for f in result.findings if f.data["check"] == "restore_storage")
    assert "24.99 GB" in f.description and "1.234 GB" in f.description
    assert "within normal parameters" not in f.description


def test_system_restore_off_is_informational_not_critical():
    result = _check(storage=NO_STORAGE, points="[]")
    f = next(f for f in result.findings if f.data["check"] == "restore_disabled")
    assert f.severity == Severity.INFO


def test_empty_list_with_restore_on_is_not_reported_as_off():
    result = _check(points="[]")
    assert "restore_disabled" not in _checks(result)
    f = next(f for f in result.findings if f.data["check"] == "no_restore_points")
    assert f.severity == Severity.INFO


def test_old_snapshot_is_informational_and_uses_the_newest_point():
    result = _check(points=_points(45, 60))
    f = next(f for f in result.findings if f.data["check"] == "old_restore_point")
    assert f.severity == Severity.INFO and f.data["days_old"] in (44, 45)
    # one recent point means no age note
    assert "old_restore_point" not in _checks(_check(points=_points(1, 90)))


def test_points_are_converted_from_dmtf_in_powershell():
    seen = []

    def spy(cmd, **kw):
        seen.append(cmd[-1])
        return _fake_run()(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        _get_module().check(_make_profile())
    ps = next(c for c in seen if "Get-ComputerRestorePoint" in c)
    assert "ManagementDateTimeConverter" in ps


def test_no_admin_is_unsupported_not_off():
    result = _check(storage="", storage_rc=2, points="", points_rc=1)
    assert result.supported is False


def test_points_readable_but_storage_not_still_reports():
    result = _check(storage="", storage_rc=2)
    assert "restore_points_available" in _checks(result)
    assert "restore_disabled" not in _checks(result)


def test_storage_readable_but_points_not_is_noted():
    result = _check(points="", points_rc=1)
    f = next(f for f in result.findings if f.data["check"] == "points_unreadable")
    assert f.code == "integrity.win_restore_points.couldnt_check"


def test_fix_actions_are_informational():
    mod = _get_module()
    for kw in ({}, {"storage": NO_STORAGE, "points": "[]"}, {"points": "[]"}, {"points": _points(45)}):
        with patch("subprocess.run", side_effect=_fake_run(**kw)):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.AUTO)
        assert len(fix.actions) > 0
        assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)
