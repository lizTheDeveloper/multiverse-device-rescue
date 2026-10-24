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
    return next(m for m in modules if m.name == "win_recovery_options")


def _res(stdout="", returncode=0):
    r = MagicMock()
    r.stdout = stdout
    r.stderr = ""
    r.returncode = returncode
    return r


# Real `reagentc /info` output (English Windows 10/11)
REAGENTC_ENABLED = r"""Windows Recovery Environment (Windows RE) and system reset configuration
Information:

    Windows RE status:         Enabled
    Windows RE location:       \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE
    Boot Configuration Data (BCD) identifier: 11111111-2222-3333-4444-555555555555
    Recovery image location:   
    Recovery image index:      0
    Custom image location:     
    Custom image index:        0

REAGENTC.EXE: Operation Successful.
"""
REAGENTC_DISABLED = REAGENTC_ENABLED.replace("Enabled", "Disabled")
REAGENTC_OTHER_LANGUAGE = "Status der Windows-Wiederherstellungsumgebung: Aktiviert\n"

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
VSS_DENIED = "Error: You do not have the right permissions to run this tool.\n"


def _points_json(*days_ago):
    """What the module's own PowerShell prints: ISO local times, newest first."""
    now = datetime.now()
    pts = [
        {"Description": f"Point {d}", "CreationTime": (now - timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%S")}
        for d in days_ago
    ]
    return json.dumps(pts)


def _fake_run(reagentc=REAGENTC_ENABLED, reagentc_rc=0, storage=STORAGE_C, storage_rc=0,
              points=None, points_rc=0):
    if points is None:
        points = _points_json(2, 9, 40)

    def fake(cmd, **kwargs):
        if cmd[0] == "reagentc":
            return _res(reagentc, reagentc_rc)
        if cmd[0] == "vssadmin":
            return _res(storage, storage_rc)
        if cmd[0] == "powershell" and "Get-ComputerRestorePoint" in cmd[-1]:
            return _res(points, points_rc)
        raise AssertionError(f"unexpected command {cmd}")
    return fake


def _check(**kw):
    with patch("subprocess.run", side_effect=_fake_run(**kw)):
        return _get_module().check(_make_profile())


def _checks(result):
    return [f.data.get("check") for f in result.findings]


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_recovery_options"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.WIN32 in mod.platforms


def test_real_reagentc_enabled_is_not_called_disabled():
    result = _check()
    checks = _checks(result)
    assert "winre_enabled" in checks and "winre_disabled" not in checks
    assert not [f for f in result.findings if f.severity != Severity.INFO]
    f = next(f for f in result.findings if f.data["check"] == "winre_enabled")
    assert "WindowsRE" in f.description


def test_real_reagentc_disabled_is_a_warning_not_critical():
    result = _check(reagentc=REAGENTC_DISABLED)
    f = next(f for f in result.findings if f.data["check"] == "winre_disabled")
    assert f.severity == Severity.WARNING


def test_other_language_reagentc_is_couldnt_check_not_disabled():
    result = _check(reagentc=REAGENTC_OTHER_LANGUAGE)
    assert "winre_disabled" not in _checks(result)
    assert "winre_check_failed" in _checks(result)


def test_reagentc_failure_is_info_couldnt_check():
    result = _check(reagentc="", reagentc_rc=1)
    f = next(f for f in result.findings if f.data["check"] == "winre_check_failed")
    assert f.severity == Severity.INFO
    assert f.code == "integrity.win_recovery_options.couldnt_check"


def test_system_restore_on_comes_from_reserved_space_not_just_a_successful_command():
    result = _check(storage=NO_STORAGE)
    f = next(f for f in result.findings if f.data["check"] == "system_restore_disabled")
    assert f.severity == Severity.INFO  # some new Windows PCs ship with it off
    # no restore-point lookups when System Restore is off
    assert "restore_points_available" not in _checks(result)


def test_vssadmin_denied_is_not_system_restore_enabled_or_disabled():
    result = _check(storage=VSS_DENIED, storage_rc=2)
    checks = _checks(result)
    assert "system_restore_enabled" not in checks and "system_restore_disabled" not in checks
    assert "system_restore_check_failed" in checks


def test_latest_restore_point_is_the_newest_one():
    # newest is 2 days old; the 40-day-old point is the oldest and must not be called "latest"
    result = _check(points=_points_json(40, 2, 9))
    assert "old_restore_point" not in _checks(result)
    f = next(f for f in result.findings if f.data["check"] == "restore_points_available")
    assert f.data["count"] == 3
    assert "(2 days old)" in f.description


def test_old_restore_point_is_informational():
    result = _check(points=_points_json(45))
    f = next(f for f in result.findings if f.data["check"] == "old_restore_point")
    assert f.severity == Severity.INFO
    assert f.data["age_days"] in (44, 45)


def test_no_restore_points_is_informational():
    result = _check(points="[]")
    f = next(f for f in result.findings if f.data["check"] == "no_restore_points")
    assert f.severity == Severity.INFO


def test_restore_point_times_are_converted_in_powershell():
    seen = []

    def spy(cmd, **kw):
        seen.append(cmd[-1])
        return _fake_run()(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        _get_module().check(_make_profile())
    ps = next(c for c in seen if "Get-ComputerRestorePoint" in c)
    assert "ManagementDateTimeConverter" in ps  # CreationTime is a DMTF string


def test_nothing_readable_is_unsupported():
    result = _check(reagentc="", reagentc_rc=1, storage="", storage_rc=1)
    assert result.supported is False


def test_fix_actions_are_informational():
    mod = _get_module()
    for kw in ({}, {"reagentc": REAGENTC_DISABLED}, {"storage": NO_STORAGE}, {"points": "[]"},
               {"points": _points_json(45)}):
        with patch("subprocess.run", side_effect=_fake_run(**kw)):
            check_result = mod.check(_make_profile())
        fix_result = mod.fix(check_result, Mode.AUTO)
        assert len(fix_result.actions) > 0
        for action in fix_result.actions:
            assert action.risk_level == RiskLevel.SAFE
            assert action.success is True


def test_recovery_summary_is_generated():
    result = _check()
    summary = next(f for f in result.findings if f.data.get("check") == "recovery_summary")
    assert "WinRE: Enabled" in summary.description
    assert "System Restore: Enabled" in summary.description
