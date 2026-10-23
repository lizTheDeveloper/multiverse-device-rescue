import json
import sys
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
    return next(m for m in modules if m.name == "win_battery")


def _res(stdout="", returncode=0):
    r = MagicMock()
    r.stdout = stdout
    r.stderr = ""
    r.returncode = returncode
    return r


def _win32_battery(status=2, design=None, full=None, charge=80):
    """What the module's Win32_Battery query prints. Design/Full capacity are normally
    null on real machines (Microsoft docs: 0 / not supported)."""
    return json.dumps([{
        "BatteryStatus": status, "DesignCapacity": design, "FullChargeCapacity": full,
        "EstimatedChargeRemaining": charge,
    }])


def _wmi_caps(design, full):
    """root/wmi BatteryStaticData.DesignedCapacity / BatteryFullChargedCapacity (mWh)."""
    return json.dumps({"Design": design, "Full": full})


def _fake_run(battery, caps=None, battery_rc=0, caps_rc=0):
    def fake(cmd, **kwargs):
        c = cmd[-1]
        if "Win32_Battery" in c:
            return _res(battery, battery_rc)
        if "BatteryStaticData" in c:
            if caps is None:
                return _res("", 1)
            return _res(caps, caps_rc)
        raise AssertionError(f"unexpected {cmd}")
    return fake


def _check(*a, **kw):
    with patch("subprocess.run", side_effect=_fake_run(*a, **kw)):
        return _get_module().check(_make_profile())


def _checks(result):
    return [f.data.get("check") for f in result.findings]


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_battery"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.WIN32 in mod.platforms


def test_real_world_null_capacities_do_not_crash_and_are_not_invented():
    # Status 2 (on AC) with no capacity data: used to raise UnboundLocalError
    result = _check(_win32_battery(status=2))
    assert _checks(result) == ["battery_healthy"]
    f = result.findings[0]
    assert "does not report" in f.description
    assert "%" not in f.description


def test_fully_charged_and_charging_are_not_problems():
    for status, word in ((3, "fully charged"), (6, "charging"), (7, "charging (high)"), (11, "partially charged")):
        result = _check(_win32_battery(status=status))
        assert [f.severity for f in result.findings] == [Severity.INFO]
        assert word in result.findings[0].description
        assert "not charging" not in " ".join(f.title.lower() for f in result.findings)


def test_capacity_from_wmi_when_win32_battery_has_none():
    result = _check(_win32_battery(), caps=_wmi_caps(52000, 44200))
    f = result.findings[0]
    assert f.data["check"] == "battery_healthy"
    assert abs(f.data["capacity_percent"] - 85.0) < 0.2


def test_aging_battery_is_informational():
    result = _check(_win32_battery(), caps=_wmi_caps(52000, 36400))
    f = next(f for f in result.findings if f.data["check"] == "capacity_warning")
    assert f.severity == Severity.INFO


def test_very_worn_battery_is_warning_not_critical():
    result = _check(_win32_battery(), caps=_wmi_caps(52000, 20800))
    f = next(f for f in result.findings if f.data["check"] == "capacity_critical")
    assert f.severity == Severity.WARNING


def test_win32_battery_capacities_used_when_present():
    result = _check(_win32_battery(design=52000, full=20800))
    assert "capacity_critical" in _checks(result)


def test_new_battery_over_100_percent_is_shown_as_100():
    result = _check(_win32_battery(), caps=_wmi_caps(50000, 52000))
    assert "100.0%" in result.findings[0].description


def test_no_battery_only_when_windows_says_so():
    result = _check("[]")
    assert _checks(result) == ["no_battery"]


def test_failed_query_is_not_a_desktop_pc():
    result = _check("", battery_rc=1)
    assert result.supported is False
    assert "no_battery" not in _checks(result)


def test_empty_output_is_not_a_desktop_pc():
    result = _check("")
    assert result.supported is False


def test_subprocess_error_is_unsupported():
    def boom(cmd, **kw):
        raise OSError("x")

    with patch("subprocess.run", side_effect=boom):
        result = _get_module().check(_make_profile())
    assert result.supported is False


def test_fix_actions_are_informational():
    mod = _get_module()
    for args, kw in (
        ((_win32_battery(),), {}),
        ((_win32_battery(),), {"caps": _wmi_caps(52000, 20800)}),
        ((_win32_battery(),), {"caps": _wmi_caps(52000, 36400)}),
        (("[]",), {}),
    ):
        with patch("subprocess.run", side_effect=_fake_run(*args, **kw)):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.AUTO)
        assert len(fix.actions) > 0
        assert all(a.risk_level == RiskLevel.SAFE and a.success for a in fix.actions)
