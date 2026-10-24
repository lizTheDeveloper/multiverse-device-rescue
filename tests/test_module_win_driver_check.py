import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import Mode, Platform, RiskLevel, Severity, SystemProfile
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.WIN32,
        os_name="Windows",
        os_version="11",
        architecture="x86_64",
        cpu_model="Intel Core i7",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "win_driver_check")


def _res(stdout="", returncode=0):
    r = MagicMock()
    r.stdout = stdout
    r.stderr = ""
    r.returncode = returncode
    return r


# Real `driverquery /v /fo CSV` heading (Microsoft docs: driverquery).
DRIVERQUERY_HEALTHY = (
    '"Module Name","Display Name","Description","Driver Type","Start Mode","State","Status",'
    '"Accept Stop","Accept Pause","Paged Pool(bytes)","Code(bytes)","BSS(bytes)","Link Date","Path","Init(bytes)"\n'
    '"ACPI","Microsoft ACPI Driver","Microsoft ACPI Driver","Kernel","Boot","Running","OK","TRUE","FALSE","0","94,208","0","9/26/2020 5:16:39 AM","C:\\Windows\\system32\\drivers\\ACPI.sys","8,192"\n'
    '"nvlddmkm","nvlddmkm","nvlddmkm","Kernel","Manual","Running","OK","TRUE","FALSE","0","1,000","0","10/1/2026 1:00:00 AM","C:\\Windows\\system32\\DriverStore\\nvlddmkm.sys","0"\n'
    '"usbhub","USB Hub","USB Hub","Kernel","Manual","Stopped","OK","FALSE","FALSE","0","1,000","0","9/26/2020 5:16:39 AM","C:\\Windows\\system32\\drivers\\usbhub.sys","0"\n'
)
DRIVERQUERY_AUTO_STOPPED = DRIVERQUERY_HEALTHY + (
    '"CustomAuto","Custom Auto","Custom","Kernel","Auto","Stopped","OK","FALSE","FALSE","0","1","0","1/1/2025 1:00:00 AM","C:\\Windows\\system32\\drivers\\c.sys","0"\n'
    '"OtherAuto","Other Auto","Other","Kernel","System","Stopped","OK","FALSE","FALSE","0","1","0","1/1/2025 1:00:00 AM","C:\\Windows\\system32\\drivers\\o.sys","0"\n'
)

PNP_PROBLEM_ONE = """{
  "Status": "Error",
  "Class": "USB",
  "FriendlyName": "USB Unknown Device",
  "InstanceId": "USB\\\\VID_1234"
}"""

PNP_PROBLEM_TWO = """[
  {"Status": "Error", "Class": "USB", "FriendlyName": "USB Unknown Device", "InstanceId": "USB\\\\VID_1234"},
  {"Status": "Degraded", "Class": "Net", "FriendlyName": "Network Adapter", "InstanceId": "PCI\\\\VEN_8086"}
]"""

UNSIGNED = '["Odd Filter Driver", "Other Unsigned Thing"]'
RECENT = '["oem1.inf", "oem2.inf", "oem3.inf"]'


def _fake(pnp="", unsigned="", driverquery=DRIVERQUERY_HEALTHY, recent="", fail=()):
    """A fake subprocess.run; ``fail`` names sources that exit non-zero."""
    def run(cmd, **kw):
        c = " ".join(cmd)
        if cmd[0] == "driverquery":
            return _res("" if "driverquery" in fail else driverquery, 1 if "driverquery" in fail else 0)
        if "Get-PnpDevice" in c:
            return _res("" if "pnp" in fail else pnp, 1 if "pnp" in fail else 0)
        if "Win32_PnPSignedDriver" in c:
            return _res("" if "unsigned" in fail else unsigned, 1 if "unsigned" in fail else 0)
        if "Get-WindowsDriver" in c:
            return _res("" if "recent" in fail else recent, 1 if "recent" in fail else 0)
        return _res()
    return run


def _check(**kw):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake(**kw)):
        return mod, mod.check(_make_profile())


def test_win_driver_check_discovered():
    mod = _get_module()
    assert mod.name == "win_driver_check"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.WIN32 in mod.platforms


def test_all_clear_says_only_what_was_checked():
    _, result = _check()
    assert all(f.severity == Severity.INFO for f in result.findings)
    summary = [f for f in result.findings if f.data.get("check") == "driver_summary"][0]
    assert summary.data["total"] == 3
    assert "no problems found" in summary.title
    assert "healthy" not in summary.description.lower()


def test_problem_device_is_a_warning_not_critical():
    _, result = _check(pnp=PNP_PROBLEM_ONE)
    f = [f for f in result.findings if f.data.get("check") == "problem_device"]
    assert len(f) == 1 and f[0].severity == Severity.WARNING
    assert "USB Unknown Device" in f[0].description


def test_only_present_devices_in_error_or_degraded_are_queried():
    """Regression: every non-OK device (including 'Unknown' ghosts of unplugged hardware) was CRITICAL."""
    seen = []
    base = _fake()

    def run(cmd, **kw):
        seen.append(" ".join(cmd))
        return base(cmd, **kw)

    mod = _get_module()
    with patch("subprocess.run", side_effect=run):
        mod.check(_make_profile())
    pnp = [c for c in seen if "Get-PnpDevice" in c][0]
    assert "-PresentOnly" in pnp and "'Error'" in pnp and "'Degraded'" in pnp
    assert "-ne 'OK'" not in pnp


def test_multiple_problem_devices():
    _, result = _check(pnp=PNP_PROBLEM_TWO)
    assert len([f for f in result.findings if f.data.get("check") == "problem_device"]) == 2


def test_unsigned_drivers_use_a_property_that_exists():
    seen = []
    base = _fake(unsigned=UNSIGNED)

    def run(cmd, **kw):
        seen.append(" ".join(cmd))
        return base(cmd, **kw)

    mod = _get_module()
    with patch("subprocess.run", side_effect=run):
        result = mod.check(_make_profile())
    # Win32_SystemDriver has no IsSigned; Win32_PnPSignedDriver does.
    assert not any("Win32_SystemDriver" in c for c in seen)
    f = [f for f in result.findings if f.data.get("check") == "unsigned_drivers"]
    assert len(f) == 1 and f[0].data["count"] == 2 and f[0].severity == Severity.WARNING


def test_automatic_stopped_drivers_are_information_and_manual_ones_ignored():
    _, result = _check(driverquery=DRIVERQUERY_AUTO_STOPPED)
    f = [f for f in result.findings if f.data.get("check") == "stopped_drivers"]
    assert len(f) == 1
    assert f[0].data["drivers"] == ["CustomAuto", "OtherAuto"]  # not the Manual 'usbhub'
    assert f[0].severity == Severity.INFO


def test_recent_drivers():
    _, result = _check(recent=RECENT)
    f = [f for f in result.findings if f.data.get("check") == "recent_drivers"]
    assert len(f) == 1 and f[0].data["count"] == 3


def test_failed_sources_are_listed_and_never_called_healthy():
    _, result = _check(fail=("pnp", "unsigned", "driverquery", "recent"))
    cc = [f for f in result.findings if f.code == "integrity.win_driver_check.couldnt_check"]
    assert cc
    for what in ("devices reporting a problem", "unsigned drivers", "list of installed drivers", "recently updated"):
        assert what in cc[0].description
    assert not any("healthy" in f.description.lower() for f in result.findings)


def test_garbled_output_is_not_clean():
    _, result = _check(pnp="Get-PnpDevice : something broke")
    assert any(f.code == "integrity.win_driver_check.couldnt_check" for f in result.findings)


def test_no_command_available_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=FileNotFoundError("powershell")):
        result = mod.check(_make_profile())
    assert any(f.code == "integrity.win_driver_check.couldnt_check" for f in result.findings)
    assert not any(f.data.get("check") == "driver_summary" for f in result.findings)


def test_fix_actions_for_each_kind_are_safe_guidance():
    for kw, word in (
        ({"pnp": PNP_PROBLEM_ONE}, "device"),
        ({"unsigned": UNSIGNED}, "unsigned"),
        ({"driverquery": DRIVERQUERY_AUTO_STOPPED}, "stopped"),
        ({"recent": RECENT}, "recent"),
    ):
        mod, check = _check(**kw)
        fix = mod.fix(check, Mode.AUTO)
        assert any(word in a.title.lower() for a in fix.actions), word
        assert all(a.risk_level == RiskLevel.SAFE and a.success for a in fix.actions)
