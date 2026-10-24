import json
from datetime import datetime, timedelta, timezone
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _boot_time_days_ago(days: float) -> str:
    """An ISO boot timestamp `days` before now.

    The module computes uptime against datetime.now(), so these fixtures must be
    relative. They were originally hardcoded absolute dates, which silently
    became wrong once real time moved past them: a "5 days ago" fixture aged
    into a >30-day uptime and started tripping the high-uptime warning.
    """
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_profile():
    return SystemProfile(
        platform=Platform.WIN32,
        os_name="Windows 10",
        os_version="10.0.19045",
        architecture="AMD64",
        cpu_model="Intel(R) Core(TM) i7-9700K",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "win_safe_mode_check")


def _make_run_result(
    current_safeboot=None,
    bootmgr_safeboot=False,
    last_boot_time=None,
    expect_clean=False,
    bcd_denied=False,
):
    """Fake subprocess.run with the real output shapes.

    - `$env:SAFEBOOT_OPTION` is printed as "SAFEBOOT=" + value (MINIMAL / NETWORK / DSREPAIR
      only while booted into Safe Mode).
    - `bcdedit /enum {current}` lists "safeboot  Minimal" only when the boot flag is set;
      it exits 1 ("Access is denied") without administrator rights.
    - The boot time is printed by PowerShell as UTC ISO text.
    """

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = ""

        cmd_str = " ".join(cmd) if isinstance(cmd, list) else str(cmd)

        if "bcdedit" in cmd_str:
            if bcd_denied:
                result.returncode = 1
                result.stderr = "The boot configuration data store could not be opened.\nAccess is denied."
                return result
            result.stdout = (
                "Windows Boot Loader\n"
                "-------------------\n"
                "identifier              {current}\n"
                "device                  partition=C:\n"
                "path                    \\Windows\\system32\\winload.exe\n"
                "recoverysequence        {11111111-2222-3333-4444-555555555555}\n"
                "recoveryenabled         Yes\n"
            )
            if bootmgr_safeboot or current_safeboot:
                result.stdout += "safeboot                Minimal\n"
        elif "SAFEBOOT_OPTION" in cmd_str:
            result.stdout = "SAFEBOOT=" + (current_safeboot or "").upper() + "\n"
        elif "LastBootUpTime" in cmd_str:
            result.stdout = (last_boot_time or _boot_time_days_ago(5)) + "\n"

        return result

    return fake_run


def test_win_safe_mode_check_discovered():
    mod = _get_module()
    assert mod.name == "win_safe_mode_check"
    assert mod.category == "integrity"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_win_safe_mode_check_normal_boot():
    """Test when system is booting normally (not in Safe Mode)."""
    mod = _get_module()
    fake_run = _make_run_result(expect_clean=True)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "boot_normal" for f in result.findings)
    assert any(f.severity == Severity.INFO for f in result.findings)


def test_win_safe_mode_check_minimal_safe_mode():
    """Test detection of system running in Minimal Safe Mode."""
    mod = _get_module()
    fake_run = _make_run_result(current_safeboot="minimal")
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "current_safeboot" for f in result.findings)
    safe_mode_finding = [f for f in result.findings if f.data.get("check") == "current_safeboot"]
    assert len(safe_mode_finding) > 0
    assert safe_mode_finding[0].severity == Severity.WARNING
    assert safe_mode_finding[0].data.get("mode") == "Minimal"


def test_win_safe_mode_check_network_safe_mode():
    """Test detection of system running in Network Safe Mode."""
    mod = _get_module()
    fake_run = _make_run_result(current_safeboot="network")
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "current_safeboot" for f in result.findings)
    safe_mode_finding = [f for f in result.findings if f.data.get("check") == "current_safeboot"]
    assert safe_mode_finding[0].data.get("mode") == "Network"


def test_win_safe_mode_check_safeboot_default():
    """Test detection of Safe Mode as default boot."""
    mod = _get_module()
    fake_run = _make_run_result(bootmgr_safeboot=True)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "safeboot_default" for f in result.findings)
    default_finding = [f for f in result.findings if f.data.get("check") == "safeboot_default"]
    assert default_finding[0].severity == Severity.WARNING


def test_win_safe_mode_check_high_uptime():
    """Test detection of high uptime (>30 days)."""
    mod = _get_module()
    # 35 days ago
    fake_run = _make_run_result(last_boot_time=_boot_time_days_ago(35))
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "high_uptime" for f in result.findings)
    uptime_finding = [f for f in result.findings if f.data.get("check") == "high_uptime"]
    assert uptime_finding[0].severity == Severity.WARNING
    assert uptime_finding[0].data.get("days") >= 30


def test_win_safe_mode_check_low_uptime():
    """Test system with low uptime (<30 days)."""
    mod = _get_module()
    # 5 days ago
    fake_run = _make_run_result(last_boot_time=_boot_time_days_ago(5))
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    # Should not have high_uptime warning
    assert not any(f.data.get("check") == "high_uptime" for f in result.findings)


def test_win_safe_mode_check_multiple_issues():
    """Test when multiple issues are detected."""
    mod = _get_module()
    fake_run = _make_run_result(
        current_safeboot="minimal",
        bootmgr_safeboot=True,
        last_boot_time=_boot_time_days_ago(36),
    )
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    checks = [f.data.get("check") for f in result.findings]
    assert "current_safeboot" in checks
    assert "safeboot_default" in checks
    assert "high_uptime" in checks


def test_win_safe_mode_check_fix_current_safeboot():
    """Test fix recommendation for current Safe Mode."""
    mod = _get_module()
    fake_run = _make_run_result(current_safeboot="minimal")
    with patch("subprocess.run", side_effect=fake_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert len(fix.actions) > 0
    safe_mode_action = [a for a in fix.actions if "safe mode" in a.title.lower()]
    assert len(safe_mode_action) > 0
    assert safe_mode_action[0].success


def test_win_safe_mode_check_fix_safeboot_default():
    """Test fix recommendation for Safe Mode as default."""
    mod = _get_module()
    fake_run = _make_run_result(bootmgr_safeboot=True)
    with patch("subprocess.run", side_effect=fake_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert len(fix.actions) > 0
    default_action = [a for a in fix.actions if "default" in a.title.lower()]
    assert len(default_action) > 0


def test_win_safe_mode_check_fix_high_uptime():
    """Test fix recommendation for high uptime."""
    mod = _get_module()
    fake_run = _make_run_result(last_boot_time=_boot_time_days_ago(38))
    with patch("subprocess.run", side_effect=fake_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert len(fix.actions) > 0
    uptime_action = [a for a in fix.actions if "restart" in a.title.lower() or "uptime" in a.title.lower()]
    assert len(uptime_action) > 0


def test_win_safe_mode_check_fix_normal_boot():
    """Test fix action for normal boot (INFO message)."""
    mod = _get_module()
    fake_run = _make_run_result(expect_clean=True)
    with patch("subprocess.run", side_effect=fake_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert len(fix.actions) > 0
    # Should have action for normal boot status
    assert any(a.success for a in fix.actions)


def test_win_safe_mode_check_handles_subprocess_error():
    """Test graceful handling of subprocess errors."""
    mod = _get_module()

    def error_run(cmd, **kwargs):
        raise OSError("Command failed")

    with patch("subprocess.run", side_effect=error_run):
        result = mod.check(_make_profile())
    # Nothing could be read: not a clean result
    assert result.supported is False


def test_bcdedit_denied_is_not_reported_as_booting_normally():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_make_run_result(bcd_denied=True)):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") == "boot_normal" for f in result.findings)
    cc = next(f for f in result.findings if f.data.get("check") == "couldnt_check")
    assert "administrator" in cc.description


def test_safe_mode_flag_in_boot_settings_without_current_safe_mode():
    """The BCD flag is 'set to start in Safe Mode', not 'is in Safe Mode now'."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_make_run_result(bootmgr_safeboot=True)):
        result = mod.check(_make_profile())
    checks = [f.data.get("check") for f in result.findings]
    assert "safeboot_default" in checks
    assert "current_safeboot" not in checks


def test_recovery_lines_in_bcd_are_not_safeboot():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_make_run_result()):
        result = mod.check(_make_profile())
    assert [f.data.get("check") for f in result.findings] == ["boot_normal"]


def test_uptime_is_parsed_from_utc_iso():
    mod = _get_module()
    info = None
    with patch("subprocess.run", side_effect=_make_run_result(last_boot_time=_boot_time_days_ago(3))):
        info = mod._get_uptime()
    assert info["days"] in (2, 3)
