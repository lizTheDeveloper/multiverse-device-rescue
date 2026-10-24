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
    return next(m for m in modules if m.name == "win_autorun")


def _fake_reg_query_run(autorun_value=None, autoplay_value=None):
    """Create a fake subprocess.run function for reg query commands."""
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = ""

        # Check if it's a reg query command
        if len(cmd) >= 3 and cmd[0] == "reg" and cmd[1] == "query":
            # cmd format: ["reg", "query", "HKLM\...", "/v", "ValueName"]
            if len(cmd) >= 5:
                hive_path = cmd[2]
                value_name = cmd[4]

                if "NoDriveTypeAutoRun" in value_name and autorun_value is not None:
                    result.stdout = f"    {value_name}    REG_DWORD    {autorun_value}\n"
                elif "DisableAutoplay" in value_name and autoplay_value is not None:
                    result.stdout = f"    {value_name}    REG_DWORD    {autoplay_value}\n"
                else:
                    # Simulate key not found
                    result.returncode = 1
                    result.stderr = "Error: The system was unable to find the specified registry key or value."

        return result

    return fake_run


def test_win_autorun_discovered():
    """Test that the module is discovered and has correct metadata."""
    mod = _get_module()
    assert mod.name == "win_autorun"
    assert mod.category == "security"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def _codes(result):
    return {f.code.rsplit(".", 1)[-1]: f for f in result.findings}


def test_win_autorun_healthy():
    """0x95 (the Windows default value) covers removable drives; AutoPlay off."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_reg_query_run(autorun_value="0x95", autoplay_value="1")):
        result = mod.check(_make_profile())
    assert set(_codes(result)) == {"autorun_disabled_full", "autoplay_disabled"}
    assert all(f.severity == Severity.INFO for f in result.findings)


def test_win_autorun_enabled_for_removable_drives():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_reg_query_run(autorun_value="0", autoplay_value="1")):
        result = mod.check(_make_profile())
    assert _codes(result)["autorun_enabled"].severity == Severity.WARNING


def test_hex_values_are_compared_as_numbers_not_decimal_text():
    """Regression: '0xff' / '0x4' are masks; 0x91 does not cover removable drives (0x04)."""
    mod = _get_module()
    for value, expect_warning in (("0xff", False), ("0x4", False), ("0x91", False), ("145", False)):
        with patch("subprocess.run", side_effect=_fake_reg_query_run(autorun_value=value, autoplay_value="1")):
            result = mod.check(_make_profile())
        assert ("autorun_enabled" in _codes(result)) is expect_warning, value


def test_win_autorun_not_found_is_the_safe_windows_default():
    """Regression: an absent NoDriveTypeAutoRun (Windows default 0x95) was a WARNING."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_reg_query_run(autorun_value=None, autoplay_value="1")):
        result = mod.check(_make_profile())
    assert "autorun_enabled" not in _codes(result)
    assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_win_autoplay_on_is_information_not_a_warning():
    mod = _get_module()
    for value in ("0", None):
        with patch("subprocess.run", side_effect=_fake_reg_query_run(autorun_value="0x95", autoplay_value=value)):
            result = mod.check(_make_profile())
        f = _codes(result)["autoplay_enabled"]
        assert f.severity == Severity.INFO


def test_win_autorun_both_off_by_default_are_not_warnings():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_reg_query_run(autorun_value="0", autoplay_value="0")):
        result = mod.check(_make_profile())
    assert len([f for f in result.findings if f.severity == Severity.WARNING]) == 1


def test_unreadable_registry_is_not_clean():
    mod = _get_module()

    def denied(cmd, **kw):
        r = MagicMock(); r.returncode = 1; r.stdout = ""; r.stderr = "ERROR: Access is denied."
        return r

    with patch("subprocess.run", side_effect=denied):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_one_unreadable_value_is_listed():
    mod = _get_module()
    base = _fake_reg_query_run(autorun_value="0x95", autoplay_value="1")

    def run(cmd, **kw):
        if "DisableAutoplay" in cmd:
            r = MagicMock(); r.returncode = 1; r.stdout = ""; r.stderr = "ERROR: Access is denied."
            return r
        return base(cmd, **kw)

    with patch("subprocess.run", side_effect=run):
        result = mod.check(_make_profile())
    assert "couldnt_check" in _codes(result)


def test_win_autorun_fix_provides_guidance():
    """Test that fix provides informational guidance without modifying system."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_reg_query_run(
        autorun_value="0",
        autoplay_value="0"
    )):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    # Should have 2 actions (one for each warning)
    assert len(fix.actions) == 2
    # Both should be successful (informational only)
    assert fix.all_succeeded
    # Actions should contain guidance text
    assert any("Group Policy" in a.description for a in fix.actions)
    assert any("Settings" in a.description for a in fix.actions)


def test_win_autorun_fix_autorun_only():
    """Test fix when only AutoRun needs attention."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_reg_query_run(
        autorun_value="0",
        autoplay_value="1"
    )):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    # Should have 1 action (only AutoRun enabled)
    assert len(fix.actions) == 1
    assert "AutoRun" in fix.actions[0].title
    assert fix.all_succeeded


def test_win_autorun_fix_autoplay_only():
    """Test fix when only AutoPlay needs attention."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_reg_query_run(
        autorun_value="0x95",
        autoplay_value="0"
    )):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    # Should have 1 action (only AutoPlay enabled)
    assert len(fix.actions) == 1
    assert "AutoPlay" in fix.actions[0].title
    assert fix.all_succeeded


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.win_autorun.") for c in declared)


def test_recommended_values_never_warn():
    """0x91 (what the guide recommended) and 0xFF are protective; they must not warn."""
    mod = _get_module()
    for value in ("0x91", "0xff", "0xFF"):
        with patch("subprocess.run", side_effect=_fake_reg_query_run(autorun_value=value, autoplay_value="1")):
            result = mod.check(_make_profile())
        assert "autorun_enabled" not in _codes(result), value
        assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_autorun_warning_text_does_not_claim_usb_executables():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_reg_query_run(autorun_value="0", autoplay_value="1")):
        result = mod.check(_make_profile())
    f = _codes(result)["autorun_enabled"]
    assert "USB" in f.description and "no longer" in f.description
    assert "plug in a USB drive that has malicious" not in f.description
