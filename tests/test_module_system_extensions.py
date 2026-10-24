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
    return next(m for m in modules if m.name == "system_extensions")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


def _fake_run_no_extensions():
    """No system extensions installed"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "systemextensionsctl" in cmd_str and "list" in cmd_str:
            return _make_subprocess_result("")
        return _make_subprocess_result()
    return fake_run


REAL_OUTPUT = (
    "4 extension(s)\n"
    "--- com.apple.system_extension.cmio (Go to 'System Settings > General > Login Items & Extensions > Camera Extensions' to modify these system extension(s))\n"
    "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
    "*\t*\t2MMRE5MTB8\tcom.obsproject.obs-studio.mac-camera-extension (32.2.2/31845296735)\tOBS Virtual Camera\t[activated enabled]\n"
    "*\t*\tRYV39G6US3\tcom.emeet.studio.next.mac-camera-extension (0.3/0.0.3)\tcom.emeet.studio.next.mac-camera-extension\t[activated enabled]\n"
    "*\t*\t97Z3HJWCRT\tcom.opalcamera.Opal.v2.opalCameraExtension (1.1.2/24)\topalCameraExtension\t[activated enabled]\n"
    "--- com.apple.system_extension.driver_extension (Go to 'System Settings > General > Login Items & Extensions > Driver Extensions' to modify these system extension(s))\n"
    "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
    "*\t*\t52444FG85C\tcom.silabs.cp210x (6.0.2/1)\tcom.silabs.cp210x\t[activated enabled]\n"
)


def _run_with(stdout, returncode=0):
    def fake_run(cmd, **kwargs):
        return _make_subprocess_result(stdout, "", returncode)
    return fake_run


def _fake_run_single_active_extension():
    return _run_with(REAL_OUTPUT)


def _fake_run_multiple_extensions():
    return _run_with(
        REAL_OUTPUT.replace("4 extension(s)", "5 extension(s)")
        + "\t*\tABCD123456\tcom.vendor.driverkit (1.5/1)\tVendor Driver\t[terminated waiting to uninstall on reboot]\n"
    )


def _fake_run_extension_waiting_approval():
    return _run_with(
        "1 extension(s)\n"
        "--- com.apple.system_extension.network_extension (Go to 'System Settings')\n"
        "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
        "\t*\tABCD123456\tcom.vendor.filter (1.0/1)\tVendor Filter\t[activated waiting for user]\n"
    )


def _fake_run_systemextensionsctl_not_available():
    return _run_with("", 127)


def test_system_extensions_discovered():
    mod = _get_module()
    assert mod.name == "system_extensions"
    assert mod.category == "security"
    assert mod.risk_level == RiskLevel.SAFE


def test_system_extensions_no_extensions():
    """No system extensions installed"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_extensions()):
        result = mod.check(_make_profile())
    # Empty output with exit 0 and no "0 extension(s)" line is not "none installed"
    assert result.supported is False
    with patch("subprocess.run", side_effect=_run_with("0 extension(s)\n")):
        result = mod.check(_make_profile())
    assert result.supported and not result.findings


def test_system_extensions_real_output_finds_all_four():
    """Regression: the old parser matched nothing in real output (0 findings, 4 installed)."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_single_active_extension()):
        result = mod.check(_make_profile())
    assert result.supported
    names = sorted(f.data["name"] for f in result.findings)
    assert len(names) == 4
    assert "OBS Virtual Camera" in names
    assert {f.data["category"] for f in result.findings} == {"cmio", "driver_extension"}


def test_system_extensions_unreadable_output_is_not_clean():
    mod = _get_module()
    garbage = "2 extension(s)\nsomething completely different\n"
    with patch("subprocess.run", side_effect=_run_with(garbage)):
        result = mod.check(_make_profile())
    assert result.supported is False
    assert result.unsupported_reason


def test_system_extensions_terminated_is_info_not_warning():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_multiple_extensions()):
        result = mod.check(_make_profile())
    term = [f for f in result.findings if f.data["name"] == "Vendor Driver"]
    assert term and term[0].severity == Severity.INFO


def test_system_extensions_single_active():
    """Single active extension reports as INFO"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_single_active_extension()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.severity == Severity.INFO for f in result.findings)
    assert any("active system extension" in f.title.lower() for f in result.findings)


def test_system_extensions_multiple_extensions():
    """Multiple extensions with different states and categories"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_multiple_extensions()):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have findings for active extensions
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    assert len(info_findings) >= 4


def test_system_extensions_waiting_approval():
    """Extension waiting for user approval reports as WARNING"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_extension_waiting_approval()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.severity == Severity.WARNING for f in result.findings)
    assert any("approval" in f.title.lower() or "unusual" in f.description.lower() for f in result.findings)


def test_system_extensions_not_available():
    """Gracefully handle systemextensionsctl not available"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_systemextensionsctl_not_available()):
        result = mod.check(_make_profile())
    assert result.supported is False
    assert not result.findings


def test_system_extensions_fix_is_informational():
    """fix() should always succeed with informational messages"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_multiple_extensions()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have actions for each finding
    assert len(fix.actions) == len(check.findings)


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.system_extensions.") for c in declared)
