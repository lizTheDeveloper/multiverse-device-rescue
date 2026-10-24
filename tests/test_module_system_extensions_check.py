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
    return next(m for m in modules if m.name == "system_extensions_check")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


def _real(rows):
    """Build `systemextensionsctl list` output in its real tab-separated layout
    (captured on macOS 26). rows = (category, bundle, version, name, state)."""
    out = [f"{len(rows)} extension(s)"]
    seen = []
    for cat, bundle, ver, name, state in rows:
        if cat not in seen:
            seen.append(cat)
            out.append(
                f"--- com.apple.system_extension.{cat} (Go to 'System Settings > General > "
                "Login Items & Extensions' to modify these system extension(s))"
            )
            out.append("enabled\tactive\tteamID\tbundleID (version)\tname\t[state]")
        mark = "*" if state == "activated enabled" else ""
        out.append(f"{mark}\t{mark}\tTEAM123456\t{bundle} ({ver})\t{name}\t[{state}]")
    return "\n".join(out) + "\n"


def _fake_run_with_active_endpoint_security():
    """System with active endpoint security extension (CrowdStrike)"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "systemextensionsctl" in cmd_str:
            output = _real([('endpoint_security', 'com.crowdstrike.falconxf', '7.1/1', 'CrowdStrike Falcon', 'activated enabled'), ('network_extension', 'com.example.networkext', '1.0/1', 'Example VPN', 'activated enabled')])
            return _make_subprocess_result(stdout=output)
        return _make_subprocess_result()

    return fake_run


def _fake_run_with_waiting_endpoint_security():
    """System with endpoint security extension awaiting user approval"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "systemextensionsctl" in cmd_str:
            output = _real([('endpoint_security', 'com.sentinelone.sentinel', '1.0/1', 'SentinelOne', 'activated waiting for user')])
            return _make_subprocess_result(stdout=output)
        return _make_subprocess_result()

    return fake_run


def _fake_run_with_terminated_extensions():
    """System with terminated extensions"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "systemextensionsctl" in cmd_str:
            output = _real([('endpoint_security', 'com.vmware.carbonblack', '1.0/1', 'Carbon Black', 'terminated waiting to uninstall on reboot'), ('driver_extension', 'com.example.driver', '1.0/1', 'Example Driver', 'activated enabled')])
            return _make_subprocess_result(stdout=output)
        return _make_subprocess_result()

    return fake_run


def _fake_run_no_extensions():
    """System with no extensions"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "systemextensionsctl" in cmd_str:
            output = _real([])
            return _make_subprocess_result(stdout=output)
        return _make_subprocess_result()

    return fake_run


def _fake_run_command_not_found():
    """System where systemextensionsctl is not available"""
    def fake_run(cmd, **kwargs):
        raise OSError("Command not found")

    return fake_run


def _fake_run_no_endpoint_security():
    """System with only network and driver extensions (no endpoint security)"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "systemextensionsctl" in cmd_str:
            output = _real([('network_extension', 'com.example.networkext', '1.0/1', 'Example VPN', 'activated enabled'), ('driver_extension', 'com.example.driver', '1.0/1', 'Example Driver', 'activated enabled')])
            return _make_subprocess_result(stdout=output)
        return _make_subprocess_result()

    return fake_run


def test_system_extensions_check_discovered():
    """Module is properly discovered and has correct metadata"""
    mod = _get_module()
    assert mod.name == "system_extensions_check"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.DARWIN in mod.platforms


def test_system_extensions_check_active_endpoint_security():
    """System with active endpoint security extension"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_active_endpoint_security()):
        result = mod.check(_make_profile())

    # Should have findings (informational about extensions list)
    assert result.has_issues

    # Should report extensions list
    assert any(f.data.get("check") == "extensions_list" for f in result.findings)

    # Should identify CrowdStrike as a known product
    ext_list_finding = next(
        f for f in result.findings if f.data.get("check") == "extensions_list"
    )
    assert "CrowdStrike Falcon" in ext_list_finding.data.get("known_security_products", [])

    # Should NOT have warnings
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_system_extensions_check_waiting_endpoint_security():
    """System with endpoint security extension awaiting approval (WARNING)"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_waiting_endpoint_security()):
        result = mod.check(_make_profile())

    # Should have findings
    assert result.has_issues

    # Should have warning about waiting endpoint security
    warning_findings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert len(warning_findings) > 0
    assert any(
        f.data.get("check") == "waiting_endpoint_security" for f in warning_findings
    )

    # Warning should mention the extension waiting state
    waiting_finding = next(
        f
        for f in warning_findings
        if f.data.get("check") == "waiting_endpoint_security"
    )
    assert "sentinel" in waiting_finding.description.lower()
    assert "approval" in waiting_finding.description.lower()


def test_system_extensions_check_terminated_extensions():
    """System with terminated extensions (WARNING)"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_terminated_extensions()):
        result = mod.check(_make_profile())

    # Should have findings
    assert result.has_issues

    # Terminated is usually a removed add-on awaiting a restart: INFO, not a warning
    terminated_finding = next(
        f for f in result.findings if f.data.get("check") == "terminated_extensions"
    )
    assert terminated_finding.severity == Severity.INFO
    assert "Carbon Black" in terminated_finding.description


def test_system_extensions_check_no_extensions():
    """System with no extensions"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_extensions()):
        result = mod.check(_make_profile())

    # Should have findings
    assert result.has_issues

    # Should report no extensions
    assert any(f.data.get("check") == "no_extensions" for f in result.findings)


def test_system_extensions_check_command_not_found():
    """System where systemextensionsctl is not available"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_command_not_found()):
        result = mod.check(_make_profile())

    # Could not list: say so, never look clean
    assert result.supported is False
    assert not result.findings


def test_system_extensions_check_no_endpoint_security():
    """System with only network/driver extensions (no endpoint security) (WARNING)"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_endpoint_security()):
        result = mod.check(_make_profile())

    # Should have findings
    assert result.has_issues

    # Normal state: INFO only
    assert not any(f.severity == Severity.WARNING for f in result.findings)
    assert any(f.data.get("check") == "no_endpoint_security" and f.severity == Severity.INFO for f in result.findings)


def test_system_extensions_check_fix_is_informational():
    """fix() should always succeed with informational messages"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_waiting_endpoint_security()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    # fix() should always succeed
    assert fix.all_succeeded

    # Should have actions for any warnings
    warnings = [f for f in check.findings if f.severity == Severity.WARNING]
    if warnings:
        assert len(fix.actions) > 0


def test_system_extensions_check_fix_active_extensions():
    """fix() with active extensions should provide management guidance"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_active_endpoint_security()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    # fix() should always succeed
    assert fix.all_succeeded

    # Should have at least one action (extensions overview)
    assert len(fix.actions) > 0


def test_system_extensions_check_parsing():
    from modules.integrity.system_extensions_check import _parse_systemextensionsctl

    output = _real([
        ("cmio", "com.obsproject.obs-studio.mac-camera-extension", "32.2.2/3", "OBS Virtual Camera", "activated enabled"),
        ("cmio", "com.opalcamera.Opal.v2.opalCameraExtension", "1.1.2/24", "opalCameraExtension", "activated enabled"),
        ("endpoint_security", "com.example.edr", "1/1", "Example EDR", "activated waiting for user"),
    ])
    extensions = _parse_systemextensionsctl(output)

    assert len(extensions) == 3
    assert extensions[0]["name"] == "OBS Virtual Camera"
    assert extensions[0]["bundle_id"] == "com.obsproject.obs-studio.mac-camera-extension"
    assert extensions[0]["state"] == "activated_enabled"
    assert extensions[2]["category"] == "com.apple.system-extension.endpoint-security"
    assert extensions[2]["state"] == "activated_waiting_for_user"


def test_real_output_counts_and_no_false_warning():
    mod = _get_module()
    out = _real([
        ("cmio", "com.a.cam", "1/1", "Cam A", "activated enabled"),
        ("cmio", "com.b.cam", "1/1", "Cam B", "activated enabled"),
        ("driver_extension", "com.c.drv", "1/1", "Drv", "activated enabled"),
        ("driver_extension", "com.d.drv", "1/1", "Drv D", "activated enabled"),
    ])
    with patch("subprocess.run", return_value=_make_subprocess_result(stdout=out)):
        result = mod.check(_make_profile())
    assert result.findings[0].title == "Installed system add-ons: 4 total, 4 active"
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_unparseable_output_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", return_value=_make_subprocess_result(stdout="something unexpected\n")):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_failed_command_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", return_value=_make_subprocess_result(stdout="", returncode=1)):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_system_extensions_check_known_products():
    """Test the known security products identification"""
    from modules.integrity.system_extensions_check import (
        _identify_known_security_products,
    )

    extensions = [
        {
            "name": "CrowdStrike Falcon",
            "bundle_id": "com.crowdstrike.falconxf",
            "state": "activated_enabled",
        },
        {
            "name": "Microsoft Defender",
            "bundle_id": "com.microsoft.wdav",
            "state": "activated_enabled",
        },
        {
            "name": "SentinelOne",
            "bundle_id": "com.sentinelone.sentinel",
            "state": "activated_enabled",
        },
    ]

    products = _identify_known_security_products(extensions)

    assert "CrowdStrike Falcon" in products
    assert "Microsoft Defender" in products
    assert "SentinelOne Singularity" in products


def test_tab_inside_an_extension_name_does_not_shift_the_state():
    from modules.integrity.system_extensions_check import _parse_systemextensionsctl
    out = (
        "1 extension(s)\n"
        "--- com.apple.system_extension.endpoint_security (Go to 'System Settings')\n"
        "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
        "*\t*\tTEAM123456\tcom.example.edr (1/1)\tExample\tEDR\t[activated enabled]\n"
    )
    ext = _parse_systemextensionsctl(out)
    assert len(ext) == 1
    assert ext[0]["state"] == "activated_enabled"
    assert ext[0]["name"] == "Example\tEDR"
