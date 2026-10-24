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
    return next(m for m in modules if m.name == "kext_audit")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


def _fake_run_no_third_party_kexts():
    """No third-party kexts loaded"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "kextstat" in cmd_str:
            # Only Apple kexts
            return _make_subprocess_result(
                "Index Refs Address            Size       Wired      Name (Version) <Linked Against>\n"
                "    1    0 0xffffff7f80000000 0x1000     0x1000     com.apple.driver.AppleACPIPlatform (1.0) <7 6 5 4 3 1>\n"
                "    2    0 0xffffff7f80001000 0x2000     0x2000     com.apple.driver.AppleNVMe (2.0) <7 6 5 4 3 1>\n"
            )
        elif "find" in cmd_str:
            return _make_subprocess_result("")
        return _make_subprocess_result()
    return fake_run


def _fake_run_with_virtualbox():
    """VirtualBox kext loaded"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "kextstat" in cmd_str:
            return _make_subprocess_result(
                "Index Refs Address            Size       Wired      Name (Version) <Linked Against>\n"
                "    1    0 0xffffff7f80000000 0x1000     0x1000     com.apple.driver.AppleACPIPlatform (1.0) <7 6 5 4 3 1>\n"
                "    2    3 0xffffff7f80001000 0x5000     0x4000     org.virtualbox.kext.VBoxDrv (7.0.6) <7 6 5 4 3 1>\n"
                "    3    1 0xffffff7f80006000 0x2000     0x1000     org.virtualbox.kext.VBoxNetFlt (7.0.6) <2 1>\n"
            )
        elif "find" in cmd_str:
            return _make_subprocess_result("")
        return _make_subprocess_result()
    return fake_run


def _fake_run_with_vmware():
    """VMware kext loaded"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "kextstat" in cmd_str:
            return _make_subprocess_result(
                "Index Refs Address            Size       Wired      Name (Version) <Linked Against>\n"
                "    1    0 0xffffff7f80000000 0x1000     0x1000     com.apple.driver.AppleACPIPlatform (1.0) <7 6 5 4 3 1>\n"
                "    2    2 0xffffff7f80001000 0x3000     0x2000     com.vmware.kext.vmci (13.5.12) <7 6 5 4 3 1>\n"
            )
        elif "find" in cmd_str:
            return _make_subprocess_result("")
        return _make_subprocess_result()
    return fake_run


def _fake_run_with_unsigned_kext():
    """Unsigned third-party kext loaded"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "kextstat" in cmd_str:
            return _make_subprocess_result(
                "Index Refs Address            Size       Wired      Name (Version) <Linked Against>\n"
                "    1    0 0xffffff7f80000000 0x1000     0x1000     com.apple.driver.AppleACPIPlatform (1.0) <7 6 5 4 3 1>\n"
                "    2    1 0xffffff7f80001000 0x3000     0x2000     com.example.driver.Unsigned (1.0.0)\n"
            )
        elif "find" in cmd_str:
            return _make_subprocess_result("")
        return _make_subprocess_result()
    return fake_run


def _fake_run_with_kext_files():
    """Kext files in /Library/Extensions/"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "kextstat" in cmd_str:
            return _make_subprocess_result(
                "Index Refs Address            Size       Wired      Name (Version) <Linked Against>\n"
                "    1    0 0xffffff7f80000000 0x1000     0x1000     com.apple.driver.AppleACPIPlatform (1.0) <7 6 5 4 3 1>\n"
            )
        elif "find" in cmd_str:
            return _make_subprocess_result(
                "/Library/Extensions/OldDriver.kext\n"
                "/Library/Extensions/LegacyHW.kext\n"
            )
        return _make_subprocess_result()
    return fake_run


def test_kext_audit_discovered():
    mod = _get_module()
    assert mod.name == "kext_audit"
    assert mod.category == "security"
    assert mod.risk_level == RiskLevel.SAFE


def test_kext_audit_no_third_party_kexts():
    """No third-party kexts should result in no issues"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_third_party_kexts()):
        result = mod.check(_make_profile())
    assert not result.has_issues


def test_kext_audit_virtualbox_detected():
    """VirtualBox kext should be flagged as WARNING"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_virtualbox()):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have warnings for VirtualBox kexts
    vbox_findings = [f for f in result.findings if "VirtualBox" in f.title or "virtualbox" in str(f.data)]
    assert len(vbox_findings) > 0
    assert any(f.severity == Severity.WARNING for f in vbox_findings)


def test_kext_audit_vmware_detected():
    """VMware kext should be flagged as WARNING"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_vmware()):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have warnings for VMware kexts
    vmware_findings = [f for f in result.findings if "VMware" in f.title or "vmware" in str(f.data)]
    assert len(vmware_findings) > 0
    assert any(f.severity == Severity.WARNING for f in vmware_findings)


def test_kext_audit_unsigned_kext_critical():
    """A loaded third-party kext is a WARNING; kextstat can't show a signature, so no CRITICAL guess"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_unsigned_kext()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.severity == Severity.WARNING for f in result.findings)
    assert not any(f.severity == Severity.CRITICAL for f in result.findings)


def test_kext_audit_kext_files_detected(tmp_path):
    """Kext files in /Library/Extensions/ that are not loaded are reported as INFO"""
    mod = _get_module()
    # The module checks the directory exists before shelling out to `find`, so
    # without a real directory here the mocked `find` was never reached.
    mod.extensions_dir = str(tmp_path)
    with patch("subprocess.run", side_effect=_fake_run_with_kext_files()):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have findings about kext files
    kext_file_findings = [f for f in result.findings if f.data.get("source") == "filesystem"]
    assert len(kext_file_findings) > 0
    # Files on disk that are not loaded are information, not a warning
    assert all(f.severity == Severity.INFO for f in kext_file_findings)


def test_kext_audit_fix_is_informational():
    """fix() should be informational and not modify anything"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_virtualbox()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have at least one action
    assert len(fix.actions) > 0


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.kext_audit.") for c in declared)


# Real output on macOS 26 (Apple Silicon): only Apple components load; leftovers sit in /Library/Extensions.
_REAL_KEXTSTAT = (
    "Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n"
    "   10   21 0xfffffe0007c6fe30 0x1eb80    0x1eb80    com.apple.kec.corecrypto (26.0) 4EB81262-2BA1-3D00-804A-F3C2D2C39DCA <9 8 7 6 5 3>\n"
)
_REAL_SYSEXT = (
    "4 extension(s)\n"
    "--- com.apple.system_extension.cmio (Go to 'System Settings > ...' to modify these system extension(s))\n"
    "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
    "*\t*\t2MMRE5MTB8\tcom.obsproject.obs-studio.mac-camera-extension (32.2.2/31845296735)\tOBS Virtual Camera\t[activated enabled]\n"
)


def _make_kext(root, name, bundle_id):
    d = root / f"{name}.kext" / "Contents"
    d.mkdir(parents=True)
    import plistlib
    (d / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": bundle_id}))


def _real_run(kextstat=_REAL_KEXTSTAT, kextstat_rc=0, find_dirs=()):
    def fake_run(cmd, **kwargs):
        if cmd[0] == "kextstat":
            return _make_subprocess_result(kextstat, returncode=kextstat_rc)
        if cmd[0] == "find":
            return _make_subprocess_result("\n".join(str(d) for d in find_dirs))
        if cmd[0] == "systemextensionsctl":
            return _make_subprocess_result(_REAL_SYSEXT)
        return _make_subprocess_result()
    return fake_run


def test_unloaded_leftover_kext_is_info_and_says_not_running(tmp_path):
    mod = _get_module()
    mod.extensions_dir = str(tmp_path)
    _make_kext(tmp_path, "usbserial", "com.example.usbserial")
    with patch("subprocess.run", side_effect=_real_run(find_dirs=[tmp_path / "usbserial.kext"])):
        result = mod.check(_make_profile())
    f = next(f for f in result.findings if f.data.get("check") == "kext_file")
    assert f.severity == Severity.INFO and "not running" in f.description
    assert not any(f.severity in (Severity.WARNING, Severity.CRITICAL) for f in result.findings)


def test_loaded_kext_file_is_not_reported_twice(tmp_path):
    mod = _get_module()
    mod.extensions_dir = str(tmp_path)
    _make_kext(tmp_path, "vbox", "org.virtualbox.kext.VBoxDrv")
    ks = _REAL_KEXTSTAT + "   99    0 0xfffffe0007c6fe30 0x1000 0x1000 org.virtualbox.kext.VBoxDrv (7.0) AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE <9 8>\n"
    with patch("subprocess.run", side_effect=_real_run(kextstat=ks, find_dirs=[tmp_path / "vbox.kext"])):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") == "kext_file" for f in result.findings)
    assert any(f.data.get("check") == "loaded_third_party_kext" for f in result.findings)


def test_kextstat_failure_is_said(tmp_path):
    mod = _get_module()
    mod.extensions_dir = str(tmp_path)
    with patch("subprocess.run", side_effect=_real_run(kextstat="", kextstat_rc=1)):
        result = mod.check(_make_profile())
    assert any(f.code == "security.kext_audit.couldnt_check" for f in result.findings)


def test_system_extensions_are_listed(tmp_path):
    mod = _get_module()
    mod.extensions_dir = str(tmp_path)
    with patch("subprocess.run", side_effect=_real_run()):
        result = mod.check(_make_profile())
    f = next(f for f in result.findings if f.data.get("check") == "system_extensions")
    assert f.data["extensions"][0]["bundle_id"] == "com.obsproject.obs-studio.mac-camera-extension"
    assert f.severity == Severity.INFO


def test_fix_never_suggests_rm_rf_or_sudo(tmp_path):
    mod = _get_module()
    mod.extensions_dir = str(tmp_path)
    _make_kext(tmp_path, "usbserial", "com.example.usbserial")
    with patch("subprocess.run", side_effect=_real_run(find_dirs=[tmp_path / "usbserial.kext"])):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.actions
    assert not any("rm -rf" in a.description or "sudo" in a.description for a in fix.actions)
