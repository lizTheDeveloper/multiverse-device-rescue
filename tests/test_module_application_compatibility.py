import sys
from pathlib import Path
from unittest.mock import patch, MagicMock
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile(architecture="arm64"):
    return SystemProfile(
        platform=Platform.DARWIN,
        os_name="macOS",
        os_version="15.2",
        architecture=architecture,
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    mod = next(m for m in modules if m.name == "application_compatibility")
    mod.application_dirs = []  # tests must not read the real /Applications
    return mod


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# system_profiler SPApplicationsDataType -json real shape (macOS 26.3.1):
# {"_name","arch_kind","lastModified" ("...Z"),"path","version"}; arch_kind is
# arch_arm_i64 (Universal), arch_arm (Apple Silicon) or arch_i64 (Intel).
import json

KIND = {"Universal": "arch_arm_i64", "Apple Silicon": "arch_arm", "Intel": "arch_i64"}


def _app(name, kind, modified="2099-01-01T00:00:00Z", version="1.0"):
    return {"_name": name, "arch_kind": KIND[kind], "lastModified": modified,
            "path": f"/Applications/{name}.app", "version": version}


def _fake(apps, rosetta=True, profiler_rc=0):
    def fake_run(cmd, **kwargs):
        if cmd[0] == "arch":
            return _make_subprocess_result(returncode=0 if rosetta else 1)
        if cmd[0] == "system_profiler":
            return _make_subprocess_result(
                stdout=json.dumps({"SPApplicationsDataType": apps}), returncode=profiler_rc)
        return _make_subprocess_result(returncode=1)
    return fake_run


def _fake_run_no_apps():
    return _fake([], profiler_rc=1)


def _fake_run_only_modern_apps():
    return _fake([_app("Finder", "Universal"), _app("Safari", "Apple Silicon")])


def _fake_run_with_32bit_apps():
    return _fake([_app("Finder", "Universal")])


def _fake_run_intel_apps_no_rosetta():
    return _fake([_app("Safari", "Apple Silicon"), _app("IntelApp", "Intel"),
                  _app("AdobeApp", "Intel")], rosetta=False)


def _fake_run_intel_apps_with_rosetta():
    return _fake([_app("Safari", "Apple Silicon"), _app("IntelApp", "Intel")])


def _fake_run_with_outdated_apps():
    return _fake([_app("RecentApp", "Universal"),
                  _app("OutdatedApp", "Intel", "2022-06-15T09:45:30Z"),
                  _app("VeryOldApp", "Universal", "2021-03-01T11:20:45Z")])


def _fake_run_mixed_architectures():
    return _fake([_app("Universal1", "Universal"), _app("Universal2", "Universal"),
                  _app("AppleSilicon1", "Apple Silicon"), _app("Intel1", "Intel")])


def test_application_compatibility_discovered():
    """Module should be discoverable with correct properties"""
    mod = _get_module()
    assert mod.name == "application_compatibility"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.DARWIN in mod.platforms


def test_application_compatibility_no_apps():
    """A failed app list is 'couldn't check', never a clean result."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_apps()):
        result = mod.check(_make_profile())
    assert result.supported is False
    assert result.unsupported_reason


def test_application_compatibility_only_modern_apps():
    """Only modern apps should still produce architecture breakdown"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_only_modern_apps()):
        result = mod.check(_make_profile())
    # Should have at least architecture breakdown
    assert result.has_issues
    assert any(f.data.get("check") == "architecture_breakdown" for f in result.findings)


def test_application_compatibility_detects_32bit_apps(tmp_path):
    """32-bit apps (found in the Applications folder; `file -b` says i386) warn."""
    import plistlib
    app = tmp_path / "LegacyTool.app" / "Contents"
    (app / "MacOS").mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps(
        {"CFBundleName": "LegacyTool", "CFBundleExecutable": "LegacyTool"}))
    (app / "MacOS" / "LegacyTool").write_bytes(b"")
    base = _fake_run_with_32bit_apps()

    def fake_run(cmd, **kwargs):
        if cmd[0] == "file":
            return _make_subprocess_result(stdout="Mach-O executable i386\n")
        return base(cmd, **kwargs)

    mod = _get_module()
    mod.application_dirs = [str(tmp_path)]
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    bit32 = [f for f in result.findings if f.data.get("check") == "32bit_apps"]
    assert len(bit32) == 1
    assert bit32[0].severity == Severity.WARNING
    assert bit32[0].data["apps"] == ["LegacyTool"]


def test_apps_missing_from_profiler_are_found_and_classified(tmp_path):
    """Real Mac: the profiler listed only /System apps; /Applications ones were missed.
    `file -b` real output for a universal and an Intel-only program."""
    import plistlib
    outputs = {
        "Both": "Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64]\n",
        "OnlyIntel": "Mach-O 64-bit executable x86_64\n",
    }
    for name in outputs:
        c = tmp_path / f"{name}.app" / "Contents"
        (c / "MacOS").mkdir(parents=True)
        (c / "Info.plist").write_bytes(plistlib.dumps(
            {"CFBundleName": name, "CFBundleExecutable": name}))
    base = _fake([_app("TextEdit", "Universal")])

    def fake_run(cmd, **kwargs):
        if cmd[0] == "file":
            return _make_subprocess_result(stdout=outputs[Path(cmd[-1]).name])
        return base(cmd, **kwargs)

    mod = _get_module()
    mod.application_dirs = [str(tmp_path)]
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    breakdown = next(f for f in result.findings if f.data.get("check") == "architecture_breakdown")
    assert breakdown.data["total"] == 3
    assert breakdown.data["universal"] == 2
    assert breakdown.data["intel"] == 1


def test_rosetta_check_that_cannot_run_is_not_reported_as_missing():
    base = _fake_run_intel_apps_with_rosetta()

    def fake_run(cmd, **kwargs):
        if cmd[0] == "arch":
            import subprocess
            raise subprocess.TimeoutExpired("arch", 10)
        return base(cmd, **kwargs)

    mod = _get_module()
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    checks = [f.data.get("check") for f in result.findings]
    assert "intel_without_rosetta" not in checks
    assert "rosetta_unknown" in checks


def test_application_compatibility_intel_without_rosetta():
    """Intel apps on Apple Silicon without Rosetta should produce WARNING"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_intel_apps_no_rosetta()):
        result = mod.check(_make_profile(architecture="arm64"))
    assert result.has_issues
    # Should have finding for Intel without Rosetta
    intel_findings = [f for f in result.findings if f.data.get("check") == "intel_without_rosetta"]
    assert len(intel_findings) == 1
    assert intel_findings[0].severity == Severity.WARNING
    # Should mention specific Intel apps
    apps = intel_findings[0].data.get("apps", [])
    assert "IntelApp" in apps
    assert "AdobeApp" in apps


def test_application_compatibility_intel_with_rosetta():
    """Intel apps on Apple Silicon with Rosetta should produce INFO"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_intel_apps_with_rosetta()):
        result = mod.check(_make_profile(architecture="arm64"))
    assert result.has_issues
    # Should have finding for Intel with Rosetta (INFO)
    intel_findings = [f for f in result.findings if f.data.get("check") == "intel_with_rosetta"]
    assert len(intel_findings) == 1
    assert intel_findings[0].severity == Severity.INFO


def test_application_compatibility_intel_on_x86():
    """Intel apps on Intel Mac should not flag Rosetta issues"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_intel_apps_with_rosetta()):
        result = mod.check(_make_profile(architecture="x86_64"))
    # Should not have Rosetta-related findings
    rosetta_findings = [f for f in result.findings
                       if "rosetta" in f.data.get("check", "").lower()]
    assert len(rosetta_findings) == 0


def test_application_compatibility_detects_outdated_apps():
    """Apps not updated in >2 years should produce INFO finding"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_outdated_apps()):
        result = mod.check(_make_profile(architecture="arm64"))
    assert result.has_issues
    # Should have finding for outdated apps
    outdated_findings = [f for f in result.findings if f.data.get("check") == "outdated_apps"]
    assert len(outdated_findings) == 1
    assert outdated_findings[0].severity == Severity.INFO


def test_application_compatibility_architecture_breakdown():
    """Should always provide architecture breakdown"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_mixed_architectures()):
        result = mod.check(_make_profile(architecture="arm64"))
    assert result.has_issues
    # Should have architecture breakdown
    breakdown_findings = [f for f in result.findings if f.data.get("check") == "architecture_breakdown"]
    assert len(breakdown_findings) == 1
    breakdown = breakdown_findings[0].data
    assert breakdown.get("total") == 4
    assert breakdown.get("universal") == 2
    assert breakdown.get("apple_silicon") == 1
    assert breakdown.get("intel") == 1
    assert breakdown.get("32bit") == 0


def test_application_compatibility_fix_is_informational():
    """fix() should return informational actions, never modify system"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_32bit_apps()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed
    assert fix.all_succeeded
    # Should have actions
    assert len(fix.actions) > 0
    # All actions should be SAFE risk level (informational)
    assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)
    # All actions should mark success=True
    assert all(a.success for a in fix.actions)


def test_application_compatibility_fix_creates_actions_per_finding():
    """Should create one action per finding"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_32bit_apps()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # Should have one action per finding
    assert len(fix.actions) == len(check.findings)


def test_application_compatibility_32bit_action_has_guidance(tmp_path):
    """Fix for 32-bit apps should provide remediation guidance"""
    import plistlib
    app = tmp_path / "LegacyTool.app" / "Contents"
    (app / "MacOS").mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps(
        {"CFBundleName": "LegacyTool", "CFBundleExecutable": "LegacyTool"}))
    base = _fake_run_with_32bit_apps()
    mod = _get_module()
    mod.application_dirs = [str(tmp_path)]

    def fake_run(cmd, **kwargs):
        if cmd[0] == "file":
            return _make_subprocess_result(stdout="Mach-O executable i386\n")
        return base(cmd, **kwargs)

    with patch("subprocess.run", side_effect=fake_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # Find action for 32-bit apps
    bit32_actions = [a for a in fix.actions if "32-bit" in a.title]
    assert len(bit32_actions) > 0
    action = bit32_actions[0]
    # Should mention action to address (download, update, replace, remove, etc.)
    description = action.description.lower()
    assert any(word in description for word in ["download", "update", "replace", "remove", "uninstall"])


def test_application_compatibility_rosetta_action_has_guidance():
    """Fix for missing Rosetta should provide installation guidance"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_intel_apps_no_rosetta()):
        check = mod.check(_make_profile(architecture="arm64"))
        fix = mod.fix(check, Mode.MANUAL)
    # Find action for Rosetta
    rosetta_actions = [a for a in fix.actions if "rosetta" in a.title.lower()]
    # Should have at least one Rosetta-related action
    assert len(rosetta_actions) > 0
    action = rosetta_actions[0]
    # Should mention installation steps
    description = action.description.lower()
    assert "install" in description or "softwareupdate" in description
