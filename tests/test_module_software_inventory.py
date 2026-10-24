import sys
import json
from pathlib import Path
from unittest.mock import patch, MagicMock
from datetime import datetime, timedelta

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
    mod = next(m for m in modules if m.name == "software_inventory")
    mod.application_dirs = []  # tests must not read the real /Applications
    return mod


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


def _fake_run_healthy():
    """Mock subprocess for healthy app inventory (recent apps, all 64-bit)."""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "system_profiler" in cmd[0]:
            apps_data = {
                "SPApplicationsDataType": [
                    {
                        "_name": "Finder",
                        "version": "15.2",
                        "lastModified": (
                            datetime.now() - timedelta(days=30)
                        ).isoformat(),
                    },
                    {
                        "_name": "Safari",
                        "version": "18.1",
                        "lastModified": (
                            datetime.now() - timedelta(days=45)
                        ).isoformat(),
                    },
                    {
                        "_name": "VS Code",
                        "version": "1.90.0",
                        "lastModified": (
                            datetime.now() - timedelta(days=60)
                        ).isoformat(),
                    },
                    {
                        "_name": "Chrome",
                        "version": "127.0.0.1",
                        "lastModified": (
                            datetime.now() - timedelta(days=20)
                        ).isoformat(),
                    },
                ]
            }
            return _make_subprocess_result(stdout=json.dumps(apps_data))
        return _make_subprocess_result()
    return fake_run


def _fake_run_old_1year():
    """Mock subprocess for apps with >1 year old apps."""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "system_profiler" in cmd[0]:
            apps_data = {
                "SPApplicationsDataType": [
                    {
                        "_name": "Finder",
                        "version": "15.2",
                        "lastModified": (
                            datetime.now() - timedelta(days=30)
                        ).isoformat(),
                    },
                    {
                        "_name": "Old App",
                        "version": "1.0.0",
                        "lastModified": (
                            datetime.now() - timedelta(days=400)
                        ).isoformat(),
                    },
                    {
                        "_name": "Very Old App",
                        "version": "2.3.1",
                        "lastModified": (
                            datetime.now() - timedelta(days=800)
                        ).isoformat(),
                    },
                ]
            }
            return _make_subprocess_result(stdout=json.dumps(apps_data))
        return _make_subprocess_result()
    return fake_run


def _fake_run_empty():
    """Mock subprocess for system with no applications."""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "system_profiler" in cmd[0]:
            apps_data = {"SPApplicationsDataType": []}
            return _make_subprocess_result(stdout=json.dumps(apps_data))
        return _make_subprocess_result()
    return fake_run


def _fake_run_error():
    """Mock subprocess error."""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "system_profiler" in cmd[0]:
            return _make_subprocess_result(returncode=1, stderr="Error")
        return _make_subprocess_result()
    return fake_run


def test_software_inventory_discovered():
    mod = _get_module()
    assert mod.name == "software_inventory"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.DARWIN in mod.platforms


def test_software_inventory_healthy():
    """Test healthy inventory with recent apps."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy()):
        result = mod.check(_make_profile())
    # Should only have INFO summary finding, no warnings
    assert any(f.data.get("check") == "software_summary" for f in result.findings)
    assert all(f.severity == Severity.INFO for f in result.findings)


def test_software_inventory_old_1year():
    """Test inventory with apps older than 1 year."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_old_1year()):
        result = mod.check(_make_profile())
    # Should have WARNING findings for old apps
    assert any(f.data.get("check") == "old_1year_apps" for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)  # age by file date is only a rough sign
    # Should also have 2-year old warning
    assert any(f.data.get("check") == "old_2year_apps" for f in result.findings)



def test_software_inventory_empty():
    """Test inventory with no applications."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_empty()):
        result = mod.check(_make_profile())
    # Should only have summary with zero count
    assert any(f.data.get("check") == "software_summary" for f in result.findings)
    assert any(
        f.data.get("total_apps") == 0 for f in result.findings
    )


def test_software_inventory_error():
    """Test handling of subprocess error."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_error()):
        result = mod.check(_make_profile())
    # Should handle gracefully with empty findings (no error bubble up)
    # When there's an error, we return empty apps list
    assert len(result.findings) == 0 or (
        len(result.findings) == 1
        and result.findings[0].data.get("check") == "software_summary"
    )


def test_software_inventory_fix_healthy():
    """Test fix for healthy inventory."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # Should have at least summary action
    assert len(fix.actions) > 0
    assert all(a.success for a in fix.actions)
    assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)


def test_software_inventory_fix_old_1year():
    """Test fix guidance for old apps."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_old_1year()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # Should have actions for both old-1year and old-2year
    assert any(
        "1+ year" in a.title or "year old" in a.title.lower()
        for a in fix.actions
    )
    assert any(
        "2+ year" in a.title or "2 years" in a.title.lower()
        for a in fix.actions
    )
    assert all(a.success for a in fix.actions)



def test_software_inventory_summary_contains_counts():
    """Test that summary contains app counts."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_old_1year()):
        result = mod.check(_make_profile())
    summary = next(
        f for f in result.findings if f.data.get("check") == "software_summary"
    )
    assert summary.data.get("total_apps") == 3
    assert summary.data.get("old_1year_count") == 1
    assert summary.data.get("old_2year_count") == 1


def test_software_inventory_all_succeeded():
    """Test that fix always succeeds (informational only)."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_old_1year()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed
    assert fix.all_succeeded


# --- real-format tests -----------------------------------------------------

def _profiler_run(apps, returncode=0):
    def fake_run(cmd, **kwargs):
        return _make_subprocess_result(
            stdout=json.dumps({"SPApplicationsDataType": apps}), returncode=returncode
        )
    return fake_run


def test_real_profiler_dates_with_z_suffix_are_compared():
    """system_profiler -json prints lastModified as '2023-02-25T03:41:32Z'
    (timezone-aware); comparing it with a naive now() used to raise silently."""
    mod = _get_module()
    apps = [
        {"_name": "Ancient", "version": "1.0", "lastModified": "2019-02-25T03:41:32Z",
         "path": "/Applications/Ancient.app"},
        {"_name": "Fresh", "version": "2.0", "lastModified": "2099-01-01T00:00:00Z",
         "path": "/Applications/Fresh.app"},
    ]
    with patch("subprocess.run", side_effect=_profiler_run(apps)):
        result = mod.check(_make_profile())
    old = [f for f in result.findings if f.data.get("check") == "old_2year_apps"]
    assert old and old[0].data["count"] == 1
    assert "Ancient (1.0)" in old[0].data["apps"]


def test_apps_in_applications_folder_missing_from_profiler_are_counted(tmp_path):
    """On a real Mac system_profiler listed only /System apps (294) and none of
    the ~100 apps in /Applications."""
    import plistlib
    app = tmp_path / "Example.app" / "Contents"
    app.mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps(
        {"CFBundleName": "Example", "CFBundleShortVersionString": "3.1"}))
    mod = _get_module()
    mod.application_dirs = [str(tmp_path)]
    sys_apps = [{"_name": "TextEdit", "version": "1.20", "lastModified": "2099-01-01T00:00:00Z",
                 "path": "/System/Applications/TextEdit.app"}]
    with patch("subprocess.run", side_effect=_profiler_run(sys_apps)):
        result = mod.check(_make_profile())
    summary = next(f for f in result.findings if f.data.get("check") == "software_summary")
    assert summary.data["total_apps"] == 2


def test_profiler_failure_without_any_apps_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_error()):
        result = mod.check(_make_profile())
    assert result.supported is False
    assert result.unsupported_reason


def test_missing_version_is_not_printed_as_unknown():
    mod = _get_module()
    apps = [{"_name": "NoVersion", "lastModified": "2019-02-25T03:41:32Z",
             "path": "/Applications/NoVersion.app"}]
    with patch("subprocess.run", side_effect=_profiler_run(apps)):
        result = mod.check(_make_profile())
    text = " ".join(f.description for f in result.findings)
    assert "Unknown" not in text and "None" not in text


def test_malformed_info_plist_does_not_break_the_check(tmp_path):
    bad = tmp_path / "Broken.app" / "Contents"
    bad.mkdir(parents=True)
    (bad / "Info.plist").write_text("<?xml version='1.0'?><plist><dict>\n<oops")
    mod = _get_module()
    mod.application_dirs = [str(tmp_path)]
    with patch("subprocess.run", side_effect=_profiler_run([])):
        result = mod.check(_make_profile())
    assert result.supported
    summary = next(f for f in result.findings if f.data.get("check") == "software_summary")
    assert summary.data["total_apps"] == 1


def test_self_updating_app_with_1980_plist_date_is_not_called_old(tmp_path):
    """Real Dropbox: Info.plist dated 1980, bundle and program updated days ago."""
    import os, plistlib
    app = tmp_path / "Dropbox.app" / "Contents"
    (app / "MacOS").mkdir(parents=True)
    plist = app / "Info.plist"
    plist.write_bytes(plistlib.dumps({"CFBundleName": "Dropbox", "CFBundleExecutable": "Dropbox"}))
    os.utime(plist, (315619200, 315619200))  # 1980-01-01
    (app / "MacOS" / "Dropbox").write_bytes(b"")  # now
    mod = _get_module()
    mod.application_dirs = [str(tmp_path)]
    with patch("subprocess.run", side_effect=_profiler_run([])):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") in ("old_1year_apps", "old_2year_apps") for f in result.findings)


def test_only_1980_dates_means_unknown_not_old(tmp_path):
    import os, plistlib
    app = tmp_path / "Old.app" / "Contents"
    app.mkdir(parents=True)
    plist = app / "Info.plist"
    plist.write_bytes(plistlib.dumps({"CFBundleName": "Old"}))
    for path in (plist, tmp_path / "Old.app"):
        os.utime(path, (315619200, 315619200))
    mod = _get_module()
    mod.application_dirs = [str(tmp_path)]
    with patch("subprocess.run", side_effect=_profiler_run([])):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") in ("old_1year_apps", "old_2year_apps") for f in result.findings)
