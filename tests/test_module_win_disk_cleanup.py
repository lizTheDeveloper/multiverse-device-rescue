import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules

MB = 1024 * 1024
GB = 1024 * MB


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
    return next(m for m in modules if m.name == "win_disk_cleanup")


def _res(stdout="", rc=0):
    r = MagicMock()
    r.stdout = stdout
    r.stderr = ""
    r.returncode = rc
    return r


def _dism(actual="6.52 GB", explorer="7.12 GB"):
    # Real `DISM /Online /Cleanup-Image /AnalyzeComponentStore` lines
    return f"""
Component Store (WinSxS) information:

Windows Explorer Reported Size of Component Store : {explorer}

Actual Size of Component Store : {actual}

    Shared with Windows : 5.32 GB
Component Store Cleanup Recommended : No

The operation completed successfully.
"""


def _fake_run(winsxs=None, wu=50 * MB, old="MISSING", recycle=20 * MB, systemp=10 * MB, usertemp=50 * MB,
              fail=()):
    """Sizes are what the module's PowerShell prints: bytes, or MISSING for an absent folder."""
    def fake(cmd, **kwargs):
        if cmd[0].lower() == "dism.exe":
            return _res(winsxs or _dism(), 1 if "dism" in fail else 0)
        c = cmd[-1]
        key = None
        if "Shell.Application" in c:
            key, val = "recycle", recycle
        elif "SoftwareDistribution" in c:
            key, val = "wu", wu
        elif "Windows.old" in c:
            key, val = "old", old
        elif "C:\\Windows\\Temp" in c:
            key, val = "systemp", systemp
        elif "$env:TEMP" in c:
            key, val = "usertemp", usertemp
        else:
            raise AssertionError(c)
        if key in fail:
            return _res("", 1)
        return _res(str(val))
    return fake


def _check(**kw):
    with patch("subprocess.run", side_effect=_fake_run(**kw)):
        return _get_module().check(_make_profile())


def _by(result, typ):
    return [f for f in result.findings if f.data.get("type") == typ]


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_disk_cleanup"
    assert mod.category == "performance"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.WIN32 in mod.platforms


def test_clean_system_is_all_info():
    result = _check()
    assert all(f.severity == Severity.INFO for f in result.findings)


def test_winsxs_uses_actual_size_and_is_not_in_the_total():
    result = _check()
    ws = _by(result, "winsxs")[0]
    assert ws.data["size_bytes"] == int(6.52 * GB)  # not the 7.12 GB Explorer figure
    total = _by(result, "total_reclaimable")[0]
    assert total.data["size_bytes"] == 50 * MB + 0 + 20 * MB + 10 * MB + 50 * MB


def test_large_winsxs_is_still_only_informational():
    result = _check(winsxs=_dism(actual="12.0 GB"))
    assert _by(result, "winsxs")[0].severity == Severity.INFO


def test_user_temp_env_var_is_expanded_by_powershell():
    seen = []

    def spy(cmd, **kw):
        seen.append(cmd[-1])
        return _fake_run()(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        _get_module().check(_make_profile())
    q = next(c for c in seen if "$env:TEMP" in c)
    assert '"$env:TEMP"' in q and "'$env:TEMP'" not in q  # single quotes would not expand it


def test_windows_old_present_is_reported_informationally():
    result = _check(old=15 * GB)
    f = _by(result, "windows_old")[0]
    assert f.severity == Severity.INFO
    assert any(f.severity == Severity.WARNING for f in _by(result, "total_reclaimable"))


def test_missing_windows_old_is_just_absent():
    result = _check(old="MISSING")
    assert not _by(result, "windows_old")


def test_unmeasurable_folder_is_noted_not_shown_as_zero():
    result = _check(fail=("usertemp",))
    f = next(f for f in result.findings if f.code == "performance.win_disk_cleanup.couldnt_check")
    assert "your user Temp folder" in f.description
    assert not _by(result, "user_temp")


def test_dism_not_admin_does_not_hide_the_rest():
    result = _check(fail=("dism",))
    assert not _by(result, "winsxs")
    assert _by(result, "total_reclaimable")
    cc = next(f for f in result.findings if f.code == "performance.win_disk_cleanup.couldnt_check")
    assert "WinSxS" in cc.description


def test_everything_failing_is_unsupported():
    result = _check(fail=("dism", "wu", "old", "recycle", "systemp", "usertemp"))
    assert result.supported is False


def test_fix_is_informational():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(old=15 * GB)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert len(fix.actions) >= 1
