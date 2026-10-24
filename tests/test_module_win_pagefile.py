import sys
import json
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile(ram_mb: int = 8192):
    """Create a Windows system profile."""
    return SystemProfile(
        platform=Platform.WIN32,
        os_name="Windows 11",
        os_version="10.0.22621",
        architecture="AMD64",
        cpu_model="Intel(R) Core(TM) i7-9700K",
        cpu_cores=8,
        ram_bytes=ram_mb * 1024 * 1024,
    )


def _get_module():
    """Discover and return the win_pagefile module."""
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "win_pagefile")


def _query(auto=True, settings=(), usage=()):
    """What the module's single PowerShell query prints (see _get_pagefile_info)."""
    return json.dumps({
        "Auto": auto,
        "Settings": [{"Name": n, "InitialSize": i, "MaximumSize": m} for n, i, m in settings],
        "Usage": [{"Name": n, "CurrentUsage": c, "AllocatedBaseSize": a} for n, c, a in usage],
    })


SYSTEM_MANAGED = _query(auto=True, usage=[("C:\\pagefile.sys", 512, 2048)])


def _fake_run(main, free=(100_000_000_000, 500_000_000_000), main_rc=0):
    def fake(cmd, **kwargs):
        r = MagicMock()
        r.stderr = ""
        r.returncode = 0
        c = cmd[-1]
        if "Get-Volume" in c:
            r.stdout = json.dumps({"SizeRemaining": free[0], "Size": free[1]})
        else:
            r.stdout, r.returncode = main, main_rc
        return r
    return fake


def _check(main, ram_mb=8192, **kw):
    with patch("subprocess.run", side_effect=_fake_run(main, **kw)):
        return _get_module().check(_make_profile(ram_mb=ram_mb))


def _types(result):
    return [f.data.get("type") for f in result.findings]


def test_win_pagefile_discovered():
    mod = _get_module()
    assert mod.name == "win_pagefile"
    assert mod.category == "performance"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_system_managed_pagefile_on_small_machine_is_not_flagged():
    """No Win32_PageFileSetting rows is the normal system-managed state, not a 0 MB file."""
    result = _check(SYSTEM_MANAGED, ram_mb=4096)
    assert _types(result) == ["pagefile_status"]
    status = result.findings[0]
    assert status.data["size_mb"] == 2048 and status.data["usage_percent"] == 25


def test_pagefile_really_off_is_reported():
    result = _check(_query(auto=False, settings=[], usage=[]))
    f = next(f for f in result.findings if f.data["type"] == "pagefile_disabled")
    assert f.severity == Severity.WARNING


def test_small_manual_maximum_on_small_machine_is_informational():
    main = _query(auto=False, settings=[("C:\\pagefile.sys", 1024, 2048)],
                  usage=[("C:\\pagefile.sys", 100, 1024)])
    result = _check(main, ram_mb=4096)
    f = next(f for f in result.findings if f.data["type"] == "pagefile_too_small")
    assert f.severity == Severity.INFO and f.data["pagefile_mb"] == 2048


def test_manual_size_of_zero_means_windows_chooses():
    main = _query(auto=False, settings=[("C:\\pagefile.sys", 0, 0)], usage=[("C:\\pagefile.sys", 100, 1024)])
    assert "pagefile_too_small" not in _types(_check(main, ram_mb=4096))


def test_drive_nearly_full_is_warning():
    main = _query(auto=True, usage=[("D:\\pagefile.sys", 500, 4096)])
    result = _check(main, free=(500_000_000_000, 10_000_000_000_000))
    f = next(f for f in result.findings if f.data["type"] == "pagefile_drive_full")
    assert f.severity == Severity.WARNING and f.data["free_percent"] == 5


def test_unreadable_query_is_unsupported_not_clean():
    result = _check("", main_rc=1)
    assert result.supported is False


def test_subprocess_error_is_unsupported():
    def boom(cmd, **kw):
        raise OSError("x")

    with patch("subprocess.run", side_effect=boom):
        result = _get_module().check(_make_profile())
    assert result.supported is False


def test_win_pagefile_fix_is_informational():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(_query(auto=False))):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.AUTO)
    assert fix.all_succeeded
    assert len(fix.actions) > 0
    assert "pagefile" in fix.actions[0].description.lower()
