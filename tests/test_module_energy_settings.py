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
    return next(m for m in modules if m.name == "energy_settings")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# Real `pmset -g custom` output (macOS 26.3.1, MacBook Pro), trimmed.
CUSTOM = """Battery Power:
 Sleep On Power Button 1
 powermode            1
 standby              1
 ttyskeepawake        1
 hibernatemode        3
 powernap             1
 hibernatefile        /var/vm/sleepimage
 displaysleep         2
 womp                 0
 networkoversleep     0
 sleep                {bat_sleep}
 lessbright           1
 tcpkeepalive         1
 disksleep            10
AC Power:
 Sleep On Power Button 1
 powermode            0
 standby              1
 ttyskeepawake        1
 hibernatemode        3
 powernap             1
 hibernatefile        /var/vm/sleepimage
 displaysleep         0
 womp                 1
 networkoversleep     0
 sleep                0
 tcpkeepalive         1
 disksleep            0
"""

DESKTOP = """AC Power:
 powernap             1
 sleep                0
 displaysleep         10
 womp                 1
 disksleep            10
 hibernatemode        0
"""


def _run(stdout, returncode=0):
    def fake_run(cmd, **kwargs):
        assert cmd[0] == "pmset"
        return _make_subprocess_result(stdout, returncode=returncode)
    return fake_run


def _check(stdout, returncode=0):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_run(stdout, returncode)):
        return mod, mod.check(_make_profile())


def test_energy_settings_discovered():
    mod = _get_module()
    assert mod.name == "energy_settings"
    assert mod.category == "performance"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.DARWIN in mod.platforms


def test_default_laptop_settings_have_no_warning():
    """Power Nap on, and never-sleep on the power adapter, are normal defaults."""
    _, result = _check(CUSTOM.format(bat_sleep=1))
    assert [f.severity for f in result.findings] == [Severity.INFO]


def test_never_sleep_on_battery_warns_without_the_lid_claim():
    _, result = _check(CUSTOM.format(bat_sleep=0))
    f = next(f for f in result.findings if f.severity == Severity.WARNING)
    assert "on battery" in f.title.lower()
    assert "even when you close the lid" not in f.description


def test_desktop_without_battery_never_gets_a_battery_warning():
    _, result = _check(DESKTOP)
    assert all(f.severity == Severity.INFO for f in result.findings)
    assert "On the power adapter" in result.findings[0].description
    assert "On battery" not in result.findings[0].description


def test_summary_says_never_not_zero_minutes():
    _, result = _check(CUSTOM.format(bat_sleep=1))
    text = result.findings[0].description
    import re
    assert "never" in text and not re.search(r"\b0 min", text)


def test_pmset_failure_is_not_clean():
    _, result = _check("", returncode=1)
    assert result.supported is False and result.unsupported_reason


def test_unparseable_pmset_is_not_clean():
    _, result = _check("garbage\n")
    assert result.supported is False


def test_fix_is_informational():
    mod, result = _check(CUSTOM.format(bat_sleep=0))
    fix = mod.fix(result, Mode.MANUAL)
    assert fix.all_succeeded and fix.actions
    assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)
