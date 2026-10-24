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
        os_version="14.0",
        architecture="arm64",
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "energy_saver_check")


# Real `pmset -g custom` layout on macOS 26 (laptop). `pmset -g` alone only shows the
# profile in use right now, never both.
def _custom(batt_display=2, batt_sleep=1, batt_powernap=1, batt_womp=0,
            ac_display=0, ac_sleep=0, ac_powernap=1, ac_womp=1, extra=""):
    def sec(name, d, s, pn, w):
        return (f"{name}:\n Sleep On Power Button 1\n powermode            0\n standby              1\n"
                f" hibernatemode        3\n powernap             {pn}\n displaysleep         {d}\n"
                f" womp                 {w}\n networkoversleep     0\n sleep                {s}\n"
                f" tcpkeepalive         1\n disksleep            10\n{extra}")
    return ("Battery Power:\n" + sec("Battery Power", batt_display, batt_sleep, batt_powernap, batt_womp).split(":\n", 1)[1]
            + sec("AC Power", ac_display, ac_sleep, ac_powernap, ac_womp))


_BATT_LAPTOP = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t100%; charged; 0:00 remaining present: true\n"
_BATT_DESKTOP = "Now drawing from 'AC Power'\n"


def _make_run_result(custom=None, batt=_BATT_LAPTOP, sched="No scheduled power on/off events.\n", rc=0):
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = rc
        result.stderr = ""
        result.stdout = ""
        if cmd[:3] == ["pmset", "-g", "custom"]:
            result.stdout = custom if custom is not None else _custom()
        elif cmd[:3] == ["pmset", "-g", "batt"]:
            result.stdout = batt
        elif cmd[:3] == ["pmset", "-g", "sched"]:
            result.stdout = sched
        return result
    return fake_run


def _check(custom=None, **kw):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_make_run_result(custom, **kw)):
        return mod, mod.check(_make_profile())


def _by(result, check):
    return next((f for f in result.findings if f.data.get("check") == check), None)


def test_energy_saver_check_discovered():
    mod = _get_module()
    assert mod.name == "energy_saver_check"
    assert mod.category == "performance"
    assert mod.risk_level == RiskLevel.SAFE


def test_laptop_never_sleeps_on_ac_only_is_not_a_battery_warning():
    # Real state: AC profile never sleeps (display 0, sleep 0); battery is 2 and 1 minutes.
    mod, result = _check()
    assert _by(result, "display_sleep_disabled") is None
    assert _by(result, "computer_sleep_disabled") is None
    assert not any(f.severity == Severity.WARNING for f in result.findings)
    assert _by(result, "config_normal")


def test_laptop_battery_profile_never_sleeps_is_warned():
    mod, result = _check(_custom(batt_display=0, batt_sleep=0))
    assert _by(result, "display_sleep_disabled").severity == Severity.WARNING
    assert _by(result, "computer_sleep_disabled").severity == Severity.WARNING


def test_desktop_never_sleeps_is_info_without_battery_wording():
    mod, result = _check(
        "AC Power:\n displaysleep 0\n sleep 0\n hibernatemode 3\n", batt=_BATT_DESKTOP)
    f = _by(result, "display_sleep_disabled")
    assert f.severity == Severity.INFO and "battery" not in f.title.lower()
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_power_nap_on_battery_is_not_a_warning():
    mod, result = _check(_custom(batt_powernap=1))
    f = _by(result, "power_nap_on_battery")
    assert f and f.severity == Severity.INFO


def test_power_nap_off_on_battery_and_on_ac_reports_ac_info():
    mod, result = _check(_custom(batt_powernap=0, ac_powernap=1))
    assert _by(result, "power_nap_on_battery") is None
    assert _by(result, "power_nap_enabled")


def test_womp_key_is_read_for_wake_for_network_access():
    mod, result = _check(_custom(batt_womp=1))
    assert _by(result, "wake_on_lan_battery")
    mod, result = _check(_custom(batt_womp=0, ac_womp=1))
    assert _by(result, "wake_on_lan_battery") is None
    assert _by(result, "wake_on_lan_enabled")


def test_prevent_sleep_display_off():
    mod, result = _check(_custom(extra=" disablesleep 1\n"))
    assert _by(result, "prevent_sleep_display_off")


def test_hibernation_mode_reported():
    mod, result = _check()
    assert _by(result, "hibernation_mode").data["value"] == 3


def test_scheduled_events():
    mod, result = _check(sched="Scheduled power on/off events:\n10/25/2026 08:00:00 [System]\n")
    assert _by(result, "scheduled_events").data["event_count"] == 1
    mod, result = _check()
    assert _by(result, "scheduled_events") is None


def test_pmset_failure_is_couldnt_check_not_normal():
    mod, result = _check(rc=1)
    assert result.supported is False and result.unsupported_reason


def test_subprocess_error_is_couldnt_check():
    mod = _get_module()
    with patch("subprocess.run", side_effect=OSError("nope")):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_fix_display_sleep():
    mod, result = _check(_custom(batt_display=0))
    fix = mod.fix(result, Mode.MANUAL)
    assert any("display" in a.title.lower() for a in fix.actions)
