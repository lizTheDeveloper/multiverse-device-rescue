import sys
from datetime import datetime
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
    return next(m for m in modules if m.name == "sleep_wake_issues")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# Real `pmset -g log` lines from macOS 26 (oldest first), `pmset -g assertions`
# and `pmset -g sched`, trimmed; process names are real system ones.
_LOG = (
    "2026-10-17 04:33:01 -0700 Sleep               \tEntering Sleep state due to 'Clamshell Sleep':TCPKeepAlive=active Using AC (Charge:100%) 2 secs\n"
    "2026-10-17 04:33:03 -0700 DarkWake            \tDarkWake from Deep Idle [CDNP] : due to smc.sysState.Wake(0x70070000) wifibt SMC.OutboxNotEmpty/ Using AC (Charge:100%) 45 secs\n"
    "2026-10-17 04:50:07 -0700 DarkWake            \tDarkWake from Deep Idle [CDNPB] : due to NUB.SPMI0Sw3IRQ rtc/Maintenance Using AC (Charge:100%) 250 secs\n"
    "2026-10-17 09:08:59 -0700 Wake                \tWake from Deep Idle [CDNVA] : due to smc.sysState.Wake(0x70070000) lid SMC.OutboxNotEmpty RTP.multi-touch/UserActivity Assertion Using AC (Charge:100%)\n"
    "2026-10-18 01:09:18 -0700 Wake                \tDarkWake to FullWake from Deep Idle [CDNVAP] : due to Notification Using AC (Charge:100%) 4 secs\n"
)

_ASSERTIONS = (
    "2026-10-23 16:44:34 -0700 \n"
    "Assertion status system-wide:\n"
    "   BackgroundTask                 0\n"
    "   PreventUserIdleDisplaySleep    0\n"
    "   PreventSystemSleep             0\n"
    "   InternalPreventDisplaySleep    1\n"
    "   PreventUserIdleSystemSleep     1\n"
    "Listed by owning process:\n"
    '   pid 41288(caffeinate): [0x000a153b000183db] 00:00:20 PreventUserIdleSystemSleep named: "caffeinate command-line tool"  \n'
    "\tDetails: caffeinate asserting for 300 secs\n"
    '   pid 411(coreaudiod): [0x000a11bb00019442] 00:15:16 PreventUserIdleSystemSleep named: "com.apple.audio.BuiltInSpeakerDevice.context.preventuseridlesleep"  \n'
    '   pid 411(coreaudiod): [0x0007e8f100018319] 39:33:51 PreventUserIdleSystemSleep named: "com.apple.audio.AVVCAggregateDevice.context.preventuseridlesleep"  \n'
    '   pid 676(Element): [0x0003f3d00001a0c8] 00:00:50 NoDisplaySleepAssertion named: "Video Wake Lock"  \n'
    "No kernel assertions.\n"
)

_NO_ASSERTIONS = (
    "Assertion status system-wide:\n"
    "   PreventUserIdleDisplaySleep    0\n"
    "   PreventSystemSleep             0\n"
    "   PreventUserIdleSystemSleep     0\n"
    "No assertions.\n"
)

_SCHED = (
    "Scheduled power events:\n"
    " [0]  wake at 10/18/2026 14:12:09 by 'com.apple.alarm.user-invisible-com.apple.calaccessd.travelEngine.periodicRefreshTimer'\n"
    " [1]  wake at 10/19/2026 09:00:00 by 'com.apple.alarm.user-visible-com.apple.donotdisturb.server.ScheduleLifetimeMonitor.timer' User visible: true\n"
    " [2]  wake at 11/02/2026 09:00:00 by 'com.apple.alarm.user-visible-com.apple.donotdisturb.server.ScheduleLifetimeMonitor.timer' User visible: true\n"
)

_NOW = datetime(2026, 10, 23, 17, 0, 0)


def _run(log=_LOG, assertions=_NO_ASSERTIONS, sched="", bluetooth=None, log_rc=0):
    def fake_run(cmd, **kwargs):
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd
        if "pmset" in cmd_str and "-g log" in cmd_str:
            return _make_subprocess_result(log, returncode=log_rc)
        if "pmset" in cmd_str and "-g assertions" in cmd_str:
            return _make_subprocess_result(assertions)
        if "pmset" in cmd_str and "-g sched" in cmd_str:
            return _make_subprocess_result(sched or "")
        if "defaults read" in cmd_str and "com.apple.Bluetooth" in cmd_str:
            if bluetooth is None:
                return _make_subprocess_result(
                    "{\n    BluetoothAutoSeekKeyboard = 1;\n    BluetoothAutoSeekPointingDevice = 1;\n}\n"
                )
            return _make_subprocess_result(bluetooth)
        return _make_subprocess_result()
    return fake_run


def _check(**kw):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_run(**kw)):
        with patch.object(sys.modules[type(mod).__module__], "_now", return_value=_NOW):
            return mod, mod.check(_make_profile())


def _by(result, name):
    return [f for f in result.findings if f.data.get("check") == name]


def test_sleep_wake_issues_discovered():
    mod = _get_module()
    assert mod.name == "sleep_wake_issues"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.DARWIN in mod.platforms


def test_normal_mac_has_no_warnings():
    _, result = _check(assertions=_ASSERTIONS, sched=_SCHED)
    assert not [f for f in result.findings if f.severity in (Severity.WARNING, Severity.CRITICAL)]


def test_darkwake_lines_are_counted_as_darkwakes_not_relabelled_as_wakes():
    _, result = _check()
    wakes = _by(result, "wake_reasons")[0]
    assert wakes.data["total_wakes"] == 4
    dark = _by(result, "darkwake_events")[0]
    assert dark.data["darkwake_count"] == 2
    assert dark.severity == Severity.INFO


def test_wake_summary_lists_the_most_recent_events_first():
    _, result = _check()
    reasons = _by(result, "wake_reasons")[0].data["wake_reasons"]
    assert reasons[0].startswith("2026-10-18 01:09")
    assert reasons[-1].startswith("2026-10-17 04:33")


def test_only_a_very_high_darkwake_rate_warns():
    lines = "".join(
        f"2026-10-17 {h:02d}:{m:02d}:00 -0700 DarkWake            \tDarkWake from Deep Idle [CDNP] : due to rtc/Maintenance Using AC (Charge:100%) 5 secs\n"
        for h in range(24) for m in range(0, 60, 6)
    )
    lines += "2026-10-18 00:00:00 -0700 Wake                \tWake from Deep Idle [CDNVA] : due to lid Using AC (Charge:100%)\n"
    _, result = _check(log=lines)
    dark = _by(result, "darkwake_events")[0]
    assert dark.data["darkwake_count"] == 240
    assert dark.severity == Severity.WARNING


def test_assertions_name_each_program_once_and_are_not_a_warning():
    _, result = _check(assertions=_ASSERTIONS)
    found = _by(result, "assertions")[0]
    assert found.severity == Severity.INFO
    assert found.data["assertions"] == [
        {"process": "caffeinate", "type": "PreventUserIdleSystemSleep"},
        {"process": "coreaudiod", "type": "PreventUserIdleSystemSleep"},
        {"process": "Element", "type": "NoDisplaySleepAssertion"},
    ]
    assert "caffeinate" in found.description and "coreaudiod" in found.description


def test_zero_valued_summary_lines_are_not_assertions():
    _, result = _check(assertions=_NO_ASSERTIONS)
    assert not _by(result, "assertions")


def test_scheduled_wakeups_count_only_future_events_not_the_header_or_past_ones():
    _, result = _check(sched=_SCHED)
    sched = _by(result, "scheduled_events")[0]
    assert sched.data["scheduled_count"] == 1
    assert "Scheduled power events" not in sched.description


def test_no_future_wakeups_means_no_planned_wakeups_finding():
    _, result = _check(sched=_SCHED.split("\n [2]")[0] + "\n")
    assert not _by(result, "scheduled_events")


def test_bluetooth_wake_is_not_assumed_when_the_setting_cannot_be_read():
    # The Bluetooth preferences on macOS 26 carry no wake key; the old code
    # treated "no key" as "enabled" and warned.
    _, result = _check()
    assert not _by(result, "bluetooth_wake")


def test_unreadable_wake_history_is_a_couldnt_check_note():
    _, result = _check(log="", log_rc=1)
    note = _by(result, "couldnt_check")
    assert len(note) == 1
    assert note[0].severity == Severity.INFO
    assert not _by(result, "wake_reasons")


def test_sleep_wake_issues_fix_is_informational():
    mod, check = _check(assertions=_ASSERTIONS, sched=_SCHED)
    fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert len(fix.actions) > 0
