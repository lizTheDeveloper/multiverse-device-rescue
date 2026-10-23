import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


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
    return next(m for m in modules if m.name == "win_startup_repair")


# Real `bcdedit /enum` (single-OS Windows 11); note the ordinary `recovery...` and `description` lines
BCD_BOOTMGR = """Windows Boot Manager
--------------------
identifier              {bootmgr}
device                  partition=\\Device\\HarddiskVolume1
path                    \\EFI\\Microsoft\\Boot\\bootmgfw.efi
description             Windows Boot Manager
default                 {current}
displayorder            {current}
timeout                 30
"""
BCD_LOADER = """Windows Boot Loader
-------------------
identifier              {current}
device                  partition=C:
path                    \\WINDOWS\\system32\\winload.efi
description             Windows 11
locale                  en-US
inherit                 {bootloadersettings}
recoverysequence        {66666666-7777-8888-9999-000000000000}
recoveryenabled         Yes
allowedinmemorysettings 0x15000075
osdevice                partition=C:
systemroot              \\WINDOWS
nx                      OptIn
bootmenupolicy          Standard
"""
BCD_ENUM = BCD_BOOTMGR + "\n" + BCD_LOADER
BCD_RECOVERY_OFF = BCD_LOADER.replace("recoveryenabled         Yes", "recoveryenabled         No")
BCD_TESTSIGNING = BCD_LOADER + "testsigning             Yes\n"


def _fake_run(current=BCD_LOADER, enum=BCD_ENUM, bootmgr=BCD_BOOTMGR, events="0\n", events_rc=0, bcd_rc=0):
    def fake(cmd, **kwargs):
        r = MagicMock()
        r.returncode = 0
        r.stderr = ""
        r.stdout = ""
        cmd_str = " ".join(cmd)
        if cmd[0] == "bcdedit":
            r.returncode = bcd_rc
            if bcd_rc:
                r.stderr = "Access is denied."
            elif "{current}" in cmd_str:
                r.stdout = current
            elif "{bootmgr}" in cmd_str:
                r.stdout = bootmgr
            else:
                r.stdout = enum
        elif cmd[0] == "powershell":
            r.stdout, r.returncode = events, events_rc
        else:
            raise AssertionError(f"unexpected {cmd}")
        return r
    return fake


def _check(**kw):
    with patch("subprocess.run", side_effect=_fake_run(**kw)):
        return _get_module().check(_make_profile())


def _checks(result):
    return [f.data.get("check") for f in result.findings]


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_startup_repair"
    assert mod.category == "integrity"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_clean_windows_11_has_no_warnings_and_no_unusual_items():
    result = _check()
    assert not [f for f in result.findings if f.severity != Severity.INFO]
    assert "unusual_entries" not in _checks(result)
    status = next(f for f in result.findings if f.data["check"] == "boot_status")
    assert status.data["boot_entries"] == 1
    assert status.data["boot_timeout"] == "30"
    assert status.data["recovery_enabled"] is True


def test_recoverysequence_lines_alone_are_not_suspicious():
    # `recoverysequence {guid}` and `recoveryenabled Yes` used to match the keyword "recovery"
    assert "unusual_entries" not in _checks(_check(enum=BCD_ENUM, current=BCD_LOADER))


def test_recovery_disabled_comes_from_recoveryenabled_no():
    result = _check(current=BCD_RECOVERY_OFF)
    f = next(f for f in result.findings if f.data["check"] == "recovery_missing")
    assert f.severity == Severity.WARNING


def test_recovery_not_listed_is_not_called_disabled():
    current = "\n".join(l for l in BCD_LOADER.splitlines() if "recovery" not in l)
    result = _check(current=current)
    assert "recovery_missing" not in _checks(result)
    status = next(f for f in result.findings if f.data["check"] == "boot_status")
    assert status.data["recovery_enabled"] is None
    assert "not reported" in status.description


def test_testsigning_is_flagged_as_an_unusual_switch():
    result = _check(current=BCD_TESTSIGNING, enum=BCD_BOOTMGR + "\n" + BCD_TESTSIGNING)
    f = next(f for f in result.findings if f.data["check"] == "unusual_entries")
    assert f.severity == Severity.WARNING
    assert f.data["entries"] == ["testsigning Yes (accepts unsigned drivers)"]


def test_boot_entries_count_only_boot_loaders():
    dual = BCD_ENUM + "\nWindows Boot Loader\n-------------------\nidentifier {x}\ndescription Windows 10\n"
    result = _check(enum=dual)
    f = next(f for f in result.findings if f.data["check"] == "multiple_boot_entries")
    assert f.data["boot_entries"] == 2


def test_degradation_counts_only_slow_start_events():
    seen = []

    def spy(cmd, **kw):
        seen.append(cmd[-1])
        return _fake_run(events="4\n")(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        result = _get_module().check(_make_profile())
    q = next(c for c in seen if "Diagnostics-Performance" in c)
    assert "Id=101,102,103,106,109,110" in q and "Id=100" not in q
    f = next(f for f in result.findings if f.data["check"] == "boot_degradation")
    assert f.data["event_count"] == 4
    assert f.severity == Severity.INFO


def test_degradation_log_unreadable_is_couldnt_check():
    result = _check(events="", events_rc=1)
    f = next(f for f in result.findings if f.code == "integrity.win_startup_repair.couldnt_check")
    assert f.severity == Severity.INFO
    assert "boot_degradation" not in _checks(result)


def test_bcdedit_denied_is_unsupported_not_clean():
    result = _check(bcd_rc=1)
    assert result.supported is False


def test_subprocess_error_is_unsupported():
    def boom(cmd, **kw):
        raise OSError("x")

    with patch("subprocess.run", side_effect=boom):
        result = _get_module().check(_make_profile())
    assert result.supported is False


def test_fix_actions_are_informational():
    mod = _get_module()
    for kw in ({}, {"current": BCD_RECOVERY_OFF}, {"events": "5\n"},
               {"current": BCD_TESTSIGNING, "enum": BCD_TESTSIGNING}):
        with patch("subprocess.run", side_effect=_fake_run(**kw)):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.AUTO)
        assert len(fix.actions) > 0
        assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)
