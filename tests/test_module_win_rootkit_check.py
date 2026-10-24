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
    return next(m for m in modules if m.name == "win_rootkit_check")


# `driverquery /si /fo csv` (Microsoft docs): DeviceName, InfName, IsSigned, Manufacturer.
DRIVERQUERY_CLEAN = '''"DeviceName","InfName","IsSigned","Manufacturer"
"ACPI Fixed Feature Button","machine.inf","TRUE","(Standard system devices)"
"Microsoft Print to PDF","prnms009.inf","TRUE","Microsoft"
"Generic software device","","","Microsoft"
'''
DRIVERQUERY_UNSIGNED = DRIVERQUERY_CLEAN + '''"Old Vendor Widget","oem42.inf","FALSE","Old Vendor"
'''

# `reg query ... /v UEFISecureBootEnabled`
REG_SB_ON = """
HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State
    UEFISecureBootEnabled    REG_DWORD    0x1

"""
REG_SB_OFF = REG_SB_ON.replace("0x1", "0x0")

# `bcdedit /enum` on a normal install: recoverysequence / recoveryenabled lines exist.
BCD_CLEAN = """Windows Boot Manager
--------------------
identifier              {bootmgr}
device                  partition=\\Device\\HarddiskVolume1
description             Windows Boot Manager
default                 {current}
displayorder            {current}
timeout                 30

Windows Boot Loader
-------------------
identifier              {current}
device                  partition=C:
path                    \\WINDOWS\\system32\\winload.efi
description             Windows 11
recoverysequence        {11111111-2222-3333-4444-555555555555}
recoveryenabled         Yes
nx                      OptIn
bootmenupolicy          Standard
"""
BCD_TESTSIGNING = BCD_CLEAN + "testsigning             Yes\n"
BCD_NOINTEGRITY = BCD_CLEAN + "nointegritychecks       Yes\n"


def _fake_run(drivers=DRIVERQUERY_CLEAN, ads="[]", secure_boot=REG_SB_ON, bcd=BCD_CLEAN,
              fail=()):
    def fake(cmd, **kwargs):
        r = MagicMock()
        r.returncode = 0
        r.stderr = ""
        r.stdout = ""
        name = cmd[0]
        if name == "driverquery":
            r.stdout = drivers
            key = "drivers"
        elif name == "powershell":
            r.stdout = ads
            key = "ads"
        elif name == "reg":
            r.stdout = secure_boot
            key = "secure_boot"
        elif name == "bcdedit":
            r.stdout = bcd
            key = "bcd"
        else:
            raise AssertionError(f"unexpected command {cmd}")
        if key in fail:
            r.returncode = 1
            r.stdout = ""
            r.stderr = "Access is denied."
        return r
    return fake


def _check(**kw):
    with patch("subprocess.run", side_effect=_fake_run(**kw)):
        return _get_module().check(_make_profile())


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_rootkit_check"
    assert mod.category == "security"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_all_pass_says_what_was_checked_and_not_rootkit_free():
    result = _check()
    assert [f.severity for f in result.findings] == [Severity.INFO]
    f = result.findings[0]
    assert f.data["check"] == "all_passed"
    assert "not proof" in f.description


def test_normal_bcd_recovery_lines_are_not_flagged():
    result = _check(bcd=BCD_CLEAN)
    assert not any(f.data.get("check") == "boot_tampering" for f in result.findings)


def test_unsigned_driver_is_warning_with_real_csv():
    result = _check(drivers=DRIVERQUERY_UNSIGNED)
    f = next(f for f in result.findings if f.data.get("check") == "unsigned_drivers")
    assert f.severity == Severity.WARNING
    assert f.data["drivers"] == ["Old Vendor Widget (oem42.inf)"]


def test_blank_issigned_is_not_unsigned():
    result = _check(drivers=DRIVERQUERY_CLEAN)
    assert not any(f.data.get("check") == "unsigned_drivers" for f in result.findings)


def test_alternate_data_streams_found():
    # PowerShell 5.1 compatible output: ConvertTo-Json -InputObject @(...) -Compress
    result = _check(ads='["notepad.exe","evil.exe"]')
    f = next(f for f in result.findings if f.data.get("check") == "alternate_data_streams")
    assert f.data["files"] == ["notepad.exe", "evil.exe"]


def test_ads_command_works_in_windows_powershell_5_1():
    """-AsArray exists only in PowerShell 7; the shipped powershell.exe is 5.1."""
    captured = []

    def fake(cmd, **kw):
        captured.append(" ".join(cmd))
        return _fake_run()(cmd, **kw)

    with patch("subprocess.run", side_effect=fake):
        _get_module().check(_make_profile())
    ps = [c for c in captured if c.startswith("powershell")]
    assert ps and all("-AsArray" not in c for c in ps)


def test_secure_boot_off_is_warning_not_critical():
    result = _check(secure_boot=REG_SB_OFF)
    f = next(f for f in result.findings if f.data.get("check") == "secure_boot_disabled")
    assert f.severity == Severity.WARNING


def test_bios_pc_without_secure_boot_key_is_not_called_off():
    result = _check(secure_boot="", fail=("secure_boot",))
    assert not any(f.data.get("check") == "secure_boot_disabled" for f in result.findings)
    cc = next(f for f in result.findings if f.data.get("check") == "couldnt_check")
    assert "Secure Boot" in cc.description


def test_testsigning_and_nointegrity_flagged():
    for bcd in (BCD_TESTSIGNING, BCD_NOINTEGRITY):
        result = _check(bcd=bcd)
        assert any(f.data.get("check") == "boot_tampering" for f in result.findings)


def test_bcdedit_access_denied_is_couldnt_check_not_clean():
    result = _check(fail=("bcd",))
    assert not any(f.data.get("check") == "all_passed" and "startup settings" in f.description
                   for f in result.findings)
    cc = next(f for f in result.findings if f.data.get("check") == "couldnt_check")
    assert "startup settings" in cc.description


def test_nothing_ran_is_unsupported():
    result = _check(fail=("drivers", "ads", "secure_boot", "bcd"))
    assert result.supported is False
    assert result.unsupported_reason


def test_subprocess_errors_are_unsupported_not_clean():
    def error_run(cmd, **kwargs):
        raise OSError("Command failed")

    with patch("subprocess.run", side_effect=error_run):
        result = _get_module().check(_make_profile())
    assert result.supported is False


def test_fix_actions():
    result = _check(drivers=DRIVERQUERY_UNSIGNED, secure_boot=REG_SB_OFF)
    with patch("subprocess.run", side_effect=_fake_run()):
        fix = _get_module().fix(result, Mode.MANUAL)
    titles = " ".join(a.title.lower() for a in fix.actions)
    assert "unsigned" in titles and "secure boot" in titles
    assert all(not a.success for a in fix.actions)


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.win_rootkit_check.") for c in declared)
