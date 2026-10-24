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
    return next(m for m in modules if m.name == "win_boot_config_check")


# Real `bcdedit /enum` layout (single-OS Windows 11, UEFI)
BCD_ENUM = """Windows Boot Manager
--------------------
identifier              {bootmgr}
device                  partition=\\Device\\HarddiskVolume1
path                    \\EFI\\Microsoft\\Boot\\bootmgfw.efi
description             Windows Boot Manager
locale                  en-US
inherit                 {globalsettings}
default                 {current}
resumeobject            {11111111-2222-3333-4444-555555555555}
displayorder            {current}
toolsdisplayorder       {memdiag}
timeout                 30

Windows Boot Loader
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
resumeobject            {11111111-2222-3333-4444-555555555555}
nx                      OptIn
bootmenupolicy          Standard
"""
BCD_ENUM_DUAL_BOOT = BCD_ENUM + """
Windows Boot Loader
-------------------
identifier              {aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}
device                  partition=D:
path                    \\WINDOWS\\system32\\winload.efi
description             Windows 10
"""
BCD_CURRENT_UEFI = BCD_ENUM.split("Windows Boot Loader")[1]
BCD_CURRENT_LEGACY = BCD_CURRENT_UEFI.replace("winload.efi", "winload.exe")
BCD_BOOTMGR_30 = BCD_ENUM.split("Windows Boot Loader")[0]
BCD_BOOTMGR_0 = BCD_BOOTMGR_30.replace("timeout                 30", "timeout                 0")

REAGENTC_ENABLED = r"""Windows Recovery Environment (Windows RE) and system reset configuration
Information:

    Windows RE status:         Enabled
    Windows RE location:       \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE

REAGENTC.EXE: Operation Successful.
"""
REAGENTC_DISABLED = REAGENTC_ENABLED.replace("Enabled", "Disabled")

REG_SB_ON = "\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State\n    UEFISecureBootEnabled    REG_DWORD    0x1\n\n"
REG_SB_OFF = REG_SB_ON.replace("0x1", "0x0")
REG_FS = "\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\n    HiberbootEnabled    REG_DWORD    0x{v}\n\n"


def _fake_run(enum=BCD_ENUM, current=BCD_CURRENT_UEFI, bootmgr=BCD_BOOTMGR_30, secure=REG_SB_ON,
              secure_rc=0, reagentc=REAGENTC_ENABLED, reagentc_rc=0, fast=REG_FS.format(v=1),
              fast_rc=0, started="2026-10-22 08:15", bcd_rc=0):
    def fake(cmd, **kwargs):
        r = MagicMock()
        r.returncode = 0
        r.stderr = ""
        r.stdout = ""
        cmd_str = " ".join(cmd)
        if cmd[0] == "bcdedit":
            r.returncode = bcd_rc
            if bcd_rc:
                r.stderr = "The boot configuration data store could not be opened.\nAccess is denied."
            elif "{current}" in cmd_str:
                r.stdout = current
            elif "{bootmgr}" in cmd_str:
                r.stdout = bootmgr
            else:
                r.stdout = enum
        elif cmd[0] == "reg":
            if "SecureBoot" in cmd_str:
                r.stdout, r.returncode = secure, secure_rc
            else:
                r.stdout, r.returncode = fast, fast_rc
        elif cmd[0] == "reagentc":
            r.stdout, r.returncode = reagentc, reagentc_rc
        elif cmd[0] == "powershell":
            r.stdout = started + "\n"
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
    assert mod.name == "win_boot_config_check"
    assert mod.category == "integrity"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_default_windows_11_has_no_warnings():
    result = _check()
    assert not [f for f in result.findings if f.severity in (Severity.WARNING, Severity.CRITICAL)]
    assert "boot_type_info" in _checks(result)


def test_single_os_is_one_boot_entry_not_inflated():
    result = _check()
    assert "multiple_boot_entries" not in _checks(result)
    d = next(f for f in result.findings if f.data["check"] == "default_boot_entry")
    assert d.data["entry"] == "Windows 11"


def test_dual_boot_counts_boot_loaders_only():
    result = _check(enum=BCD_ENUM_DUAL_BOOT)
    f = next(f for f in result.findings if f.data["check"] == "multiple_boot_entries")
    assert f.data["entry_count"] == 2
    assert f.data["entries"] == ["Windows 11", "Windows 10"]


def test_uefi_and_legacy_boot_type():
    assert any(f.data.get("boot_type") == "UEFI" for f in _check().findings)
    assert any(f.data.get("boot_type") == "Legacy BIOS" for f in _check(current=BCD_CURRENT_LEGACY).findings)


def test_secure_boot_off_only_when_the_pc_says_so():
    f = next(f for f in _check(secure=REG_SB_OFF).findings if f.data["check"] == "secure_boot_disabled")
    assert f.severity == Severity.WARNING
    assert any(c == "secure_boot_enabled" for c in _checks(_check()))


def test_bios_pc_is_not_told_secure_boot_is_off():
    result = _check(secure="", secure_rc=1)
    assert "secure_boot_disabled" not in _checks(result)
    cc = next(f for f in result.findings if f.code == "integrity.win_boot_config_check.couldnt_check")
    assert "Secure Boot" in cc.description


def test_reagentc_real_output_parsed_and_disabled_is_warning():
    assert "windows_re_enabled" in _checks(_check())
    f = next(f for f in _check(reagentc=REAGENTC_DISABLED).findings if f.data["check"] == "windows_re_disabled")
    assert f.severity == Severity.WARNING


def test_reagentc_unreadable_is_not_disabled():
    result = _check(reagentc="", reagentc_rc=1)
    assert "windows_re_disabled" not in _checks(result)
    assert any(f.code == "integrity.win_boot_config_check.couldnt_check" for f in result.findings)


def test_fast_startup_is_informational_and_unreadable_is_not_disabled():
    f = next(f for f in _check().findings if f.data["check"] == "fast_startup_enabled")
    assert f.severity == Severity.INFO
    off = _check(fast=REG_FS.format(v=0))
    assert "fast_startup_disabled" in _checks(off)
    unknown = _check(fast="", fast_rc=1)
    assert "fast_startup_disabled" not in _checks(unknown) and "fast_startup_enabled" not in _checks(unknown)


def test_boot_timeout_zero_is_informational():
    f = next(f for f in _check(bootmgr=BCD_BOOTMGR_0).findings if f.data["check"] == "boot_timeout_zero")
    assert f.severity == Severity.INFO
    assert "BIOS" not in f.description
    t = next(f for f in _check().findings if f.data["check"] == "boot_timeout_info")
    assert t.data["timeout"] == 30


def test_last_start_does_not_claim_a_clean_shutdown():
    f = next(f for f in _check().findings if f.data["check"] == "clean_boot_info")
    assert "no shutdown errors" not in f.description.lower()
    assert "says nothing about whether" in f.description


def test_bcdedit_denied_still_runs_other_probes_and_says_what_was_skipped():
    result = _check(bcd_rc=1)
    assert "windows_re_enabled" in _checks(result)
    cc = next(f for f in result.findings if f.code == "integrity.win_boot_config_check.couldnt_check")
    assert "boot menu entries" in cc.description
    assert "boot_config_normal" not in _checks(result)


def test_nothing_readable_is_unsupported():
    result = _check(bcd_rc=1, secure="", secure_rc=1, reagentc="", reagentc_rc=1, fast="", fast_rc=1, started="")
    assert result.supported is False


def test_subprocess_error_is_unsupported():
    def boom(cmd, **kw):
        raise OSError("x")

    with patch("subprocess.run", side_effect=boom):
        result = _get_module().check(_make_profile())
    assert result.supported is False


def test_fix_actions_are_informational():
    mod = _get_module()
    for kw in ({}, {"secure": REG_SB_OFF, "reagentc": REAGENTC_DISABLED, "bootmgr": BCD_BOOTMGR_0}, {"bcd_rc": 1}):
        with patch("subprocess.run", side_effect=_fake_run(**kw)):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.MANUAL)
        assert len(fix.actions) > 0
        assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)
