import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


# Fixtures follow the real `manage-bde -status` layout (Microsoft docs):
# "Volume C: [OS]", "Conversion Status:", "Protection Status:", protectors as
# indented lines ("TPM", "Numerical Password"), "Key Protectors: None Found".
_HEADER = """BitLocker Drive Encryption: Configuration Tool version 10.0.22621
Copyright (C) 2013 Microsoft Corporation. All rights reserved.

Disk volumes that can be protected with
BitLocker Drive Encryption:
"""


def _vol(letter, label, conversion, protection, method, protectors, lock="Unlocked"):
    prot = ("\n".join("        " + p for p in protectors)
            if protectors else "")
    kp = "    Key Protectors:\n" + prot if protectors else "    Key Protectors:       None Found"
    return f"""Volume {letter} [{label}]
[{"OS" if label == "OS" else "Data"} Volume]

    Size:                 465.17 GB
    BitLocker Version:    2.0
    Conversion Status:    {conversion}
    Percentage Encrypted: 100.0%
    Encryption Method:    {method}
    Protection Status:    {protection}
    Lock Status:          {lock}
    Identification Field: Unknown
{kp}

"""


HEALTHY_SYSTEM = _HEADER + _vol(
    "C:", "OS", "Used Space Only Encrypted", "Protection On", "XTS-AES 128",
    ["TPM", "Numerical Password"],
) + _vol(
    "D:", "Data", "Fully Encrypted", "Protection On", "XTS-AES 128",
    ["Numerical Password"],
)

OS_DRIVE_NOT_ENCRYPTED = _HEADER + _vol(
    "C:", "OS", "Fully Decrypted", "Protection Off", "None", [],
)

ENCRYPTION_SUSPENDED = _HEADER + _vol(
    "C:", "OS", "Fully Encrypted", "Protection Off", "XTS-AES 128",
    ["TPM", "Numerical Password"],
)

NO_RECOVERY_KEY = _HEADER + _vol(
    "C:", "OS", "Fully Encrypted", "Protection On", "XTS-AES 128", ["TPM"],
)

MIXED_VOLUMES = _HEADER + _vol(
    "C:", "OS", "Fully Encrypted", "Protection On", "XTS-AES 128",
    ["TPM", "Numerical Password"],
) + _vol(
    "D:", "Data", "Fully Encrypted", "Protection Off", "AES 128",
    ["Numerical Password"],
)

# A plain unencrypted data disk must not be reported as a problem.
UNENCRYPTED_DATA_DISK = _HEADER + _vol(
    "C:", "OS", "Used Space Only Encrypted", "Protection On", "XTS-AES 128",
    ["TPM", "Numerical Password"],
) + _vol("E:", "Data", "Fully Decrypted", "Protection Off", "None", [])

# Not elevated: manage-bde prints an error and no volumes.
NOT_ADMIN = """BitLocker Drive Encryption: Configuration Tool version 10.0.22621
Copyright (C) 2013 Microsoft Corporation. All rights reserved.

ERROR: An attempt to access a required resource was denied.
       You must be an administrator to run this tool.
"""

MANAGE_BDE_ERROR = ""


def _make_profile():
    return SystemProfile(
        platform=Platform.WIN32,
        os_name="Windows",
        os_version="11",
        architecture="x86_64",
        cpu_model="Intel Core i7",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "win_bitlocker")


def _fake_run(output, returncode=0):
    def fake_subprocess_run(cmd, **kwargs):
        result = MagicMock()
        result.stdout = output
        result.stderr = ""
        result.returncode = returncode
        return result
    return fake_subprocess_run


def test_win_bitlocker_discovered():
    mod = _get_module()
    assert mod.name == "win_bitlocker"
    assert mod.category == "security"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_win_bitlocker_healthy_system():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(HEALTHY_SYSTEM)):
        result = mod.check(_make_profile())
    # Should only have INFO findings for healthy system
    assert all(f.severity == Severity.INFO for f in result.findings)
    assert len(result.findings) == 2  # One for C:, one for D:


def test_win_bitlocker_os_drive_not_encrypted():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(OS_DRIVE_NOT_ENCRYPTED)):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.severity == Severity.CRITICAL for f in result.findings)
    critical_finding = next(
        f for f in result.findings if f.severity == Severity.CRITICAL
    )
    assert "C:" in critical_finding.title


def test_win_bitlocker_encryption_suspended():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(ENCRYPTION_SUSPENDED)):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.severity == Severity.WARNING for f in result.findings)
    warning_finding = next(
        f for f in result.findings if f.severity == Severity.WARNING
    )
    assert "paused" in warning_finding.title.lower()


def test_win_bitlocker_no_recovery_key():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(NO_RECOVERY_KEY)):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have both a WARNING about no recovery key and an INFO about status
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert len(warnings) > 0
    assert any("recovery key" in w.title.lower() for w in warnings)


def test_win_bitlocker_mixed_volumes():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(MIXED_VOLUMES)):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have at least one WARNING (for suspended D:) and one INFO (for healthy C:)
    assert any(f.severity == Severity.WARNING for f in result.findings)
    assert any(f.severity == Severity.INFO for f in result.findings)


def test_win_bitlocker_manage_bde_error():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(MANAGE_BDE_ERROR)):
        result = mod.check(_make_profile())
    # Empty output means nothing was checked, which is not "clean".
    assert result.supported is False


def test_win_bitlocker_fix_is_informational():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(OS_DRIVE_NOT_ENCRYPTED)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have at least one action for the critical issue
    assert len(fix.actions) > 0


def test_win_bitlocker_fix_suspended_encryption():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(ENCRYPTION_SUSPENDED)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    # Should have an action to resume encryption
    assert any("resume" in a.title.lower() for a in fix.actions)


def test_win_bitlocker_fix_no_recovery_key():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(NO_RECOVERY_KEY)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    # Should have an action to add recovery key
    assert any("recovery key" in a.title.lower() for a in fix.actions)


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.win_bitlocker.") for c in declared)


def test_real_format_healthy_has_no_warnings_and_two_info():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(HEALTHY_SYSTEM)):
        result = mod.check(_make_profile())
    assert [f.severity for f in result.findings] == [Severity.INFO, Severity.INFO]


def test_unencrypted_data_disk_is_not_flagged():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(UNENCRYPTED_DATA_DISK)):
        result = mod.check(_make_profile())
    assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_not_admin_is_couldnt_check_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(NOT_ADMIN, returncode=1)):
        result = mod.check(_make_profile())
    assert result.supported is False
    assert result.unsupported_reason


def test_folder_mounted_volume_does_not_merge_into_c():
    mod = _get_module()
    out = HEALTHY_SYSTEM.split("Volume D:")[0] + """Volume C:\\Mount\\Data\\ [Data]
[Data Volume]

    Conversion Status:    Fully Decrypted
    Protection Status:    Protection Off
    Key Protectors:       None Found

"""
    with patch("subprocess.run", side_effect=_fake_run(out)):
        result = mod.check(_make_profile())
    assert not [f for f in result.findings if f.severity != Severity.INFO]
