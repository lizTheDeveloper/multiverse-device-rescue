import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


# Real `manage-bde -status` format (Microsoft docs, "manage-bde status"):
# "Volume C: [Windows]" header, "Conversion Status:" and "Protection Status:"
# lines, key protectors indented under "Key Protectors:".
_HDR = """BitLocker Drive Encryption: Configuration Tool version 10.0.19041
Copyright (C) 2013 Microsoft Corporation. All rights reserved.

Disk volumes that can be protected with
BitLocker Drive Encryption:
"""

_C_ON = """Volume C: [Windows]
[OS Volume]

    Size:                 475.69 GB
    BitLocker Version:    2.0
    Conversion Status:    Fully Encrypted
    Percentage Encrypted: 100.0%
    Encryption Method:    XTS-AES 128
    Protection Status:    Protection On
    Lock Status:          Unlocked
    Identification Field: Unknown
    Key Protectors:
        TPM
        Numerical Password

"""

HEALTHY_SYSTEM = _HDR + _C_ON + """Volume D: [Data]
[Data Volume]

    Size:                 931.51 GB
    BitLocker Version:    2.0
    Conversion Status:    Used Space Only Encrypted
    Percentage Encrypted: 100.0%
    Encryption Method:    XTS-AES 128
    Protection Status:    Protection On
    Lock Status:          Unlocked
    Identification Field: Unknown
    Automatic Unlock:     Disabled
    Key Protectors:
        Numerical Password
"""

OS_DRIVE_NOT_ENCRYPTED = _HDR + """Volume C: [Windows]
[OS Volume]

    Size:                 475.69 GB
    BitLocker Version:    None
    Conversion Status:    Fully Decrypted
    Percentage Encrypted: 0.0%
    Encryption Method:    None
    Protection Status:    Protection Off
    Lock Status:          Unlocked
    Identification Field: None
    Key Protectors:       None Found
"""

ENCRYPTION_SUSPENDED = _HDR + """Volume C: [Windows]
[OS Volume]

    Size:                 475.69 GB
    BitLocker Version:    2.0
    Conversion Status:    Fully Encrypted
    Percentage Encrypted: 100.0%
    Encryption Method:    XTS-AES 128
    Protection Status:    Protection Off
    Lock Status:          Unlocked
    Identification Field: Unknown
    Key Protectors:
        Numerical Password
        TPM
"""

NO_RECOVERY_KEY = _HDR + """Volume C: [Windows]
[OS Volume]

    Size:                 475.69 GB
    BitLocker Version:    2.0
    Conversion Status:    Fully Encrypted
    Percentage Encrypted: 100.0%
    Encryption Method:    XTS-AES 128
    Protection Status:    Protection On
    Lock Status:          Unlocked
    Identification Field: Unknown
    Key Protectors:
        TPM
"""

MIXED_VOLUMES = _HDR + _C_ON + """Volume D: [Data]
[Data Volume]

    Size:                 931.51 GB
    BitLocker Version:    2.0
    Conversion Status:    Fully Encrypted
    Percentage Encrypted: 100.0%
    Encryption Method:    XTS-AES 128
    Protection Status:    Protection Off
    Lock Status:          Unlocked
    Key Protectors:
        Numerical Password
"""

ADDITIONAL_DRIVE_NOT_ENCRYPTED = _HDR + _C_ON + """Volume D: [Data]
[Data Volume]

    Size:                 931.51 GB
    BitLocker Version:    None
    Conversion Status:    Fully Decrypted
    Percentage Encrypted: 0.0%
    Encryption Method:    None
    Protection Status:    Protection Off
    Lock Status:          Unlocked
    Key Protectors:       None Found
"""

# A locked volume cannot report its state; that is not "unencrypted".
LOCKED_VOLUME = _HDR + _C_ON + """Volume E: [Backup]
[Data Volume]

    Size:                 Unknown GB
    BitLocker Version:    2.0
    Conversion Status:    Unknown
    Percentage Encrypted: Unknown%
    Encryption Method:    Unknown
    Protection Status:    Unknown
    Lock Status:          Locked
    Key Protectors:       None Found
"""

NOT_ADMIN = "ERROR: An attempt to access a required resource was denied.\nCheck that you have administrative rights on the computer."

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
    return next(m for m in modules if m.name == "win_bitlocker_check")


def _fake_run(output, returncode=0):
    def fake_subprocess_run(cmd, **kwargs):
        result = MagicMock()
        result.stdout = output
        result.stderr = ""
        result.returncode = returncode
        return result
    return fake_subprocess_run


def test_win_bitlocker_check_discovered():
    mod = _get_module()
    assert mod.name == "win_bitlocker_check"
    assert mod.category == "security"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_win_bitlocker_check_healthy_system():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(HEALTHY_SYSTEM)):
        result = mod.check(_make_profile())
    # Should only have INFO findings for healthy system
    assert all(f.severity == Severity.INFO for f in result.findings)
    assert len(result.findings) == 2  # One for C:, one for D:


def test_win_bitlocker_check_os_drive_not_encrypted():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(OS_DRIVE_NOT_ENCRYPTED)):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.severity == Severity.CRITICAL for f in result.findings)
    critical_finding = next(
        f for f in result.findings if f.severity == Severity.CRITICAL
    )
    assert "C:" in critical_finding.title


def test_win_bitlocker_check_encryption_suspended():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(ENCRYPTION_SUSPENDED)):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.severity == Severity.WARNING for f in result.findings)
    warning_finding = next(
        f for f in result.findings if f.severity == Severity.WARNING
    )
    assert "paused" in warning_finding.title.lower()


def test_win_bitlocker_check_no_recovery_key():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(NO_RECOVERY_KEY)):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have both a WARNING about no recovery key and an INFO about status
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert len(warnings) > 0
    assert any("recovery key" in w.title.lower() for w in warnings)


def test_win_bitlocker_check_mixed_volumes():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(MIXED_VOLUMES)):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have at least one WARNING (for suspended D:) and one INFO (for healthy C:)
    assert any(f.severity == Severity.WARNING for f in result.findings)
    assert any(f.severity == Severity.INFO for f in result.findings)


def test_win_bitlocker_check_additional_drive_not_encrypted():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(ADDITIONAL_DRIVE_NOT_ENCRYPTED)):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have a WARNING for unencrypted D: drive
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert len(warnings) > 0
    assert any("D:" in w.title and "not encrypted" in w.title.lower() for w in warnings)
    assert not any("C:" in w.title for w in warnings)


def test_win_bitlocker_check_manage_bde_error_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(NOT_ADMIN, returncode=1)):
        result = mod.check(_make_profile())
    assert result.supported is False
    assert "administrator" in result.unsupported_reason.lower()
    assert not result.findings


def test_win_bitlocker_check_missing_tool_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=FileNotFoundError("manage-bde")):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_win_bitlocker_check_real_decrypted_c_is_critical():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(OS_DRIVE_NOT_ENCRYPTED)):
        result = mod.check(_make_profile())
    crit = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(crit) == 1 and crit[0].data["mount_point"] == "C:"


def test_win_bitlocker_check_locked_volume_not_called_unencrypted():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(LOCKED_VOLUME)):
        result = mod.check(_make_profile())
    assert not any(f.code.endswith("fixed_drive_not_encrypted") for f in result.findings)
    assert any(f.code.endswith("couldnt_check") for f in result.findings)


def test_win_bitlocker_check_fix_is_informational():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(OS_DRIVE_NOT_ENCRYPTED)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have at least one action for the critical issue
    assert len(fix.actions) > 0


def test_win_bitlocker_check_fix_suspended_encryption():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(ENCRYPTION_SUSPENDED)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    # Should have an action to resume encryption
    assert any("resume" in a.title.lower() for a in fix.actions)


def test_win_bitlocker_check_fix_no_recovery_key():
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
    assert all(c.startswith("security.win_bitlocker_check.") for c in declared)
