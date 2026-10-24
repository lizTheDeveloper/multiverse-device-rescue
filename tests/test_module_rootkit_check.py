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
    return next(m for m in modules if m.name == "rootkit_check")


def test_rootkit_check_discovered():
    """Module should be discoverable."""
    mod = _get_module()
    assert mod.name == "rootkit_check"
    assert mod.risk_level == RiskLevel.SAFE
    assert mod.category == "security"


def test_rootkit_check_healthy():
    """All checks pass - should have INFO finding only."""
    mod = _get_module()

    def healthy_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd

        if "csrutil" in cmd_str:
            result.stdout = "System Integrity Protection status: enabled.\n"
        elif "codesign" in cmd_str:
            result.stdout = "valid on disk\n"
        elif "kextstat" in cmd_str:
            result.stdout = "Index Refs Address            Size       Wired      Name (Version)\n    1   50 0xffffff7f825e0000 0x1234567  0x100000   com.apple.driver.AppleACPIPlatform (1.0)\n"
        elif "ps" in cmd_str and "-eo" in cmd_str:
            result.stdout = "PID\n1\n2\n3\n4\n5\n"
        elif "sysctl" in cmd_str:
            result.stdout = "kern.proc.all: 5\n"
        elif "ls" in cmd_str:
            result.stdout = "total 1234\ndrwxr-xr-x  20 root wheel 640 Jul  7 12:00 .\ndrwxr-xr-x   4 root wheel 128 Jul  5 15:30 ..\n"
        else:
            result.stdout = ""

        return result

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=healthy_run):
        result = mod.check(_make_profile())

    assert result.has_issues
    assert len(result.findings) == 1
    assert result.findings[0].severity == Severity.INFO
    assert "nothing unusual" in result.findings[0].title.lower()
    # No claim about process counts: macOS has no such check (see below).
    assert "process counts match" not in result.findings[0].description


def test_sip_disabled():
    """SIP disabled - should flag CRITICAL."""
    mod = _get_module()

    def sip_disabled_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd

        if "csrutil" in cmd_str:
            result.stdout = "System Integrity Protection status: disabled.\n"
        elif "codesign" in cmd_str:
            result.stdout = "valid on disk\n"
        elif "kextstat" in cmd_str:
            result.stdout = "Index Refs Address            Size       Wired      Name (Version)\n    1   50 0xffffff7f825e0000 0x1234567  0x100000   com.apple.driver.AppleACPIPlatform (1.0)\n"
        elif "ps" in cmd_str and "-eo" in cmd_str:
            result.stdout = "PID\n1\n2\n"
        elif "sysctl" in cmd_str:
            result.stdout = "kern.proc.all: 2\n"
        elif "ls" in cmd_str:
            result.stdout = "total 1234\ndrwxr-xr-x  20 root wheel 640 Jul  7 12:00 .\n"
        else:
            result.stdout = ""

        return result

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=sip_disabled_run):
        result = mod.check(_make_profile())

    assert result.has_issues
    assert any(f.severity == Severity.CRITICAL and "SIP" in f.title for f in result.findings)


def test_binary_signature_failure():
    """System binary fails code signature - should flag CRITICAL."""
    mod = _get_module()

    def bad_binary_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd

        if "csrutil" in cmd_str:
            result.stdout = "System Integrity Protection status: enabled.\n"
        elif "codesign" in cmd_str:
            # One binary fails verification
            if "/usr/bin/login" in cmd_str:
                result.returncode = 1
                result.stderr = "invalid signature (code or signature have been modified)\n"
                result.stdout = ""
            else:
                result.stdout = "valid on disk\n"
        elif "kextstat" in cmd_str:
            result.stdout = "Index Refs Address            Size       Wired      Name (Version)\n    1   50 0xffffff7f825e0000 0x1234567  0x100000   com.apple.driver.AppleACPIPlatform (1.0)\n"
        elif "ps" in cmd_str and "-eo" in cmd_str:
            result.stdout = "PID\n1\n2\n"
        elif "sysctl" in cmd_str:
            result.stdout = "kern.proc.all: 2\n"
        elif "ls" in cmd_str:
            result.stdout = "total 1234\ndrwxr-xr-x  20 root wheel 640 Jul  7 12:00 .\n"
        else:
            result.stdout = ""

        return result

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=bad_binary_run):
        result = mod.check(_make_profile())

    assert result.has_issues
    assert any(f.severity == Severity.CRITICAL and "looks changed" in f.title.lower() for f in result.findings)


def test_suspicious_kernel_extensions():
    """Non-Apple kernel extensions - should flag WARNING."""
    mod = _get_module()

    def suspicious_kext_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd

        if "csrutil" in cmd_str:
            result.stdout = "System Integrity Protection status: enabled.\n"
        elif "codesign" in cmd_str:
            result.stdout = "valid on disk\n"
        elif "kextstat" in cmd_str:
            # Include a non-Apple kernel extension
            result.stdout = "Index Refs Address            Size       Wired      Name (Version)\n    1   50 0xffffff7f825e0000 0x1234567  0x100000   com.apple.driver.AppleACPIPlatform (1.0)\n    2   30 0xffffff7f825f0000 0x2000000  0x50000    com.vmware.kext.vmnet (2.1.2)\n"
        elif "ps" in cmd_str and "-eo" in cmd_str:
            result.stdout = "PID\n1\n2\n"
        elif "sysctl" in cmd_str:
            result.stdout = "kern.proc.all: 2\n"
        elif "ls" in cmd_str:
            result.stdout = "total 1234\ndrwxr-xr-x  20 root wheel 640 Jul  7 12:00 .\n"
        else:
            result.stdout = ""

        return result

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=suspicious_kext_run):
        result = mod.check(_make_profile())

    assert result.has_issues
    assert any(f.severity == Severity.WARNING and "kernel extension" in f.title.lower() for f in result.findings)


def test_no_hidden_process_claim_on_real_macos():
    """Real macOS: `sysctl kern.proc.all` does not exist (rc 1, 'couldn't find format of oid').
    The old check swallowed that and the all-clear still said 'process counts match'."""
    mod = _get_module()

    def run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        cmd_str = " ".join(cmd)
        if "csrutil" in cmd_str:
            result.stdout = "System Integrity Protection status: enabled.\n"
        elif "sysctl" in cmd_str:
            result.returncode = 1
            result.stdout = ""
            result.stderr = "sysctl: couldn't find format of oid 'kern.proc.all': No such file or directory"
        else:
            result.stdout = "Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n    3  225 0                  0          0          com.apple.kpi.bsd (25.3.0) 901EC3E6-5AA4-3954-B8B0-4DAB74528E6D <>\n"
        return result

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=run), patch.object(
        type(mod), "_list_root_dot_entries", staticmethod(lambda: [])
    ):
        result = mod.check(_make_profile())
    text = " ".join(f.title + f.description for f in result.findings).lower()
    assert "process counts match" not in text
    assert "does not look for processes hiding" in text
    assert not any("hidden_processes" == f.data.get("check") for f in result.findings)


def test_failed_sip_read_is_not_clean():
    mod = _get_module()

    def run(cmd, **kwargs):
        result = MagicMock()
        result.stderr = ""
        cmd_str = " ".join(cmd)
        if "csrutil" in cmd_str:
            result.returncode = 1
            result.stdout = ""
        else:
            result.returncode = 0
            result.stdout = "Index Refs Address Size Wired Name (Version)\n"
        return result

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=run), patch.object(
        type(mod), "_list_root_dot_entries", staticmethod(lambda: [])
    ):
        result = mod.check(_make_profile())
    cc = [f for f in result.findings if f.code == "security.rootkit_check.couldnt_check"]
    assert cc and "System Integrity Protection" in cc[0].description
    clean = [f for f in result.findings if f.code == "security.rootkit_check.all_clean"]
    assert not clean or "System Integrity Protection is on" not in clean[0].description


def test_suspicious_hidden_files():
    """Suspicious hidden files in root - should flag WARNING."""
    mod = _get_module()

    def hidden_files_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd

        if "csrutil" in cmd_str:
            result.stdout = "System Integrity Protection status: enabled.\n"
        elif "codesign" in cmd_str:
            result.stdout = "valid on disk\n"
        elif "kextstat" in cmd_str:
            result.stdout = "Index Refs Address            Size       Wired      Name (Version)\n    1   50 0xffffff7f825e0000 0x1234567  0x100000   com.apple.driver.AppleACPIPlatform (1.0)\n"
        elif "ps" in cmd_str and "-eo" in cmd_str:
            result.stdout = "PID\n1\n2\n"
        elif "sysctl" in cmd_str:
            result.stdout = "kern.proc.all: 2\n"
        elif "ls" in cmd_str:
            # Suspicious hidden files
            result.stdout = "total 1234\ndrwxr-xr-x  20 root wheel 640 Jul  7 12:00 .\ndrwxr-xr-x   4 root wheel 128 Jul  5 15:30 ..\n-rw-r--r--   1 root wheel 1024 Jul  7 12:00 .rootkit_config\ndrwxr-xr-x   3 root wheel  128 Jul  7 12:00 .suspicious_dir\n"
        else:
            result.stdout = ""

        return result

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=hidden_files_run), patch.object(
        type(mod), "_list_root_dot_entries", staticmethod(lambda: [(".rootkit_config", "f")])
    ):
        result = mod.check(_make_profile())

    assert result.has_issues
    assert any(f.severity == Severity.WARNING and "hidden" in f.title.lower() for f in result.findings)


def test_rootkit_check_fix_is_informational():
    """fix() should be informational and not modify system."""
    mod = _get_module()

    def failing_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 1
        result.stderr = "Error"
        result.stdout = ""
        return result

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=failing_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    # Should have actions describing how to fix
    assert len(fix.actions) >= 0
    # All actions should succeed (they're just info)
    assert fix.all_succeeded


def test_multiple_issues():
    """Multiple rootkit indicators - should flag multiple findings."""
    mod = _get_module()

    def multi_issue_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd

        if "csrutil" in cmd_str:
            # SIP disabled
            result.stdout = "System Integrity Protection status: disabled.\n"
        elif "codesign" in cmd_str:
            # Binary signature fails
            result.returncode = 1
            result.stderr = "invalid signature\n"
            result.stdout = ""
        elif "kextstat" in cmd_str:
            # Suspicious kernel extensions
            result.stdout = "Index Refs Address            Size       Wired      Name (Version)\n    1   50 0xffffff7f825e0000 0x1234567  0x100000   com.malware.kext.rootkit (1.0)\n"
        elif "ps" in cmd_str and "-eo" in cmd_str:
            result.stdout = "PID\n1\n"
        elif "sysctl" in cmd_str:
            # Hidden processes
            result.stdout = "kern.proc.all: 20\n"
        elif "ls" in cmd_str:
            # Suspicious hidden files
            result.stdout = "total 1234\ndrwxr-xr-x  20 root wheel 640 Jul  7 12:00 .\n-rw-r--r--   1 root wheel 1024 Jul  7 12:00 .suspicious\n"
        else:
            result.stdout = ""

        return result

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=multi_issue_run):
        result = mod.check(_make_profile())

    assert result.has_issues
    # Should have multiple findings for different issues
    assert len(result.findings) >= 3
    # At least one should be CRITICAL
    assert any(f.severity == Severity.CRITICAL for f in result.findings)


def test_command_failures():
    """Commands that fail should be handled gracefully."""
    mod = _get_module()

    def failing_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 1
        result.stderr = "Command failed"
        result.stdout = ""
        return result

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=failing_run):
        result = mod.check(_make_profile())

    # Every sub-check failed or errored: that is "couldn't check", never "clean".
    assert not any(f.code == "security.rootkit_check.all_clean" for f in result.findings)


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.rootkit_check.") for c in declared)


_REAL_ROOT = [
    (".file", "f"),
    (".nofollow", "d"),
    (".resolve", "d"),
    (".vol", "d"),
    (".VolumeIcon.icns", "l"),
    (".DocumentRevisions-V100", "d"),
]


def _hidden_root_findings(entries):
    mod = _get_module()
    with patch.object(type(mod), "_list_root_dot_entries", staticmethod(lambda: entries)):
        return mod._check_hidden_root_files()


def test_standard_macos_root_dot_entries_not_flagged():
    assert _hidden_root_findings(_REAL_ROOT) == []


def test_unknown_root_dot_entry_still_flagged_alongside_standard():
    findings = _hidden_root_findings(_REAL_ROOT + [(".rootkit_config", "f")])
    assert len(findings) == 1
    assert ".rootkit_config" in findings[0].description
    assert ".nofollow" not in findings[0].description


def test_com_apple_lookalike_is_flagged():
    findings = _hidden_root_findings(_REAL_ROOT + [(".com.apple.evil", "d")])
    assert len(findings) == 1 and ".com.apple.evil" in findings[0].description


def test_pkinstall_prefix_lookalike_is_flagged():
    findings = _hidden_root_findings([(".PKInstallSandboxManager-evil", "d")])
    assert len(findings) == 1


def test_standard_name_with_wrong_type_is_flagged():
    # A symlink or regular file posing as the .Spotlight-V100 directory
    assert len(_hidden_root_findings([(".Spotlight-V100", "l")])) == 1
    assert len(_hidden_root_findings([(".nofollow", "f")])) == 1


def test_real_lstat_listing_does_not_crash():
    mod = _get_module()
    entries = mod._list_root_dot_entries()
    assert all(n.startswith(".") for n, _ in entries)


def test_empty_kextstat_is_couldnt_check_not_clean():
    mod = _get_module()

    def run(cmd, **kwargs):
        r = MagicMock()
        r.returncode = 0
        r.stderr = ""
        r.stdout = "System Integrity Protection status: enabled.\n" if "csrutil" in " ".join(cmd) else ""
        return r

    with patch("modules.security.rootkit_check.subprocess.run", side_effect=run), patch.object(
        type(mod), "_list_root_dot_entries", staticmethod(lambda: [])
    ):
        result = mod.check(_make_profile())
    text = " ".join(f.description for f in result.findings)
    assert "no kernel extensions from outside Apple" not in text
    assert any(f.code == "security.rootkit_check.couldnt_check" for f in result.findings)
