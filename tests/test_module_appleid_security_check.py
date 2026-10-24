import sys
from pathlib import Path
from unittest.mock import patch, MagicMock
import plistlib

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.DARWIN,
        os_name="macOS",
        os_version="14.0",
        architecture="arm64",
        cpu_model="Apple M1",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "appleid_security_check")


def _write_appleid_plist(tmp_path, signed_in=True, keychain=True):
    """Write a real MobileMeAccounts.plist and return its path.

    The module opens this file directly, so patching plistlib.load alone was not
    enough -- open() still had to succeed, and on a non-macOS host it raised
    FileNotFoundError, which the module swallows as "not signed in". Writing a
    real fixture exercises the actual plist parsing instead.
    """
    services = [{"Name": "KEYCHAIN_SYNC", "Enabled": keychain}]
    accounts = [{"AccountID": "user@icloud.com", "Services": services}] if signed_in else []
    path = tmp_path / "MobileMeAccounts.plist"
    with open(path, "wb") as f:
        plistlib.dump({"Accounts": accounts}, f)
    return path


def _make_run_result(
    appleid_signin=True,
    twofa_enabled=True,
    keychain_enabled=True,
    private_relay=False,
    mail_privacy=False,
    autoupdate_enabled=True,
    icloud_devices=None,
):
    """Create a fake subprocess.run that returns appropriate results."""

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = ""

        cmd_str = " ".join(cmd) if isinstance(cmd, list) else str(cmd)

        # Check for two-factor auth
        if "com.apple.security.plist" in cmd_str:
            if twofa_enabled:
                result.stdout = "AppleIDAccount = 1;\n"
            else:
                result.returncode = 1

        # Check iCloud Keychain
        elif "com.apple.iCloudKeychain" in cmd_str:
            if keychain_enabled:
                result.stdout = "1\n"
            else:
                result.returncode = 1

        # Check Private Relay
        elif "com.apple.Safari" in cmd_str and "ICloudPrivateRelayEnabled" in cmd_str:
            if private_relay:
                result.stdout = "1\n"
            else:
                result.returncode = 1

        # Check Mail Privacy Protection
        elif "com.apple.mail-shared" in cmd_str:
            if mail_privacy:
                result.stdout = "1\n"
            else:
                result.returncode = 1

        # Check system_profiler for iCloud devices
        elif "system_profiler" in cmd_str and "SPiCloudDataType" in cmd_str:
            if icloud_devices:
                output_lines = ["iCloud Data:"]
                for device in icloud_devices:
                    output_lines.append(f"  Device Name: {device}")
                result.stdout = "\n".join(output_lines)
            else:
                result.stdout = ""

        # Check automatic updates
        elif "com.apple.SoftwareUpdate" in cmd_str:
            flag = "1" if autoupdate_enabled else "0"
            result.stdout = (
                "{\n    AutomaticDownload = 1;\n"
                f"    AutomaticallyInstallMacOSUpdates = {flag};\n"
                f"    CriticalUpdateInstall = {flag};\n}}\n"
            )

        return result

    return fake_run


def test_appleid_security_check_discovered(tmp_path):
    mod = _get_module()
    assert mod.name == "appleid_security_check"
    assert mod.category == "security"
    assert Platform.DARWIN in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_appleid_all_secure(tmp_path):
    """Test when all Apple ID security features are enabled."""
    mod = _get_module()
    fake_run = _make_run_result(
        appleid_signin=True,
        twofa_enabled=True,
        keychain_enabled=True,
        private_relay=True,
        mail_privacy=True,
        autoupdate_enabled=True,
        icloud_devices=["MacBook Pro", "iPad Pro"],
    )

    mod.mobileme_plist_path = _write_appleid_plist(tmp_path, True)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())

    # Should have INFO finding with summary
    assert result.has_issues
    assert any(f.data.get("check") == "appleid_summary" for f in result.findings)
    assert any(f.severity == Severity.INFO for f in result.findings)
    # Should NOT have warnings
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_appleid_not_signed_in(tmp_path):
    """Test detection when Apple ID is not signed in."""
    mod = _get_module()
    fake_run = _make_run_result(appleid_signin=False)

    mod.mobileme_plist_path = _write_appleid_plist(tmp_path, False)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())

    assert result.has_issues
    assert any(f.data.get("check") == "appleid_signin" for f in result.findings)
    signin_finding = [f for f in result.findings if f.data.get("check") == "appleid_signin"]
    assert signin_finding[0].severity == Severity.WARNING


def test_appleid_keychain_disabled(tmp_path):
    """Test detection when iCloud Keychain is disabled."""
    mod = _get_module()
    fake_run = _make_run_result(
        appleid_signin=True,
        keychain_enabled=False,
    )

    mod.mobileme_plist_path = _write_appleid_plist(tmp_path, True, keychain=False)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())

    assert result.has_issues
    assert any(f.data.get("check") == "icloud_keychain" for f in result.findings)
    keychain_finding = [f for f in result.findings if f.data.get("check") == "icloud_keychain"]
    assert keychain_finding[0].severity == Severity.WARNING


def test_appleid_autoupdate_disabled(tmp_path):
    """Test detection when automatic updates are disabled."""
    mod = _get_module()
    fake_run = _make_run_result(
        appleid_signin=True,
        autoupdate_enabled=False,
    )

    mod.mobileme_plist_path = _write_appleid_plist(tmp_path, True)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())

    assert result.has_issues
    assert any(f.data.get("check") == "autoupdate_disabled" for f in result.findings)
    update_finding = [f for f in result.findings if f.data.get("check") == "autoupdate_disabled"]
    assert update_finding[0].severity == Severity.WARNING


def test_appleid_multiple_issues(tmp_path):
    """Test when multiple security issues are detected."""
    mod = _get_module()
    fake_run = _make_run_result(
        appleid_signin=False,
        keychain_enabled=False,
        autoupdate_enabled=False,
    )

    mod.mobileme_plist_path = _write_appleid_plist(tmp_path, False)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())

    assert result.has_issues
    checks = [f.data.get("check") for f in result.findings]
    assert "appleid_signin" in checks
    assert "icloud_keychain" in checks
    assert "autoupdate_disabled" in checks
    # Should have at least 3 findings (3 warnings + 1 summary info)
    assert len(result.findings) >= 3


def test_appleid_fix_signin(tmp_path):
    """Test fix recommendation for Apple ID signin."""
    mod = _get_module()
    fake_run = _make_run_result(appleid_signin=False)

    mod.mobileme_plist_path = _write_appleid_plist(tmp_path, False)
    with patch("subprocess.run", side_effect=fake_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    assert len(fix.actions) > 0
    assert any("sign in" in a.title.lower() for a in fix.actions)


def test_appleid_fix_keychain(tmp_path):
    """Test fix recommendation for iCloud Keychain."""
    mod = _get_module()
    fake_run = _make_run_result(keychain_enabled=False)

    mod.mobileme_plist_path = _write_appleid_plist(tmp_path, True, keychain=False)
    with patch("subprocess.run", side_effect=fake_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    assert len(fix.actions) > 0
    assert any("keychain" in a.title.lower() for a in fix.actions)


def test_appleid_fix_autoupdate(tmp_path):
    """Test fix recommendation for automatic updates."""
    mod = _get_module()
    fake_run = _make_run_result(autoupdate_enabled=False)

    mod.mobileme_plist_path = _write_appleid_plist(tmp_path, True)
    with patch("subprocess.run", side_effect=fake_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    assert len(fix.actions) > 0
    assert any("update" in a.title.lower() for a in fix.actions)


def test_appleid_handles_missing_plist(tmp_path):
    """Test graceful handling when MobileMeAccounts.plist is missing."""
    mod = _get_module()
    fake_run = _make_run_result(appleid_signin=False)

    mod.mobileme_plist_path = tmp_path / "absent.plist"
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())

    # Should still complete and flag no signin
    assert result.has_issues
    assert any(f.data.get("check") == "appleid_signin" for f in result.findings)


def test_appleid_handles_subprocess_error(tmp_path):
    """Test graceful handling of subprocess errors."""
    mod = _get_module()

    def error_run(cmd, **kwargs):
        raise OSError("Command failed")

    mod.mobileme_plist_path = tmp_path / "absent.plist"
    with patch("subprocess.run", side_effect=error_run):
        result = mod.check(_make_profile())

    # Should still complete without crashing
    assert isinstance(result.findings, list)


def test_appleid_summary_info_always_present(tmp_path):
    """Test that summary info finding is always present."""
    mod = _get_module()
    fake_run = _make_run_result()

    mod.mobileme_plist_path = _write_appleid_plist(tmp_path, True)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())

    # Summary should always be present
    assert any(f.data.get("check") == "appleid_summary" for f in result.findings)
    summary = [f for f in result.findings if f.data.get("check") == "appleid_summary"][0]
    assert summary.severity == Severity.INFO


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.appleid_security_check.") for c in declared)


# --- Regression: macOS 26.3.1 (account details redacted) ---------------------
# iCloud Keychain was read from a com.apple.iCloudKeychain domain macOS never
# creates, and auto-update from AutomaticCheckEnabled, which is absent until
# someone changes it. Both read as "off" on a Mac with both on.

_SOFTWAREUPDATE_MACOS26 = """{
    AutoInstallProductKeys =     (
        "REDACTED"
    );
    AutomaticDownload = 1;
    AutomaticallyInstallMacOSUpdates = 1;
    ConfigDataInstall = 1;
    CriticalUpdateInstall = 1;
    DidSkipBackgroundDownloadLackingDiskSpace = 0;
}
"""


def _fake_macos26(softwareupdate=_SOFTWAREUPDATE_MACOS26, rc=0):
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.stderr = ""
        cmd_str = " ".join(cmd)
        if "com.apple.SoftwareUpdate" in cmd_str:
            result.returncode = rc
            result.stdout = softwareupdate
        else:
            result.returncode = 1
            result.stdout = ""
        return result
    return fake_run


def _write_macos26_plist(tmp_path, services):
    path = tmp_path / "MobileMeAccounts.plist"
    with open(path, "wb") as f:
        plistlib.dump({"Accounts": [{
            "AccountID": "REDACTED", "AccountDSID": "REDACTED",
            "Services": services,
        }]}, f)
    return path


def test_macos26_keychain_on_and_auto_install_on(tmp_path):
    mod = _get_module()
    mod.mobileme_plist_path = _write_macos26_plist(tmp_path, [
        {"Name": "MOBILE_DOCUMENTS", "Enabled": True},
        {"Name": "KEYCHAIN_SYNC", "Enabled": True},
    ])
    with patch("subprocess.run", side_effect=_fake_macos26()):
        result = mod.check(_make_profile())
    codes = {f.code for f in result.findings}
    assert "security.appleid_security_check.icloud_keychain" not in codes
    assert "security.appleid_security_check.autoupdate_disabled" not in codes
    summary = next(f for f in result.findings if f.data.get("check") == "appleid_summary")
    assert summary.data["keychain_enabled"] is True
    assert summary.data["autoupdate_enabled"] is True


def test_keychain_service_missing_is_couldnt_check(tmp_path):
    mod = _get_module()
    mod.mobileme_plist_path = _write_macos26_plist(tmp_path, [])
    with patch("subprocess.run", side_effect=_fake_macos26()):
        result = mod.check(_make_profile())
    codes = {f.code for f in result.findings}
    assert "security.appleid_security_check.icloud_keychain" not in codes
    assert "security.appleid_security_check.icloud_keychain_unknown" in codes


def test_softwareupdate_unreadable_is_couldnt_check(tmp_path):
    mod = _get_module()
    mod.mobileme_plist_path = _write_macos26_plist(tmp_path, [
        {"Name": "KEYCHAIN_SYNC", "Enabled": True}])
    with patch("subprocess.run", side_effect=_fake_macos26("", rc=1)):
        result = mod.check(_make_profile())
    codes = {f.code for f in result.findings}
    assert "security.appleid_security_check.autoupdate_disabled" not in codes
    assert "security.appleid_security_check.autoupdate_unknown" in codes


def test_check_disabled_explicitly_still_warns(tmp_path):
    mod = _get_module()
    mod.mobileme_plist_path = _write_macos26_plist(tmp_path, [
        {"Name": "KEYCHAIN_SYNC", "Enabled": True}])
    off = _SOFTWAREUPDATE_MACOS26.replace("    AutomaticDownload = 1;",
                                          "    AutomaticCheckEnabled = 0;")
    with patch("subprocess.run", side_effect=_fake_macos26(off)):
        result = mod.check(_make_profile())
    assert any(f.code == "security.appleid_security_check.autoupdate_disabled"
               for f in result.findings)


def test_critical_updates_only_says_security_updates_only(tmp_path):
    """Review fix: CriticalUpdateInstall=1 alone is not 'Enabled' for everything."""
    mod = _get_module()
    mod.mobileme_plist_path = _write_macos26_plist(tmp_path, [
        {"Name": "KEYCHAIN_SYNC", "Enabled": True}])
    only = ("{\n    AutomaticallyInstallMacOSUpdates = 0;\n"
            "    CriticalUpdateInstall = 1;\n}\n")
    with patch("subprocess.run", side_effect=_fake_macos26(only)):
        result = mod.check(_make_profile())
    summary = next(f for f in result.findings if f.data.get("check") == "appleid_summary")
    assert "Automatic updates: Security updates only" in summary.description
    assert not any(f.code == "security.appleid_security_check.autoupdate_disabled"
                   for f in result.findings)


def test_all_updates_on_says_enabled(tmp_path):
    mod = _get_module()
    mod.mobileme_plist_path = _write_macos26_plist(tmp_path, [
        {"Name": "KEYCHAIN_SYNC", "Enabled": True}])
    with patch("subprocess.run", side_effect=_fake_macos26()):
        result = mod.check(_make_profile())
    summary = next(f for f in result.findings if f.data.get("check") == "appleid_summary")
    assert "Automatic updates: Enabled" in summary.description


def test_unreadable_values_are_not_shown_as_off_or_zero(tmp_path):
    # Real Mac: Private Relay / Mail Privacy keys "do not exist" for `defaults`,
    # and SPiCloudDataType prints nothing.
    mod = _get_module()
    mod.mobileme_plist_path = _write_appleid_plist(tmp_path)
    def fake_run(cmd, **kwargs):
        r = MagicMock()
        r.stdout = ""
        r.stderr = "The domain/default pair of (x, y) does not exist"
        r.returncode = 1
        return r
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    summary = next(f for f in result.findings if f.data.get("check") == "appleid_summary")
    d = summary.description
    assert "Private Relay: Couldn't check" in d
    assert "Mail Privacy Protection: Couldn't check" in d
    assert "Devices on this account: couldn't check" in d
    assert "Not active" not in d and "Not enabled" not in d and "account: 0" not in d
    assert "Two-factor authentication: not checked" in d
