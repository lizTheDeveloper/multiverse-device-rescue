import re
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
    return next(m for m in modules if m.name == "sudo_config_audit")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


def _real_sudo_l(factory):
    """Adapt a scenario (sudoers text + timeout) to what macOS really offers:
    `sudo -n -l` prints "Matching Defaults entries..." and "User may run..." lines;
    `sudo -n -V` is a usage error with -n, and /etc/sudoers itself is root-only."""
    def make():
        old = factory()

        def fake_run(cmd, **kwargs):
            if isinstance(cmd, list) and cmd[:3] == ["sudo", "-n", "-l"]:
                content = old(["sudo", "-n", "cat", "/etc/sudoers"], **kwargs).stdout
                ts = old(["sudo", "-V"], **kwargs).stdout
                m = re.search(r"timeout: (\d+)", ts or "")
                rules = [l for l in content.splitlines() if l and not l.startswith("#")]
                out = "Matching Defaults entries for me on host:\n    !visiblepw, always_set_home"
                if m and m.group(1) != "5":
                    out += f", timestamp_timeout={m.group(1)}"
                out += "\n\nUser me may run the following commands on host:\n"
                out += "".join("    " + l + "\n" for l in rules if "NOPASSWD" in l)
                out += "    (ALL) ALL\n"
                return _make_subprocess_result(stdout=out)
            if isinstance(cmd, list) and "sudo" in cmd and ("-V" in cmd or "cat" in cmd and "/etc/sudoers" in cmd):
                return _make_subprocess_result(returncode=1)
            return old(cmd, **kwargs)
        return fake_run
    return make


@_real_sudo_l
def _fake_run_clean_sudoers():
    """No NOPASSWD entries"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "cat" in cmd and "/etc/sudoers" in cmd:
            return _make_subprocess_result(
                stdout="""# sudoers file
root ALL=(ALL) ALL
%admin ALL=(ALL) ALL
"""
            )
        elif isinstance(cmd, list) and "sudo" in cmd and "-V" in cmd:
            return _make_subprocess_result(
                stdout="authentication timestamp timeout: 5 minutes\n"
            )
        elif isinstance(cmd, list) and "cat" in cmd and "/etc/pam.d/sudo" in cmd:
            return _make_subprocess_result(returncode=1)
        elif isinstance(cmd, list) and "dscl" in cmd:
            return _make_subprocess_result(returncode=1)
        return _make_subprocess_result(stdout="")
    return fake_run


@_real_sudo_l
def _fake_run_nopasswd_all():
    """Has NOPASSWD ALL (critical)"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "cat" in cmd and "/etc/sudoers" in cmd:
            return _make_subprocess_result(
                stdout="""# sudoers file
root ALL=(ALL) ALL
%admin ALL=(ALL) NOPASSWD: ALL
"""
            )
        elif isinstance(cmd, list) and "sudo" in cmd and "-V" in cmd:
            return _make_subprocess_result(
                stdout="authentication timestamp timeout: 15 minutes\n"
            )
        elif isinstance(cmd, list) and "cat" in cmd and "/etc/pam.d/sudo" in cmd:
            return _make_subprocess_result(returncode=1)
        elif isinstance(cmd, list) and "dscl" in cmd:
            return _make_subprocess_result(returncode=1)
        return _make_subprocess_result(stdout="")
    return fake_run


@_real_sudo_l
def _fake_run_nopasswd_partial():
    """Has NOPASSWD for specific commands"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "cat" in cmd and "/etc/sudoers" in cmd:
            return _make_subprocess_result(
                stdout="""# sudoers file
root ALL=(ALL) ALL
user ALL=(ALL) NOPASSWD: /usr/bin/systemctl
user ALL=(ALL) NOPASSWD: /usr/sbin/reboot
"""
            )
        elif isinstance(cmd, list) and "sudo" in cmd and "-V" in cmd:
            return _make_subprocess_result(
                stdout="authentication timestamp timeout: 15 minutes\n"
            )
        elif isinstance(cmd, list) and "cat" in cmd and "/etc/pam.d/sudo" in cmd:
            return _make_subprocess_result(returncode=1)
        elif isinstance(cmd, list) and "dscl" in cmd:
            return _make_subprocess_result(returncode=1)
        return _make_subprocess_result(stdout="")
    return fake_run


@_real_sudo_l
def _fake_run_long_timeout():
    """Sudo timestamp timeout is very long"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "cat" in cmd and "/etc/sudoers" in cmd:
            return _make_subprocess_result(
                stdout="""# sudoers file
root ALL=(ALL) ALL
%admin ALL=(ALL) ALL
"""
            )
        elif isinstance(cmd, list) and "sudo" in cmd and "-V" in cmd:
            return _make_subprocess_result(
                stdout="authentication timestamp timeout: 120 minutes\n"
            )
        elif isinstance(cmd, list) and "cat" in cmd and "/etc/pam.d/sudo" in cmd:
            return _make_subprocess_result(returncode=1)
        elif isinstance(cmd, list) and "dscl" in cmd:
            return _make_subprocess_result(returncode=1)
        return _make_subprocess_result(stdout="")
    return fake_run


@_real_sudo_l
def _fake_run_touchid_enabled():
    """TouchID is enabled for sudo"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "cat" in cmd and "/etc/sudoers" in cmd:
            return _make_subprocess_result(
                stdout="""# sudoers file
root ALL=(ALL) ALL
%admin ALL=(ALL) ALL
"""
            )
        elif isinstance(cmd, list) and "sudo" in cmd and "-V" in cmd:
            return _make_subprocess_result(
                stdout="authentication timestamp timeout: 15 minutes\n"
            )
        elif isinstance(cmd, list) and "cat" in cmd and "/etc/pam.d/sudo_local" in cmd:
            return _make_subprocess_result(
                stdout="# pam-1.0\nauth       sufficient     pam_tid.so\nauth       sufficient     pam_smartcard.so\n"
            )
        elif isinstance(cmd, list) and "dscl" in cmd:
            return _make_subprocess_result(returncode=1)
        return _make_subprocess_result(stdout="")
    return fake_run


@_real_sudo_l
def _fake_run_root_enabled():
    """Root account is enabled"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "cat" in cmd and "/etc/sudoers" in cmd:
            return _make_subprocess_result(
                stdout="""# sudoers file
root ALL=(ALL) ALL
%admin ALL=(ALL) ALL
"""
            )
        elif isinstance(cmd, list) and "sudo" in cmd and "-V" in cmd:
            return _make_subprocess_result(
                stdout="authentication timestamp timeout: 15 minutes\n"
            )
        elif isinstance(cmd, list) and "cat" in cmd and "/etc/pam.d/sudo" in cmd:
            return _make_subprocess_result(returncode=1)
        elif isinstance(cmd, list) and "dscl" in cmd and "/Users/root" in cmd:
            return _make_subprocess_result(
                stdout="AuthenticationAuthority: ;ShadowHash;\n"
            )
        return _make_subprocess_result(stdout="")
    return fake_run


def test_sudo_config_audit_discovered():
    """Module is discoverable and has correct metadata"""
    mod = _get_module()
    assert mod.name == "sudo_config_audit"
    assert mod.category == "security"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.DARWIN in mod.platforms


def test_sudo_config_audit_clean():
    """Clean sudoers with no issues"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_clean_sudoers()):
        result = mod.check(_make_profile())
    # Should have findings for timestamp (INFO) and touchid (INFO) and root (INFO)
    # but no critical/warning issues
    assert not any(f.severity == Severity.CRITICAL for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_sudo_config_audit_nopasswd_all():
    """NOPASSWD ALL is detected as CRITICAL"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_nopasswd_all()):
        result = mod.check(_make_profile())
    # Should have at least one CRITICAL finding
    critical_findings = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(critical_findings) > 0
    assert any(f.data.get("check_type") == "nopasswd_all" for f in critical_findings)


def test_sudo_config_audit_nopasswd_partial():
    """NOPASSWD for specific commands is detected as INFO"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_nopasswd_partial()):
        result = mod.check(_make_profile())
    # Should have finding about NOPASSWD partial
    assert any(f.data.get("check_type") == "nopasswd_partial" for f in result.findings)


def test_sudo_config_audit_long_timeout():
    """Long timestamp timeout is detected as WARNING"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_long_timeout()):
        result = mod.check(_make_profile())
    # Should have WARNING for long timeout
    warning_findings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert any(f.data.get("check_type") == "timestamp_long" for f in warning_findings)
    # Check that timeout value is captured
    timestamp_finding = next(
        f for f in warning_findings if f.data.get("check_type") == "timestamp_long"
    )
    assert timestamp_finding.data.get("timeout_minutes") == 120


def test_sudo_config_audit_touchid_enabled():
    """TouchID enabled is reported as INFO"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_touchid_enabled()):
        result = mod.check(_make_profile())
    # Should have INFO for TouchID enabled
    touchid_findings = [
        f for f in result.findings if f.data.get("check_type") == "touchid_enabled"
    ]
    assert len(touchid_findings) > 0


def test_sudo_config_audit_root_enabled():
    """Root account enabled is detected as WARNING"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_root_enabled()):
        result = mod.check(_make_profile())
    # Should have WARNING for root enabled
    warning_findings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert any(f.data.get("check_type") == "root_enabled" for f in warning_findings)


def test_sudo_config_audit_fix_nopasswd_all():
    """fix() creates informational action for NOPASSWD ALL"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_nopasswd_all()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have actions for findings
    assert len(fix.actions) > 0
    # All actions should be SAFE risk level
    assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)
    # Should have action for NOPASSWD ALL
    assert any("NOPASSWD ALL" in a.title for a in fix.actions)


def test_sudo_config_audit_fix_creates_actions_per_finding():
    """fix() creates one action per finding"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_long_timeout()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # Should have one action per finding
    assert len(fix.actions) == len(check.findings)


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.sudo_config_audit.") for c in declared)


def test_sudo_config_audit_root_disabled_when_dscl_says_no_such_key():
    """dscl exits 0 but prints "No such key" on a Mac with root disabled."""
    mod = _get_module()
    base = _fake_run_root_enabled()

    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list) and "dscl" in cmd and "/Users/root" in cmd:
            return _make_subprocess_result(stdout="No such key: AuthenticationAuthority\n")
        return base(cmd, **kwargs)

    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    checks = [f.data.get("check_type") for f in result.findings]
    assert "root_enabled" not in checks
    assert "root_disabled" in checks


def _fake_run_real_unprivileged():
    """Real output on macOS as a normal user (sudo -n has no cached password)."""
    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["sudo", "-n"] and "cat" in cmd:
            # `sudo -n cat /etc/sudoers` -> "sudo: a password is required", exit 1
            return _make_subprocess_result(stderr="sudo: a password is required\n", returncode=1)
        if cmd[:2] == ["sudo", "-n"] and "-V" in cmd:
            # `sudo -n -V` -> usage error, exit 1
            return _make_subprocess_result(stderr="usage: sudo -h | -K | -k | -V\n", returncode=1)
        if cmd and cmd[0] == "dscl":
            return _make_subprocess_result(stdout="No such key: AuthenticationAuthority\n", returncode=0)
        return _make_subprocess_result(returncode=1)
    return fake_run


def test_unreadable_sudoers_is_reported_as_not_checked():
    """A sudoers file we cannot read must not look like a clean sudoers file."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_real_unprivileged()):
        result = mod.check(_make_profile())
    codes = [f.code for f in result.findings]
    assert "security.sudo_config_audit.couldnt_check" in codes
    f = next(f for f in result.findings if f.code.endswith(".couldnt_check"))
    assert f.severity == Severity.INFO
    assert "not the same as" in f.description
    assert "security.sudo_config_audit.couldnt_check" in mod.emits_codes
    # nothing claims sudoers or timeouts are fine
    assert "timestamp_ok" not in [f.data.get("check_type") for f in result.findings]


def test_readable_sudoers_has_no_couldnt_check():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_clean_sudoers()):
        result = mod.check(_make_profile())
    assert not any(f.code.endswith(".couldnt_check") for f in result.findings)


def test_password_required_is_not_proof_of_a_clean_config():
    """Real macOS 26: `sudo -n -l` -> "sudo: a password is required" (exit 1). That
    only means the rules can't be listed without a password."""
    mod = _get_module()

    def fake_run(cmd, **kwargs):
        if cmd[:3] == ["sudo", "-n", "-l"]:
            return _make_subprocess_result(stderr="sudo: a password is required\n", returncode=1)
        if cmd and cmd[0] == "dscl":
            return _make_subprocess_result(stdout="No such key: AuthenticationAuthority\n")
        return _make_subprocess_result(returncode=1)

    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    c = next(f for f in result.findings if f.code.endswith(".couldnt_check"))
    assert "/etc/sudoers.d" in c.description
    assert "not the same as a clean result" in c.description
    assert not any(f.severity != Severity.INFO for f in result.findings)


def _listing(timeout):
    return ("Matching Defaults entries for me on host:\n    !visiblepw, "
            f"timestamp_timeout={timeout}\n\nUser me may run the following commands on host:\n    (ALL) ALL\n")


def test_negative_timestamp_timeout_is_the_most_severe_case():
    mod = _get_module()
    for value, sev in (("-1", Severity.WARNING), ("0", Severity.INFO), ("15", Severity.INFO),
                       ("30", Severity.INFO), ("45", Severity.WARNING)):
        def fake_run(cmd, **kwargs):
            if cmd[:3] == ["sudo", "-n", "-l"]:
                return _make_subprocess_result(stdout=_listing(value))
            return _make_subprocess_result(returncode=1)
        with patch("subprocess.run", side_effect=fake_run):
            result = mod.check(_make_profile())
        f = next(f for f in result.findings if f.data.get("check_type") in ("timestamp_long", "timestamp_ok"))
        assert f.severity == sev, value
        if value == "-1":
            assert "never" in f.title and "expires" in f.title


def test_nopasswd_all_found_via_sudo_l_including_sudoers_d():
    mod = _get_module()
    listing = ("Matching Defaults entries for me on host:\n    !visiblepw, always_set_home\n\n"
               "User me may run the following commands on host:\n    (ALL) NOPASSWD: ALL\n")

    def fake_run(cmd, **kwargs):
        if cmd[:3] == ["sudo", "-n", "-l"]:
            return _make_subprocess_result(stdout=listing)
        return _make_subprocess_result(returncode=1)

    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert any(f.data.get("check_type") == "nopasswd_all" and f.severity == Severity.CRITICAL
               for f in result.findings)
