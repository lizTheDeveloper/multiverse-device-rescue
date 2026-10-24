import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


# Real `gpresult /r /scope:computer` layout: names indented under
# "Applied Group Policy Objects", after a dashed line (Microsoft docs: gpresult).
GPRESULT_COMPUTER_OUTPUT = r"""
COMPUTER SETTINGS
------------------
    CN=WS01,OU=Workstations,DC=contoso,DC=com
    Last time Group Policy was applied: 10/20/2026 at 8:14:02 AM

    Applied Group Policy Objects
    -----------------------------
        Domain Admins Policy
        Default Domain Policy

    The following GPOs were not applied because they were filtered out
    -------------------------------------------------------------------
        N/A

    The computer is a part of the following security groups
    -------------------------------------------------------
        BUILTIN\\Administrators
        Everyone
        NT AUTHORITY\\Authenticated Users
"""

# A home PC: only the local policy, which every Windows PC has.
GPRESULT_COMPUTER_NO_GPOS = """
COMPUTER SETTINGS
------------------
    Applied Group Policy Objects
    -----------------------------
        Local Group Policy

    The following GPOs were not applied because they were filtered out
    -------------------------------------------------------------------
        N/A

    The computer is a part of the following security groups
    -------------------------------------------------------
        BUILTIN\\Administrators
        Everyone
        NT AUTHORITY\\Authenticated Users
"""

GPRESULT_USER_OUTPUT = """
USER SETTINGS
--------------
    Applied Group Policy Objects
    -----------------------------
        Default User Group Policy
        Desktop Management Policy

    The following GPOs were not applied because they were filtered out
    -------------------------------------------------------------------
        N/A

    The computer is a part of the following security groups
    -------------------------------------------------------
        BUILTIN\\Administrators
        Everyone
        NT AUTHORITY\\Authenticated Users
"""

GPRESULT_USER_LOCAL_ONLY = """
USER SETTINGS
--------------
    Applied Group Policy Objects
    -----------------------------
        N/A

    The following GPOs were not applied because they were filtered out
    -------------------------------------------------------------------
        Local Group Policy
            Filtering:  Not Applied (Empty)
"""

# Sample net accounts output with weak password policy
NET_ACCOUNTS_WEAK = """
Force user logoff how long after time expires?:       Never
Minimum password age (days):                          0
Maximum password age (days):                          90
Minimum password length:                              6
Length of password history maintained:                24
Lockout threshold:                                    5
Lockout duration (minutes):                           30
Lockout observation window (minutes):                 30
Computer role:                                        SERVER
The command completed successfully.
"""

NET_ACCOUNTS_STRONG = """
Force user logoff how long after time expires?:       Never
Minimum password age (days):                          0
Maximum password age (days):                          90
Minimum password length:                              14
Length of password history maintained:                24
Lockout threshold:                                    5
Lockout duration (minutes):                           30
Lockout observation window (minutes):                 30
Computer role:                                        SERVER
The command completed successfully.
"""

AUDITPOL_OUTPUT = """
System audit policy

Category/Subcategory                      Audit Type      Setting
  System
    Security State Change               Success and Failure
    Security System Extension           Success and Failure
    Integrity Verification              No Auditing
"""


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
    return next(m for m in modules if m.name == "win_group_policy_audit")


def _fake_subprocess_run(
    is_domain_joined=True,
    has_gpos=False,
    has_restrictive_policy=False,
    password_min_length=14,
    has_applocker=False,
):
    """Create a mock subprocess.run that returns appropriate responses."""

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""

        if isinstance(cmd, list):
            cmd_str = " ".join(str(c) for c in cmd)

            # Handle gpresult calls
            if "gpresult" in cmd_str:
                if "/scope:computer" in cmd_str:
                    result.stdout = (
                        GPRESULT_COMPUTER_OUTPUT if has_gpos else GPRESULT_COMPUTER_NO_GPOS
                    )
                elif "/scope:user" in cmd_str:
                    result.stdout = GPRESULT_USER_OUTPUT if has_gpos else GPRESULT_USER_LOCAL_ONLY
                else:
                    result.stdout = ""

            # Handle WMI domain check
            elif "PartOfDomain" in cmd_str:
                result.stdout = "true" if is_domain_joined else "false"

            # Handle registry policy checks
            elif "Get-ItemProperty" in cmd_str:
                if has_restrictive_policy:
                    result.stdout = "1"
                else:
                    result.stdout = ""

            # Handle net accounts
            elif "net" in cmd_str and "accounts" in cmd_str:
                if password_min_length < 8:
                    result.stdout = NET_ACCOUNTS_WEAK
                else:
                    result.stdout = NET_ACCOUNTS_STRONG

            # Handle auditpol
            elif "auditpol" in cmd_str:
                result.stdout = AUDITPOL_OUTPUT

            # Handle AppLocker check
            elif "Get-AppLockerPolicy" in cmd_str:
                result.stdout = "5" if has_applocker else "0"

            else:
                result.stdout = ""

        return result

    return fake_run


def test_win_group_policy_audit_discovered():
    """Test that the module is discovered and has correct metadata."""
    mod = _get_module()
    assert mod.name == "win_group_policy_audit"
    assert mod.category == "security"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_win_group_policy_audit_domain_joined_no_gpos():
    """Test a domain-joined machine with no extra GPOs (clean state)."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_subprocess_run(is_domain_joined=True)):
        result = mod.check(_make_profile())
    # Should have info finding about GPO status
    assert result.has_issues
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    assert any("policy settings" in f.title for f in info_findings)


def test_win_group_policy_audit_stale_gpos_warning():
    """Test that stale domain GPOs on non-domain machine trigger WARNING."""
    mod = _get_module()
    with patch(
        "subprocess.run",
        side_effect=_fake_subprocess_run(
            is_domain_joined=False, has_gpos=True
        ),
    ):
        result = mod.check(_make_profile())
    assert result.has_issues
    warning_findings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert any("old work rules" in f.title.lower() for f in warning_findings)


def test_win_group_policy_audit_weak_password_policy():
    """Test that weak password minimum length triggers WARNING."""
    mod = _get_module()
    with patch(
        "subprocess.run",
        side_effect=_fake_subprocess_run(
            is_domain_joined=True, password_min_length=6
        ),
    ):
        result = mod.check(_make_profile())
    assert result.has_issues
    warning_findings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert any("password rule is too short" in f.title.lower() for f in warning_findings)


def test_win_group_policy_audit_restrictive_policy():
    """Test that restrictive policies trigger WARNING."""
    mod = _get_module()
    with patch(
        "subprocess.run",
        side_effect=_fake_subprocess_run(
            is_domain_joined=True, has_restrictive_policy=True
        ),
    ):
        result = mod.check(_make_profile())
    assert result.has_issues
    warning_findings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert any("disabled by policy" in f.title.lower() for f in warning_findings)


def test_win_group_policy_audit_applocker_info():
    """Test that AppLocker policies are reported as INFO."""
    mod = _get_module()
    with patch(
        "subprocess.run",
        side_effect=_fake_subprocess_run(is_domain_joined=True, has_applocker=True),
    ):
        result = mod.check(_make_profile())
    # Should have info finding about AppLocker
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    assert any("AppLocker" in f.title for f in info_findings)


def test_win_group_policy_audit_fix_stale_gpos():
    """Test that fix action is generated for stale GPOs."""
    mod = _get_module()
    with patch(
        "subprocess.run",
        side_effect=_fake_subprocess_run(
            is_domain_joined=False, has_gpos=True
        ),
    ):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # Should have action for stale GPOs
    assert len(fix.actions) > 0
    assert any("stale" in a.title.lower() for a in fix.actions)


def test_win_group_policy_audit_clean_machine():
    """Test a clean domain-joined machine with strong policies."""
    mod = _get_module()
    with patch(
        "subprocess.run",
        side_effect=_fake_subprocess_run(
            is_domain_joined=True,
            has_gpos=False,
            has_restrictive_policy=False,
            password_min_length=14,
        ),
    ):
        result = mod.check(_make_profile())
    # Should have at least info about status
    assert result.has_issues  # info findings still count as issues
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert len(warnings) == 0  # No warnings on clean machine


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.win_group_policy_audit.") for c in declared)


def test_local_group_policy_alone_is_not_a_stale_domain_policy():
    """Regression: 'Local Group Policy' applies on every PC; it is not leftover work rules."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_subprocess_run(is_domain_joined=False, has_gpos=False)):
        result = mod.check(_make_profile())
    assert not any(f.code == "security.win_group_policy_audit.stale_domain_policies" for f in result.findings)
    assert not [f for f in result.findings if f.severity == Severity.WARNING]


def test_hkcu_policy_switches_are_read():
    """Malware sets DisableTaskMgr etc. under HKCU; both hives must be queried."""
    mod = _get_module()
    seen = []
    base = _fake_subprocess_run(is_domain_joined=True)

    def run(cmd, **kw):
        c = " ".join(str(x) for x in cmd)
        if "Get-ItemProperty" in c:
            seen.append(c)
            r = base(cmd, **kw)
            r.stdout = "1" if "HKCU:" in c and "DisableTaskMgr" in c else ""
            return r
        return base(cmd, **kw)

    with patch("subprocess.run", side_effect=run):
        result = mod.check(_make_profile())
    assert any("HKCU:" in c for c in seen)
    assert any("Task Manager" in f.title for f in result.findings)


def test_gpresult_access_denied_is_not_clean():
    mod = _get_module()
    base = _fake_subprocess_run(is_domain_joined=False)

    def run(cmd, **kw):
        r = base(cmd, **kw)
        if "gpresult" in " ".join(str(x) for x in cmd):
            r.returncode = 1
            r.stdout = "INFO: The user does not have access to the requested information."
        return r

    with patch("subprocess.run", side_effect=run):
        result = mod.check(_make_profile())
    cc = [f for f in result.findings if f.code == "security.win_group_policy_audit.couldnt_check"]
    assert cc and "not the same as a clean result" in cc[0].description


def test_unreadable_net_accounts_is_not_clean():
    mod = _get_module()
    base = _fake_subprocess_run(is_domain_joined=True)

    def run(cmd, **kw):
        r = base(cmd, **kw)
        if cmd[:1] == ["net"]:
            r.stdout = "Der Befehl wurde erfolgreich ausgeführt."
        return r

    with patch("subprocess.run", side_effect=run):
        result = mod.check(_make_profile())
    cc = [f for f in result.findings if f.code == "security.win_group_policy_audit.couldnt_check"]
    assert cc and "minimum password length" in cc[0].description


GPRESULT_NOTHING_FILTERED = """
COMPUTER SETTINGS
------------------
    Applied Group Policy Objects
    -----------------------------
        Local Group Policy

    The computer is a part of the following security groups
    -------------------------------------------------------
        BUILTIN\\Administrators
        Everyone
        NT AUTHORITY\\Authenticated Users
"""


def test_security_groups_are_not_counted_as_policies():
    """Regression: with nothing filtered, the security-groups block followed the GPO list and its
    names became 'GPOs' -> false 'old work rules' WARNING on a home PC."""
    mod = _get_module()
    fake = MagicMock(returncode=0, stdout=GPRESULT_NOTHING_FILTERED, stderr="")
    with patch("subprocess.run", return_value=fake):
        assert mod._get_applied_gpos("computer") == []
    with_gpos = GPRESULT_NOTHING_FILTERED.replace(
        "        Local Group Policy\n", "        Local Group Policy\n        Corp Policy\n")
    with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout=with_gpos, stderr="")):
        assert mod._get_applied_gpos("computer") == ["Corp Policy"]
