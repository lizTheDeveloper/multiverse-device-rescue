import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules

# Pre-load module so we can patch it
_modules_dir = Path(__file__).parent.parent / "modules"
_all_modules = discover_modules(_modules_dir)
_mdm_module_obj = next(m for m in _all_modules if m.name == "mdm_enrollment_check")
_mdm_sys_module = sys.modules.get("rescue_modules.mdm_enrollment_check")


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
    return next(m for m in modules if m.name == "mdm_enrollment_check")


def _profile_list(names, scope="_computerLevel"):
    """Real `profiles list -verbose` shape: one prefixed line per attribute
    (man profiles: the scope is the user name, or _computerLevel for the device)."""
    lines = []
    for i, n in enumerate(names, 1):
        lines.append(f"{scope}[{i}] attribute: profileIdentifier: com.example.p{i}")
        lines.append(f"{scope}[{i}] attribute: name: {n}")
        lines.append(f"{scope}[{i}] attribute: organization: Example")
    return "\n".join(lines) + "\n"


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


def _fake_run_no_mdm():
    """Device is not enrolled in MDM"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "profiles" in cmd_str and "enrollment" in cmd_str:
            return _make_subprocess_result(
                "MDM enrollment: No\n"
            )
        elif "profiles" in cmd_str and "bootstraptoken" in cmd_str:
            return _make_subprocess_result(
                "Bootstrap Token: No\n"
            )
        elif "profiles" in cmd_str and "list" in cmd_str:
            return _make_subprocess_result("")
        return _make_subprocess_result()
    return fake_run


def _fake_run_mdm_enrolled_jamf():
    """Device enrolled in Jamf MDM"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "profiles" in cmd_str and "enrollment" in cmd_str:
            return _make_subprocess_result(
                "MDM enrollment: Yes\n"
                "MDM Enrollment Server: https://mycompany.jamfcloud.com\n"
            )
        elif "profiles" in cmd_str and "bootstraptoken" in cmd_str:
            return _make_subprocess_result(
                "Bootstrap Token: Yes\n"
            )
        elif "profiles" in cmd_str and "list" in cmd_str:
            return _make_subprocess_result(
                _profile_list(['Company Mobile Device Management', 'Company Security Settings'])            )
        return _make_subprocess_result()
    return fake_run


def _fake_run_mdm_with_restrictions():
    """Device with MDM enrollment and restriction profiles"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "profiles" in cmd_str and "enrollment" in cmd_str:
            return _make_subprocess_result(
                "MDM enrollment: Yes\n"
                "MDM Enrollment Server: https://mycompany.kandji.io\n"
            )
        elif "profiles" in cmd_str and "bootstraptoken" in cmd_str:
            return _make_subprocess_result(
                "Bootstrap Token: Yes\n"
            )
        elif "profiles" in cmd_str and "list" in cmd_str:
            return _make_subprocess_result(
                _profile_list(['Company Mobile Device Management', 'Parental Controls Profile', 'App Restrictions', 'Managed Settings'])            )
        return _make_subprocess_result()
    return fake_run


def _fake_run_profiles_command_fails():
    """profiles command returns error"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "profiles" in cmd_str:
            return _make_subprocess_result(stderr="Command failed", returncode=1)
        return _make_subprocess_result()
    return fake_run


def _fake_run_mdm_no_dep():
    """Device enrolled in MDM but no DEP"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "profiles" in cmd_str and "enrollment" in cmd_str:
            return _make_subprocess_result(
                "MDM enrollment: Yes\n"
                "MDM Enrollment Server: https://mycompany.mosyle.com\n"
            )
        elif "profiles" in cmd_str and "bootstraptoken" in cmd_str:
            return _make_subprocess_result(
                "Bootstrap Token: No\n"
            )
        elif "profiles" in cmd_str and "list" in cmd_str:
            return _make_subprocess_result(
                _profile_list(['MDM Enrollment Profile'])            )
        return _make_subprocess_result()
    return fake_run


def test_mdm_enrollment_check_discovered():
    mod = _get_module()
    assert mod.name == "mdm_enrollment_check"
    assert mod.category == "security"
    assert mod.risk_level == RiskLevel.SAFE


def test_mdm_enrollment_check_no_mdm():
    """Device not enrolled in MDM"""
    mod = _get_module()
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_fake_run_no_mdm()):
        result = mod.check(_make_profile())
    assert not result.has_issues


def test_mdm_enrollment_check_mdm_enrolled_jamf():
    """Device enrolled in Jamf MDM"""
    mod = _get_module()
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_fake_run_mdm_enrolled_jamf()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "mdm_enrollment" for f in result.findings)
    mdm_finding = next(f for f in result.findings if f.data.get("check") == "mdm_enrollment")
    assert mdm_finding.severity == Severity.INFO
    assert "jamfcloud" in mdm_finding.description.lower()


def test_mdm_enrollment_check_with_restrictions():
    """Device with MDM enrollment and restriction profiles"""
    mod = _get_module()
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_fake_run_mdm_with_restrictions()):
        result = mod.check(_make_profile())
    assert result.has_issues

    # Should have MDM enrollment finding
    assert any(f.data.get("check") == "mdm_enrollment" for f in result.findings)

    # Should have restrictions finding
    assert any(f.data.get("check") == "restrictions_profiles" for f in result.findings)
    restrictions_finding = next(
        f for f in result.findings if f.data.get("check") == "restrictions_profiles"
    )
    assert restrictions_finding.severity == Severity.WARNING


def test_mdm_enrollment_check_all_profiles_listed():
    """All installed profiles are listed"""
    mod = _get_module()
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_fake_run_mdm_enrolled_jamf()):
        result = mod.check(_make_profile())

    # Should have all_profiles finding
    assert any(f.data.get("check") == "all_profiles" for f in result.findings)
    profiles_finding = next(f for f in result.findings if f.data.get("check") == "all_profiles")
    assert profiles_finding.severity == Severity.INFO


def test_mdm_enrollment_check_profiles_command_fails():
    """Handle gracefully when profiles command fails"""
    mod = _get_module()
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_fake_run_profiles_command_fails()):
        result = mod.check(_make_profile())
    # Should handle gracefully with no issues or minimal findings
    # (MDM enrollment check will fail, so no findings)
    assert not result.has_issues or len(result.findings) == 0


def test_mdm_enrollment_check_mdm_no_dep():
    """Device enrolled in MDM but no DEP"""
    mod = _get_module()
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_fake_run_mdm_no_dep()):
        result = mod.check(_make_profile())

    # Should have MDM enrollment finding
    assert any(f.data.get("check") == "mdm_enrollment" for f in result.findings)

    # Should NOT have DEP finding
    assert not any(f.data.get("check") == "dep_status" for f in result.findings)


def test_mdm_enrollment_check_fix_is_informational():
    """fix() is informational and always succeeds"""
    mod = _get_module()
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_fake_run_mdm_enrolled_jamf()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have actions for the findings
    assert len(fix.actions) > 0
    # All actions should be SAFE risk level
    assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.mdm_enrollment_check.") for c in declared)


# --- Real output captured on macOS 26 (Apple Silicon), run as a normal user ---
_REAL_ENROLLMENT_NOT_ENROLLED = "Enrolled via DEP: No\nMDM enrollment: No\n"
_REAL_USER_PROFILES_NONE = "There are no configuration profiles installed for user 'someone'\n"


def _fake_run_real_non_admin():
    """What a normal (non-admin, non-root) user really gets from `profiles`."""
    def fake_run(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if cmd[0] == "sudo":
            return _make_subprocess_result(stderr="sudo: a password is required", returncode=1)
        if "status -type enrollment" in cmd_str:
            return _make_subprocess_result(_REAL_ENROLLMENT_NOT_ENROLLED)
        if "status -type bootstraptoken" in cmd_str:
            return _make_subprocess_result(stderr="Must be running as root", returncode=1)
        if "list" in cmd_str:
            return _make_subprocess_result(_REAL_USER_PROFILES_NONE)
        return _make_subprocess_result()
    return fake_run


def test_mdm_without_admin_says_computer_wide_profiles_not_checked():
    mod = _get_module()
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_fake_run_real_non_admin()):
        result = mod.check(_make_profile())
    codes = [f.code for f in result.findings]
    assert "security.mdm_enrollment_check.couldnt_check" in codes
    f = next(f for f in result.findings if f.code.endswith("couldnt_check"))
    assert f.severity == Severity.INFO
    assert "administrator" in f.description.lower() or "admin" in f.description.lower()
    assert "computer-wide" in f.description.lower()
    # Nothing is claimed as installed or enrolled.
    assert not any(c.endswith(("mdm_enrollment", "all_profiles", "dep_status")) for c in codes)


def test_mdm_not_enrolled_but_dep_yes_is_not_enrolled():
    """'Enrolled via DEP: Yes' with 'MDM enrollment: No' must not read as MDM-enrolled."""
    mod = _get_module()
    def fake_run(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if cmd[0] == "sudo":
            return _make_subprocess_result("", returncode=0)
        if "status -type enrollment" in cmd_str:
            return _make_subprocess_result("Enrolled via DEP: Yes\nMDM enrollment: No\n")
        if "bootstraptoken" in cmd_str:
            return _make_subprocess_result("Bootstrap Token supported on server: NO\n")
        return _make_subprocess_result()
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") == "mdm_enrollment" for f in result.findings)


def test_mdm_all_commands_fail_is_unsupported_not_clean():
    mod = _get_module()
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_fake_run_profiles_command_fails()):
        result = mod.check(_make_profile())
    assert result.supported is False
    assert result.unsupported_reason


def _admin_run(list_stdout):
    def fake_run(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if "status -type enrollment" in cmd_str:
            return _make_subprocess_result("Enrolled via DEP: No\nMDM enrollment: No\n")
        if "list" in cmd_str:
            return _make_subprocess_result(list_stdout)
        return _make_subprocess_result()
    return fake_run


def test_prefixed_profile_lines_are_parsed_and_grouped_by_scope_and_index():
    mod = _get_module()
    out = (
        "_computerLevel[1] attribute: profileIdentifier: com.example.mdm\n"
        "_computerLevel[1] attribute: name: Example MDM\n"
        "_computerLevel[2] attribute: name: Parental Controls Profile\n"
        "someone[1] attribute: name: Example MDM\n"  # same name, user scope: separate profile
    )
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_admin_run(out)):
        result = mod.check(_make_profile())
    allp = next(f for f in result.findings if f.data.get("check") == "all_profiles")
    assert sorted(allp.data["profiles"]) == ["Example MDM", "Example MDM", "Parental Controls Profile"]
    assert any(f.data.get("check") == "restrictions_profiles" for f in result.findings)


def test_profiles_reported_by_count_but_unparsed_is_couldnt_check():
    mod = _get_module()
    out = "There are 2 configuration profiles installed on this system\nsome new format\n"
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_admin_run(out)):
        result = mod.check(_make_profile())
    nc = [f for f in result.findings if f.code.endswith("couldnt_check")]
    assert nc and "2" in nc[0].description


def test_no_profiles_sentence_means_none():
    mod = _get_module()
    out = "There are no configuration profiles installed\n"
    with patch.object(_mdm_sys_module.subprocess, "run", side_effect=_admin_run(out)):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") == "all_profiles" for f in result.findings)
    assert not any(f.code.endswith("couldnt_check") and "profiles" in f.description and "2" in f.description for f in result.findings)
