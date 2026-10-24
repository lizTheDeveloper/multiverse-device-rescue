import sys
import json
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
    return next(m for m in modules if m.name == "win_firewall_rules_audit")


# JSON the module's PowerShell queries print. Enums are cast to strings in
# PowerShell (5.1 would write numbers), and program / port / address come from
# the separate Get-NetFirewall*Filter objects joined by rule Name.

def _profile(name, inbound="Block", enabled="True"):
    return {"Name": name, "Enabled": enabled, "DefaultInboundAction": inbound,
            "DefaultOutboundAction": "Allow"}


HEALTHY_PROFILES = json.dumps([_profile("Domain"), _profile("Private"), _profile("Public")])
DANGEROUS_INBOUND_ALLOW = json.dumps([_profile("Public", inbound="Allow")])
ALLOW_BUT_FIREWALL_OFF = json.dumps([_profile("Public", inbound="Allow", enabled="False")])


def _rule(name, program="Any", port="Any", service="Any", remote="Any", profile="Any"):
    return {"DisplayName": name, "Profile": profile, "Program": program,
            "Service": service, "LocalPort": port, "RemoteAddress": remote}


HEALTHY_RULES = json.dumps([])
FEW_RULES = json.dumps([
    _rule("Rule 1", program="C:\\Program Files\\App1\\app.exe", port="443"),
    _rule("Rule 2", program="C:\\Program Files\\App2\\app.exe", port="8080"),
])
# Stock Windows rules have Program=Any with specific ports: not a problem.
STOCK_STYLE_RULES = json.dumps([
    _rule("Core Networking - DHCP-In", program="%SystemRoot%\\system32\\svchost.exe", port="68"),
    _rule("Network Discovery (SSDP-In)", program="Any", port="1900", service="SSDPSRV"),
    _rule("mDNS (UDP-In)", program="Any", port="5353"),
])
RULES_ALLOW_EVERYTHING = json.dumps([
    _rule("Allow Everything"),
    _rule("Restricted Rule", program="C:\\Program Files\\App\\app.exe", port="443"),
])
# "This program, any port" is what many app installers add.
RULES_APP_ANY_PORT = json.dumps([
    _rule("Teams", program="C:\\Users\\u\\AppData\\Local\\Teams\\Teams.exe"),
    _rule("Spotify", program="C:\\Users\\u\\AppData\\Roaming\\Spotify\\Spotify.exe"),
])
# Any/any but only from the local subnet is not "open to everyone".
RULES_ANY_LOCAL_SUBNET = json.dumps([_rule("Home share", remote="LocalSubnet")])
# A clean Windows install already has a couple of hundred of these rules.
TYPICAL_WINDOWS_RULES = json.dumps(
    [_rule(f"Rule {i}", program=f"C:\\App{i}\\app.exe", port="80") for i in range(130)]
)
EXCESSIVE_RULES = json.dumps(
    [_rule(f"Rule {i}", program=f"C:\\App{i}\\app.exe", port="80") for i in range(300)]
)


def _fake_powershell_run(profiles_output, rules_output=None, profiles_fail=False, rules_fail=False):
    if rules_output is None:
        rules_output = HEALTHY_RULES

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = ""

        if not isinstance(cmd, list):
            return result

        if "Get-NetFirewallProfile" in cmd[-1]:
            if profiles_fail:
                result.returncode = 1
            else:
                result.stdout = profiles_output
        elif "Get-NetFirewallRule" in cmd[-1]:
            if rules_fail:
                result.returncode = 1
            else:
                result.stdout = rules_output
        return result

    return fake_run


def test_module_discovered():
    mod = _get_module()
    assert mod.name == "win_firewall_rules_audit"
    assert mod.category == "security"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_healthy_firewall_rules():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, HEALTHY_RULES)):
        result = mod.check(_make_profile())
    # Should only have INFO finding (summary)
    assert result.has_issues
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    assert len(info_findings) == 1
    warning_findings = [f for f in result.findings if f.severity == Severity.WARNING]
    critical_findings = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(warning_findings) == 0
    assert len(critical_findings) == 0


def test_dangerous_default_inbound_allow():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(DANGEROUS_INBOUND_ALLOW)):
        result = mod.check(_make_profile())
    assert result.has_issues
    critical_findings = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(critical_findings) == 1
    assert "letting all traffic in" in critical_findings[0].title


def test_allow_all_programs_rule():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, RULES_ALLOW_EVERYTHING)):
        result = mod.check(_make_profile())
    warning_findings = [f for f in result.findings if f.severity == Severity.WARNING]
    allow_all_warnings = [f for f in warning_findings if "lets any app" in f.title.lower()]
    assert [f.data["rule_name"] for f in allow_all_warnings] == ["Allow Everything"]


def test_allow_all_ports_rule():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, RULES_APP_ANY_PORT)):
        result = mod.check(_make_profile())
    # Installer-style "this app, any port" rules are listed, not alarmed
    assert not [f for f in result.findings if f.severity != Severity.INFO]
    f = next(f for f in result.findings if f.code.endswith("rule_allows_all_ports"))
    assert f.data["rule_names"] == ["Teams", "Spotify"]


def test_excessive_rules():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, EXCESSIVE_RULES)):
        result = mod.check(_make_profile())
    excessive = [f for f in result.findings if "a lot of open rules" in f.title.lower()]
    assert len(excessive) == 1
    assert excessive[0].severity == Severity.INFO


def test_few_restricted_rules_summary():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, FEW_RULES)):
        result = mod.check(_make_profile())
    # Should have at least one INFO summary finding
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    assert len(info_findings) >= 1
    assert "windows firewall rules" in info_findings[0].title.lower()


def test_fix_critical_issue():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(DANGEROUS_INBOUND_ALLOW)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # Should have actions for critical findings
    assert len(fix.actions) > 0
    critical_actions = [a for a in fix.actions if "dangerous" in a.title.lower()]
    assert len(critical_actions) >= 1


def test_fix_warning_allow_all_programs():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, RULES_ALLOW_EVERYTHING)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # Should have actions suggesting rule review
    review_actions = [a for a in fix.actions if "review" in a.title.lower()]
    assert len(review_actions) > 0


def test_fix_warning_allow_all_ports():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, RULES_APP_ANY_PORT)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    review_actions = [a for a in fix.actions if "review" in a.title.lower()]
    assert len(review_actions) > 0


def test_fix_is_informational():
    """Verify that fix actions are all RiskLevel.SAFE and don't modify the system."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(DANGEROUS_INBOUND_ALLOW, RULES_ALLOW_EVERYTHING)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # All actions should be SAFE and have success=True (they're informational)
    for action in fix.actions:
        assert action.risk_level == RiskLevel.SAFE
        assert action.success is True


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.win_firewall_rules_audit.") for c in declared)


def test_typical_windows_rule_count_is_not_flagged():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, TYPICAL_WINDOWS_RULES)):
        result = mod.check(_make_profile())
    assert not [f for f in result.findings if "a lot of open rules" in f.title.lower()]


def test_stock_windows_rules_with_any_program_are_not_flagged():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, STOCK_STYLE_RULES)):
        result = mod.check(_make_profile())
    assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_any_any_rule_limited_to_local_subnet_is_not_flagged():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, RULES_ANY_LOCAL_SUBNET)):
        result = mod.check(_make_profile())
    assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_default_allow_on_a_switched_off_profile_is_not_double_reported():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(ALLOW_BUT_FIREWALL_OFF)):
        result = mod.check(_make_profile())
    assert not [f for f in result.findings if f.severity == Severity.CRITICAL]


def test_queries_read_program_and_port_from_filters_and_cast_enums():
    mod = _get_module()
    seen = []

    def spy(cmd, **kw):
        seen.append(cmd[-1])
        return _fake_powershell_run(HEALTHY_PROFILES)(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        mod.check(_make_profile())
    rules_cmd = next(c for c in seen if "Get-NetFirewallRule" in c)
    assert "Get-NetFirewallApplicationFilter" in rules_cmd and "Get-NetFirewallPortFilter" in rules_cmd
    profile_cmd = next(c for c in seen if "Get-NetFirewallProfile" in c)
    assert "[string]$_.DefaultInboundAction" in profile_cmd


def test_failed_queries_are_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run("", profiles_fail=True, rules_fail=True)):
        result = mod.check(_make_profile())
    assert result.supported is False
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_PROFILES, rules_fail=True)):
        result = mod.check(_make_profile())
    cc = next(f for f in result.findings if f.code.endswith("couldnt_check"))
    assert "inbound firewall rules" in cc.description
