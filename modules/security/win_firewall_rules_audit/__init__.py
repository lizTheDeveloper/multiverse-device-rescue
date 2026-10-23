import subprocess

from rescue.models import (
    Action,
    CheckResult,
    Finding,
    FixResult,
    Mode,
    Platform,
    RiskLevel,
    Severity,
    SystemProfile,
)
from rescue.module_base import ModuleBase


class Module(ModuleBase):
    name = "win_firewall_rules_audit"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.win_firewall_rules_audit.default_inbound_allow",
        "security.win_firewall_rules_audit.rule_allows_all_programs",
        "security.win_firewall_rules_audit.rule_allows_all_ports",
        "security.win_firewall_rules_audit.excessive_rules",
        "security.win_firewall_rules_audit.summary",
        "security.win_firewall_rules_audit.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked = []

        # Get firewall profile status
        profile_output = self._run_powershell_profile_status()
        profiles = _parse_profile_status(profile_output)
        if not profiles:
            not_checked.append("the firewall's default inbound setting")

        # Check for dangerous default inbound action (only matters while the profile is on;
        # a switched-off firewall is reported by the firewall check)
        for profile_name, settings in profiles.items():
            if str(settings.get("Enabled")).lower() != "false" and str(
                settings.get("DefaultInboundAction")
            ).lower() == "allow":
                findings.append(
                    Finding(
                        title=f"Your firewall is letting all traffic in ({profile_name})",
                        description=(
                            f"Your firewall setting for '{profile_name}' is set to 'Allow' "
                            "by default. "
                            "This means your computer accepts connections from anywhere "
                            "on the internet unless a specific rule says 'no.' "
                            "This is very unsafe because it leaves your computer open "
                            "to strangers and bad software.\n\n"
                            "What to do: Open Windows Defender Firewall with Advanced Security "
                            "(search for 'wf.msc' in Start). "
                            f"Click on 'Firewall Properties' on the left. Select the '{profile_name}' "
                            "tab. "
                            "Change 'Inbound connections' to 'Block (default)' and click OK."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.win_firewall_rules_audit.default_inbound_allow",
                        data={
                            "profile_name": profile_name,
                            "setting_type": "default_inbound_action",
                        },
                    )
                )

        # Get inbound allow rules (with the program / port / address filters that
        # Windows keeps separately from the rule itself)
        rules_output = self._run_powershell_inbound_rules()
        rules = _parse_inbound_rules(rules_output)
        if rules is None:
            not_checked.append("the list of inbound firewall rules")
            rules = []
        if len(not_checked) == 2:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows did not return the firewall settings or rules, so "
                    "nothing was checked. That is not the same as a clean result."
                ),
            )

        allow_all_program_rules = []
        allow_all_port_rules = []
        total_enabled_rules = len(rules)

        for rule in rules:
            rule_name = rule.get("DisplayName", "Unknown")
            program_any = str(rule.get("Program", "")).strip().lower() in ("any", "")
            service_any = str(rule.get("Service", "")).strip().lower() in ("any", "")
            port_any = str(rule.get("LocalPort", "")).strip().lower() == "any"
            remote_any = str(rule.get("RemoteAddress", "")).strip().lower() in ("any", "")

            if port_any and program_any and service_any and remote_any:
                # Open to every program, every port and every address
                allow_all_program_rules.append(rule_name)
                findings.append(
                    Finding(
                        title=f"A firewall rule lets any app receive data: {rule_name}",
                        description=(
                            f"A rule named '{rule_name}' allows incoming connections "
                            "for any program, on any port, from any address. "
                            "Normally, rules are tied to a specific app or port. This one is "
                            "open to everything, so it largely cancels out the firewall.\n\n"
                            "What to do: Open Windows Defender Firewall with Advanced Security "
                            "(search for 'wf.msc' in Start). "
                            f"Find the rule '{rule_name}' in the 'Inbound Rules' list. "
                            "Right-click it and choose 'Edit Rule...' to restrict it "
                            "to a specific app, or disable it if you don't recognize "
                            "it."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_firewall_rules_audit.rule_allows_all_programs",
                        data={
                            "rule_name": rule_name,
                            "issue_type": "allow_all_programs",
                            "profile": rule.get("Profile", "Unknown"),
                        },
                    )
                )
            elif port_any and not program_any:
                # Many installers add "this program, any port" rules; list, don't alarm
                allow_all_port_rules.append(rule_name)

        if allow_all_port_rules:
            shown = ", ".join(allow_all_port_rules[:8]) + (
                "..." if len(allow_all_port_rules) > 8 else ""
            )
            findings.append(
                Finding(
                    title=(
                        f"{len(allow_all_port_rules)} firewall rule(s) accept connections "
                        "on every port for one app"
                    ),
                    description=(
                        f"{len(allow_all_port_rules)} rule(s) let one specific app receive "
                        "connections on any port. Many programs (chat, games, media "
                        f"apps) add such rules when they are installed. Rules: {shown}.\n\n"
                        "What to do: If you see an app you no longer use, open Windows "
                        "Defender Firewall with Advanced Security (wf.msc), find the rule "
                        "under 'Inbound Rules', and disable it."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_firewall_rules_audit.rule_allows_all_ports",
                    data={
                        "issue_type": "allow_all_ports",
                        "rule_names": allow_all_port_rules,
                    },
                )
            )

        # A clean Windows install already has well over a hundred of these
        if total_enabled_rules > 250:
            findings.append(
                Finding(
                    title=f"Your firewall has a lot of open rules ({total_enabled_rules})",
                    description=(
                        f"Your Windows Firewall has {total_enabled_rules} enabled rules that "
                        "allow incoming connections. A fresh Windows install has a few "
                        "hundred, so this is only worth a look if it keeps growing. "
                        "It makes it harder to know which rules are still needed.\n\n"
                        "What to do: Open Windows Defender Firewall with Advanced Security (search "
                        "for 'wf.msc' in Start). "
                        "Look at the 'Inbound Rules' list. If you see rules for apps you "
                        "no longer use, you can right-click them and choose 'Disable Rule'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_firewall_rules_audit.excessive_rules",
                    data={
                        "rule_count": total_enabled_rules,
                        "issue_type": "excessive_rules",
                    },
                )
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Some firewall settings couldn't be checked",
                    description=(
                        "These were not checked, so they are not cleared: "
                        + "; ".join(not_checked) + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_firewall_rules_audit.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        # Add informational finding with summary
        profile_summary = _format_profile_summary(profiles)
        rule_summary = (
            f"Enabled inbound allow rules: {total_enabled_rules}. "
            f"Rules open to every program, port and address: {len(allow_all_program_rules)}. "
            f"Program rules open on every port: {len(allow_all_port_rules)}."
        ) if "the list of inbound firewall rules" not in not_checked else (
            "The list of inbound rules could not be read."
        )
        findings.append(
            Finding(
                title="Your Windows firewall rules",
                description=f"{profile_summary}\n\n{rule_summary}",
                severity=Severity.INFO,
                category=self.category,
                code="security.win_firewall_rules_audit.summary",
                data={
                    "firewall_profiles": profiles,
                    "total_rules": total_enabled_rules,
                    "allow_all_program_count": len(allow_all_program_rules),
                    "allow_all_port_count": len(allow_all_port_rules),
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if finding.severity == Severity.CRITICAL:
                actions.append(
                    Action(
                        title=f"Review dangerous firewall setting: {finding.title}",
                        description=(
                            "Open Windows Defender Firewall with Advanced Security (wf.msc) and review "
                            "the firewall profile settings. Change DefaultInboundAction to Block "
                            "to prevent unsolicited inbound connections."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        data={"finding_data": finding.data},
                    )
                )
            elif finding.severity in (Severity.WARNING, Severity.INFO):
                issue_type = finding.data.get("issue_type")
                if issue_type == "allow_all_programs":
                    actions.append(
                        Action(
                            title=f"Review and restrict rule: {finding.data.get('rule_name')}",
                            description=(
                                "Open Windows Defender Firewall with Advanced Security (wf.msc). "
                                "Edit this rule to restrict it to specific programs or remove it "
                                "if no longer needed."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                            data={"rule_name": finding.data.get("rule_name")},
                        )
                    )
                elif issue_type == "allow_all_ports":
                    actions.append(
                        Action(
                            title="Review rules that accept every port for one app",
                            description=(
                                "Open Windows Defender Firewall with Advanced Security (wf.msc). "
                                "Edit this rule to restrict it to specific ports or remove it "
                                "if no longer needed."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                            data={"rule_names": finding.data.get("rule_names")},
                        )
                    )
                elif issue_type == "excessive_rules":
                    actions.append(
                        Action(
                            title="Review and consolidate excessive inbound allow rules",
                            description=(
                                f"Found {finding.data.get('rule_count')} enabled inbound allow rules. "
                                "Open Windows Defender Firewall with Advanced Security (wf.msc) and review "
                                "all rules. Consolidate or remove rules that are no longer needed. "
                                "Keep only rules that are actively in use."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                            data={"rule_count": finding.data.get("rule_count")},
                        )
                    )

        return FixResult(module_name=self.name, actions=actions)

    def _run_ps(self, command: str) -> str:
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=180,
                stdin=subprocess.DEVNULL,
            )
            return result.stdout if result.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _run_powershell_profile_status(self) -> str:
        """Get firewall profile status via PowerShell.

        Enum-valued properties are cast to strings: Windows PowerShell 5.1
        writes them to JSON as numbers (DefaultInboundAction 2 = Block).
        """
        return self._run_ps(
            "Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ "
            "Name = [string]$_.Name; Enabled = [string]$_.Enabled; "
            "DefaultInboundAction = [string]$_.DefaultInboundAction; "
            "DefaultOutboundAction = [string]$_.DefaultOutboundAction } } | ConvertTo-Json -Compress"
        )

    def _run_powershell_inbound_rules(self) -> str:
        """Enabled inbound allow rules, joined with their program, service, port and address filters.

        Windows stores those in separate filter objects whose InstanceID is the
        rule's Name, so they cannot come from Select-Object on the rule.
        """
        return self._run_ps(
            "$ErrorActionPreference = 'Stop'; "
            "$rules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True); "
            "$app = @{}; foreach ($f in Get-NetFirewallApplicationFilter -All) { $app[$f.InstanceID] = [string]$f.Program }; "
            "$svc = @{}; foreach ($f in Get-NetFirewallServiceFilter -All) { $svc[$f.InstanceID] = [string]$f.Service }; "
            "$port = @{}; foreach ($f in Get-NetFirewallPortFilter -All) { $port[$f.InstanceID] = (@($f.LocalPort) -join ',') }; "
            "$addr = @{}; foreach ($f in Get-NetFirewallAddressFilter -All) { $addr[$f.InstanceID] = (@($f.RemoteAddress) -join ',') }; "
            "ConvertTo-Json -Compress -InputObject @($rules | ForEach-Object { [pscustomobject]@{ "
            "DisplayName = [string]$_.DisplayName; Profile = [string]$_.Profile; "
            "Program = $app[$_.Name]; Service = $svc[$_.Name]; "
            "LocalPort = $port[$_.Name]; RemoteAddress = $addr[$_.Name] } })"
        )


def _parse_profile_status(json_output: str) -> dict[str, dict[str, str]]:
    """Parse the JSON the profile query prints (one object per profile, values as strings)."""
    import json

    profiles = {}
    if not json_output.strip():
        return profiles

    try:
        data = json.loads(json_output)
        if isinstance(data, dict):
            data = [data]
        elif not isinstance(data, list):
            return profiles

        for profile in data:
            if not isinstance(profile, dict):
                continue
            name = profile.get("Name", "Unknown")
            profiles[name] = {
                "Enabled": profile.get("Enabled", "Unknown"),
                "DefaultInboundAction": profile.get("DefaultInboundAction", "Unknown"),
                "DefaultOutboundAction": profile.get("DefaultOutboundAction", "Unknown"),
            }
    except (json.JSONDecodeError, ValueError):
        pass

    return profiles


def _parse_inbound_rules(json_output: str):
    """Parse the JSON the rules query prints. None if it could not be read at all.

    An empty list is a valid answer ("[]": no enabled inbound allow rules).
    """
    import json

    if not json_output.strip():
        return None

    try:
        data = json.loads(json_output)
    except (json.JSONDecodeError, ValueError):
        return None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return None

    rules = []
    for rule in data:
        if not isinstance(rule, dict):
            continue
        rules.append(
            {
                "DisplayName": rule.get("DisplayName") or "Unknown",
                "Profile": rule.get("Profile") or "Unknown",
                "Program": rule.get("Program") or "",
                "Service": rule.get("Service") or "",
                "LocalPort": rule.get("LocalPort") or "",
                "RemoteAddress": rule.get("RemoteAddress") or "",
            }
        )
    return rules


def _format_profile_summary(profiles: dict[str, dict[str, str]]) -> str:
    """Format firewall profile status for display."""
    if not profiles:
        return "Firewall profile settings could not be read."

    lines = ["Firewall Profile Status:"]
    for name, settings in profiles.items():
        enabled = str(settings.get("Enabled", "")).lower()
        status = {"true": "Enabled", "false": "Disabled"}.get(enabled, "State not reported")
        inbound = settings.get("DefaultInboundAction", "not reported")
        outbound = settings.get("DefaultOutboundAction", "not reported")
        lines.append(
            f"  {name}: {status} | Default inbound: {inbound} | Default outbound: {outbound}"
        )

    return "\n".join(lines)
