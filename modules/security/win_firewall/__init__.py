import subprocess

from rescue.models import (
    Action,
    ActionKind,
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

# Maps the profile name reported by `netsh advfirewall show allprofiles`
# to the keyword netsh expects when targeting that profile with `set`.
PROFILE_KEYWORDS = {
    "Domain Profile": "domainprofile",
    "Private Profile": "privateprofile",
    "Public Profile": "publicprofile",
}


class Module(ModuleBase):
    name = "win_firewall"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.MODERATE
    priority = 60
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.win_firewall.public_profile_disabled",
        "security.win_firewall.private_domain_profile_disabled",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        output = self._run_netsh_show()
        states = _parse_advfirewall_output(output)
        if not states:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "The Windows Firewall settings could not be read (netsh failed, or "
                    "Windows is not set to English), so the firewall was not checked."
                ),
            )
        other_firewalls = None
        if any(state == "OFF" for state in states.values()):
            other_firewalls = self._active_third_party_firewalls()
        for profile_name, state in states.items():
            if state == "OFF" and other_firewalls:
                findings.append(
                    Finding(
                        title=f"Windows Firewall is off for the {profile_name} (another firewall is active)",
                        description=(
                            f"Windows' own firewall is off for the {profile_name} network, but "
                            f"{', '.join(other_firewalls)} is registered as an active firewall. "
                            "That is normal when you use another security suite. This check "
                            "does not look at how well that firewall is set up."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code=(
                            "security.win_firewall.public_profile_disabled"
                            if profile_name == "Public Profile"
                            else "security.win_firewall.private_domain_profile_disabled"
                        ),
                        data={"profile_name": profile_name, "other_firewalls": other_firewalls, "check": "other_firewall"},
                    )
                )
            elif state == "OFF":
                is_public = profile_name == "Public Profile"
                severity = Severity.CRITICAL if is_public else Severity.WARNING
                if is_public:
                    code = "security.win_firewall.public_profile_disabled"
                else:
                    code = "security.win_firewall.private_domain_profile_disabled"
                findings.append(
                    Finding(
                        title=f"Your {profile_name} firewall is off",
                        description=(
                            f"Your computer's firewall is turned off for the {profile_name} "
                            "network. This means other computers on that network can "
                            "try to connect to your device without your permission.\n\n"
                            "What to do: Open Windows Settings, go to Privacy & security "
                            "> Windows Security, and select Firewall & network protection. "
                            f"Find the {profile_name} section and turn the firewall back "
                            "on."
                        ),
                        severity=severity,
                        category=self.category,
                        code=code,
                        data={"profile_name": profile_name},
                    )
                )
        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if finding.data.get("check") == "other_firewall":
                continue  # another firewall is doing the job; do not switch Windows' on
            profile_name = finding.data.get("profile_name", "")
            keyword = PROFILE_KEYWORDS.get(profile_name)
            if keyword is None:
                continue
            try:
                result = subprocess.run(
                    ["netsh", "advfirewall", "set", keyword, "state", "on"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    stdin=subprocess.DEVNULL,
                )
                success = result.returncode == 0
                error = None if success else (
                    result.stderr.strip()
                    or "netsh command failed (may require Administrator privileges)"
                )
            except (OSError, subprocess.SubprocessError) as e:
                success = False
                error = str(e)
            actions.append(
                Action(
                title=f"Enable {profile_name} firewall",
                description=f"Ran `netsh advfirewall set {keyword} state on`.",
                risk_level=RiskLevel.MODERATE,
                kind=ActionKind.MUTATION,
                executed=True,
                success=success,
                    error=error,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    def _run_netsh_show(self) -> str:
        try:
            result = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles"],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            return result.stdout if result.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _active_third_party_firewalls(self) -> list[str]:
        """Names of non-Microsoft firewall products Security Center reports as on ([] if none/unknown).

        productState bits 12-15 hold the state (1 = on).
        """
        import json

        try:
            result = subprocess.run(
                [
                    "powershell", "-NoProfile", "-Command",
                    "ConvertTo-Json -Compress -InputObject @(Get-CimInstance -Namespace root/SecurityCenter2 "
                    "-ClassName FirewallProduct -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ "
                    "name = [string]$_.displayName; on = ((([int]$_.productState -shr 12) -band 0xF) -eq 1) } })",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return []
            data = json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, ValueError, TypeError):
            return []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []
        return [
            str(i["name"]) for i in data
            if isinstance(i, dict) and i.get("on") is True
            and i.get("name") and "windows" not in str(i["name"]).lower()
        ]


def _parse_advfirewall_output(output: str) -> dict[str, str]:
    """Parse `netsh advfirewall show allprofiles` output.

    Example::

        Domain Profile Settings:
        ----------------------------------------------------------------------
        State                                 ON
        Firewall Policy                       BlockInbound,AllowOutbound

        Private Profile Settings:
        ----------------------------------------------------------------------
        State                                 ON

        Public Profile Settings:
        ----------------------------------------------------------------------
        State                                 OFF
    """
    states: dict[str, str] = {}
    current_profile = None
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.endswith("Profile Settings:"):
            current_profile = stripped[: -len(" Settings:")]
        elif stripped.startswith("State") and current_profile:
            parts = stripped.split()
            if len(parts) >= 2:
                states[current_profile] = parts[-1].upper()
            current_profile = None
    return states
