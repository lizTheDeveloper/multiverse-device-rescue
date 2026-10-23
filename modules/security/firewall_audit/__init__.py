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
from rescue.macos_firewall import parse_global_state, parse_stealth_mode
from rescue.module_base import ModuleBase


class Module(ModuleBase):
    name = "firewall_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.MODERATE
    priority = 60
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.firewall_audit.global_state",
        "security.firewall_audit.stealth_mode",
        "security.firewall_audit.global_state_unknown",
        "security.firewall_audit.stealth_mode_unknown",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Each reading is True (on), False (off) or None (couldn't tell). An
        # unreadable answer is "couldn't check", never "off".
        global_state = parse_global_state(self._stdout(lambda: subprocess.run(
            ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
            capture_output=True, text=True, timeout=15)))
        if global_state is None:
            findings.append(
                Finding(
                    title="Couldn't check whether your Mac's firewall is on",
                    description=(
                        "Reclaim City couldn't read your Mac's firewall setting, so it "
                        "doesn't know whether the firewall is on or off. This is not a "
                        "sign that anything is wrong.\n\n"
                        "To see for yourself: open System Settings, click Network, then "
                        "look at Firewall."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.firewall_audit.global_state_unknown",
                    data={"check": "global_state_unknown"},
                )
            )
        elif global_state is False:
            findings.append(
                Finding(
                    title="Your Mac's firewall is turned off",
                    description=(
                        "Your Mac's built-in firewall is currently off. This means the "
                        "computer will accept unsolicited connection requests from other "
                        "devices on your network. Turning it on blocks unwanted "
                        "traffic.\n\n"
                        "What to do: Open System Settings > Network > Firewall and turn "
                        "it on."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.firewall_audit.global_state",
                    data={"check": "global_state"},
                )
            )

        # macOS 15+ says "Firewall stealth mode is off", which the old
        # "disabled" substring test never matched.
        stealth_state = parse_stealth_mode(self._stdout(lambda: subprocess.run(
            ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"],
            capture_output=True, text=True, timeout=15)))
        if stealth_state is None:
            findings.append(
                Finding(
                    title="Couldn't check your firewall's stealth mode",
                    description=(
                        "Reclaim City couldn't read whether your Mac's firewall "
                        "'stealth mode' is on. This is not a sign that anything is wrong."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.firewall_audit.stealth_mode_unknown",
                    data={"check": "stealth_mode_unknown"},
                )
            )
        elif stealth_state is False:
            findings.append(
                Finding(
                    title="Your Mac responds to network pings",
                    description=(
                        "Your Mac's 'stealth mode' is off. This means if other devices "
                        "on your network send a basic 'ping' request, your Mac replies, "
                        "letting them know it is online. It simply makes your Mac easier "
                        "to find on a local network. This is how macOS is set up out of the "
                        "box.\n\n"
                        "What to do: Open System Settings > Network > Firewall, click "
                        "Options, and turn on 'Enable stealth mode'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.firewall_audit.stealth_mode",
                    data={"check": "stealth_mode"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "global_state":
                flag, label = "--setglobalstate", "Enable firewall"
            elif check == "stealth_mode":
                flag, label = "--setstealthmode", "Enable stealth mode"
            else:
                continue
            try:
                if flag == "--setglobalstate":
                    result = subprocess.run(
                        ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setglobalstate", "on"],
                        capture_output=True,
                        text=True,
                    )
                else:
                    result = subprocess.run(
                        ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setstealthmode", "on"],
                        capture_output=True,
                        text=True,
                    )
                success = result.returncode == 0
                error = None if success else (
                    result.stderr.strip()
                    or "socketfilterfw command failed (may require sudo)"
                )
            except OSError as e:
                success = False
                error = str(e)
            actions.append(
                Action(
                    title=label,
                    description=f"Ran `socketfilterfw {flag} on`.",
                    risk_level=RiskLevel.MODERATE,
                    kind=ActionKind.MUTATION,
                    executed=True,
                    success=success,
                    error=error,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    # Commands are written out in full so docs/commands.md lists them.
    @staticmethod
    def _stdout(call) -> str | None:
        """stdout of ``call()`` (a subprocess.run), or None if it couldn't run."""
        try:
            result = call()
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        return result.stdout
