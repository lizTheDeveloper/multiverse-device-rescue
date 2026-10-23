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
    name = "energy_settings"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "2s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        profiles = self._get_power_profiles()

        if not profiles:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "This Mac's power settings couldn't be read (pmset failed or "
                    "printed nothing we understand), so they were not checked."
                ),
            )

        battery = profiles.get("Battery Power")
        ac = profiles.get("AC Power")

        # Only a Mac with a battery has a "Battery Power" profile. Never sleeping
        # on the battery is a real drain; on the power adapter it is normal.
        if battery is not None and battery.get("sleep") == 0:
            findings.append(
                Finding(
                    title="Your Mac is set to never sleep on battery",
                    description=(
                        "When your Mac runs on its battery, its settings tell it to "
                        "stay awake instead of going to sleep when idle. That drains "
                        "the battery faster. (Closing the lid still puts it to sleep.) "
                        "It is likely just a setting that was changed at some point.\n\n"
                        "What to do: Open System Settings > Battery > Options and "
                        "check the sleep settings for when it is on battery."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "setting": "sleep",
                        "value": 0,
                        "issue": "battery_drain",
                    },
                )
            )

        # Report current power settings as INFO
        settings_summary = self._format_settings_summary(battery, ac)
        findings.append(
            Finding(
                title="Current power management settings",
                description=settings_summary,
                severity=Severity.INFO,
                category=self.category,
                data={name: values for name, values in profiles.items()},
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            if finding.data.get("issue") == "battery_drain":
                if finding.data.get("setting") == "sleep":
                    actions.append(
                        Action(
                            title="Enable sleep to prevent battery drain",
                            description=(
                                "The Mac is set to never sleep on battery, which drains it. "
                                "Recommended settings for laptop on battery:\n"
                                "  sudo pmset -b sleep 10          # Sleep after 10 minutes\n"
                                "  sudo pmset -b displaysleep 5    # Display sleep after 5 minutes\n"
                                "  sudo pmset -b disksleep 10      # Disk sleep after 10 minutes\n"
                                "For AC power, use longer intervals: -c instead of -b"
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
            else:
                # INFO findings - just report status
                actions.append(
                    Action(
                        title="Power management status report",
                        description=finding.description,
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        data=finding.data,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_power_profiles(self) -> dict:
        """Parse `pmset -g custom` into {"Battery Power": {key: int}, "AC Power": {...}}.

        Real output has sections headed "Battery Power:" / "AC Power:" followed by
        indented "key   value" lines (only integer values are kept).
        """
        try:
            result = subprocess.run(
                ["pmset", "-g", "custom"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
        except (subprocess.SubprocessError, OSError):
            return {}
        if result.returncode != 0:
            return {}

        profiles: dict = {}
        current = None
        for line in result.stdout.split("\n"):
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.endswith(":") and not line.startswith(" "):
                current = stripped[:-1]
                if current in ("Battery Power", "AC Power", "UPS Power"):
                    profiles[current] = {}
                else:
                    current = None
                continue
            if current is None:
                continue
            parts = stripped.split()
            if len(parts) >= 2:
                try:
                    profiles[current][parts[0]] = int(parts[1])
                except ValueError:
                    pass  # not a number (e.g. hibernatefile path)
        return {k: v for k, v in profiles.items() if v}

    def _format_settings_summary(self, battery, ac) -> str:
        """Plain-language summary of the sleep settings for each power source."""
        def minutes(v):
            if v is None:
                return "not reported"
            return "never" if v == 0 else f"after {v} min"

        def block(label, d):
            return (
                f"{label}: computer sleeps: {minutes(d.get('sleep'))}, "
                f"display turns off: {minutes(d.get('displaysleep'))}, "
                f"disk sleeps: {minutes(d.get('disksleep'))}; "
                f"Power Nap {'on' if d.get('powernap') == 1 else 'off' if d.get('powernap') == 0 else 'not reported'}; "
                f"Wake for network access {'on' if d.get('womp') == 1 else 'off' if d.get('womp') == 0 else 'not reported'}; "
                f"hibernation mode {d.get('hibernatemode', 'not reported')}"
            )

        lines = []
        if battery is not None:
            lines.append(block("On battery", battery))
        if ac is not None:
            lines.append(block("On the power adapter", ac))
        return "\n".join(lines)
