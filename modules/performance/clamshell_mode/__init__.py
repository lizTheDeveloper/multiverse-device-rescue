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
    name = "clamshell_mode"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "3s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get power settings
        power_settings = self._get_power_settings()

        # Check for external display
        external_display_connected = self._has_external_display()

        if not power_settings:
            return CheckResult(
                module_name=self.name,
                findings=findings,
                supported=False,
                unsupported_reason="macOS did not return its power settings (pmset), so nothing was checked.",
            )

        if power_settings:
            # A setting pmset does not list is "not reported", never "disabled".
            powernap = power_settings.get("powernap")
            proximitywake = power_settings.get("proximitywake")
            tcpkeepalive = power_settings.get("tcpkeepalive")
            womp = power_settings.get("womp")

            # WARNING: Power Nap enabled with external display (battery drain in clamshell)
            if powernap == 1 and external_display_connected:
                findings.append(
                    Finding(
                        title="Power Nap is on while an external display is connected",
                        description=(
                            "Power Nap lets your Mac do background tasks (like checking "
                            "email) even when it looks asleep. An external display is "
                            "connected and Power Nap is on. If you close the lid and run "
                            "on battery, this can drain the battery faster than expected. "
                            "It is a default setting, not a fault.\n\n"
                            "What to do: Open System Settings > Battery > Options and "
                            "turn off Power Nap. Alternatively, if you prefer to keep "
                            "it on for plugged-in use, you can disable it specifically "
                            "for battery power in Terminal: sudo pmset -b powernap 0"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "setting": "powernap",
                            "value": powernap,
                            "issue": "powernap_with_external_display",
                            "external_display": True,
                        },
                    )
                )

            # WARNING: Proximity wake enabled (unexpected wakes)
            if proximitywake == 1:
                findings.append(
                    Finding(
                        title="Your Mac wakes up when your iPhone is nearby",
                        description=(
                            "A setting called 'Proximity Wake' is turned on. This means "
                            "your Mac will wake up from sleep whenever your iPhone or "
                            "Apple Watch gets close. If you are not using these devices, "
                            "your Mac might wake up unexpectedly, which uses battery and "
                            "can be confusing.\n\n"
                            "What to do: There's no switch for this in System Settings. If it "
                            "bothers you, run this in Terminal: sudo pmset -a proximitywake 0"
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "setting": "proximitywake",
                            "value": proximitywake,
                            "issue": "unexpected_wakes",
                        },
                    )
                )

            # INFO: Report clamshell-relevant power settings
            settings_summary = self._format_settings_summary(
                powernap, womp, proximitywake, tcpkeepalive, external_display_connected
            )
            findings.append(
                Finding(
                    title="Clamshell mode power settings",
                    description=settings_summary,
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "powernap": powernap,
                        "womp": womp,
                        "proximitywake": proximitywake,
                        "tcpkeepalive": tcpkeepalive,
                        "external_display": external_display_connected,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            if finding.data.get("issue") == "powernap_with_external_display":
                actions.append(
                    Action(
                        title="Disable Power Nap to prevent clamshell battery drain",
                        description=(
                            "Power Nap can wake your Mac periodically to check email and other updates, "
                            "which is problematic when using an external display in clamshell mode. "
                            "Recommended: sudo pmset -b powernap 0"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.data.get("issue") == "unexpected_wakes":
                actions.append(
                    Action(
                        title="Disable Proximity Wake",
                        description=(
                            "Proximity wake causes your Mac to wake when your iPhone is nearby. "
                            "To disable: sudo pmset -a proximitywake 0"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            else:
                # INFO findings
                actions.append(
                    Action(
                        title="Clamshell mode power settings report",
                        description=finding.description,
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        data=finding.data,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_power_settings(self) -> dict:
        """Parse pmset -g output to extract power settings relevant to clamshell mode."""
        try:
            result = subprocess.run(
                ["pmset", "-g"],
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            return {}

        if result.returncode != 0:
            return {}

        settings = {}
        for line in result.stdout.split("\n"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            # Parse key-value pairs
            # Format: "key                value" or "key                value (additional info)"
            parts = line.split()
            if len(parts) >= 2:
                key = parts[0]
                try:
                    # Try to parse value as integer
                    value = int(parts[1])
                    settings[key] = value
                except ValueError:
                    # Not an integer, skip
                    pass

        return settings

    def _has_external_display(self) -> bool | None:
        """True/False from `system_profiler SPDisplaysDataType`; None if it could not be read.

        Real output nests each screen under a "Displays:" heading:

              Displays:
                Color LCD:
                  Display Type: Built-in Liquid Retina XDR Display
                  Connection Type: Internal
                LG ULTRAGEAR:
                  Resolution: 2560 x 1440 ...
                  Online: Yes

        A screen is external when it is not internal / built-in and not offline.
        """
        try:
            result = subprocess.run(
                ["system_profiler", "SPDisplaysDataType"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.SubprocessError, FileNotFoundError, OSError):
            return None

        if result.returncode != 0 or not isinstance(result.stdout, str) or not result.stdout.strip():
            return None

        lines = result.stdout.split("\n")
        blocks: list[list[str]] = []
        heading_indent = None
        entry_indent = None
        for line in lines:
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip(" "))
            text = line.strip()
            if text == "Displays:":
                heading_indent = indent
                entry_indent = None
                continue
            if heading_indent is None:
                continue
            if indent <= heading_indent:
                heading_indent = None  # left the Displays section (next GPU)
                continue
            if entry_indent is None:
                entry_indent = indent
            if indent == entry_indent and text.endswith(":"):
                blocks.append([text])
            elif blocks:
                blocks[-1].append(text)

        for block in blocks:
            joined = "\n".join(block).lower()
            internal = "connection type: internal" in joined or "built-in" in joined
            offline = "online: no" in joined
            if not internal and not offline:
                return True
        return False

    @staticmethod
    def _state(value) -> str:
        if value is None:
            return "not reported by this Mac"
        return "enabled" if value == 1 else "disabled"

    def _format_settings_summary(
        self,
        powernap: int,
        womp: int,
        proximitywake: int,
        tcpkeepalive: int,
        external_display: bool | None,
    ) -> str:
        """Format a summary of clamshell-relevant power settings."""
        lines = [
            "External display connected: "
            + ("could not be read" if external_display is None else "yes" if external_display else "no"),
            f"Power Nap: {self._state(powernap)}",
            f"Wake-on-LAN (womp): {self._state(womp)}",
            f"Proximity wake: {self._state(proximitywake)}",
            f"TCP keep-alive: {self._state(tcpkeepalive)}",
        ]
        return "\n".join(lines)
