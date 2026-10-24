import re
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
    name = "energy_saver_check"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # `pmset -g custom` lists the settings for each power source. (`pmset -g` only
        # shows the one in use right now, which is usually AC when this runs.)
        custom_output = self._run_pmset(["pmset", "-g", "custom"])
        if not custom_output or not custom_output.strip():
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Couldn't read this Mac's power settings (pmset gave no answer), "
                    "so they weren't checked."
                ),
            )
        sections = _parse_pmset_custom(custom_output)

        batt_output = self._run_pmset(["pmset", "-g", "batt"])
        has_battery = "InternalBattery" in batt_output
        # What matters for battery drain is the Battery Power profile; on a desktop
        # there is only the power-adapter profile.
        active = sections.get("battery") if has_battery else (sections.get("ac") or sections.get("battery"))
        if not active:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Couldn't find this Mac's power profile in the pmset output, "
                    "so power settings weren't checked."
                ),
            )
        ac = sections.get("ac") or {}
        where = "when running on battery" if has_battery else "on this Mac"
        # On a laptop, "never" only matters for battery life when it is the battery profile.
        never_sev = Severity.WARNING if has_battery else Severity.INFO

        sched_output = self._run_pmset(["pmset", "-g", "sched"])
        scheduled_events = _parse_pmset_sched(sched_output)

        if active.get("display_sleep_minutes") == 0:
            findings.append(
                Finding(
                    title="Your screen is set to never turn off" + (" on battery" if has_battery else ""),
                    description=(
                        f"Your Mac keeps the screen on even when you are not using it {where}. "
                        + ("That uses a lot of battery power.\n\n" if has_battery else "\n\n")
                        + "What to do: Open System Settings > Lock Screen and set 'Turn "
                        "display off when inactive' to a few minutes."
                    ),
                    severity=never_sev,
                    category=self.category,
                    data={"check": "display_sleep_disabled", "setting": "displaysleep", "value": "0"},
                )
            )

        if active.get("computer_sleep_minutes") == 0:
            findings.append(
                Finding(
                    title="Your Mac is set to never sleep" + (" on battery" if has_battery else ""),
                    description=(
                        f"Your Mac stays fully awake even when you are not using it {where}. "
                        + ("This drains the battery faster.\n\n" if has_battery else "\n\n")
                        + "What to do: Open System Settings > Battery > Options (or Energy) "
                        "and allow your Mac to sleep when the display is off."
                    ),
                    severity=never_sev,
                    category=self.category,
                    data={"check": "computer_sleep_disabled", "setting": "sleep", "value": "0"},
                )
            )

        # Power Nap
        if has_battery and active.get("powernap") == 1:
            findings.append(
                Finding(
                    title="Power Nap is on while using battery",
                    description=(
                        "Power Nap lets your Mac do background tasks (like checking "
                        "email) while it is asleep. This is fine when plugged in, "
                        "but it uses battery when you are not.\n\n"
                        "What to do: Open System Settings > Battery > Options and "
                        "turn off 'Enable Power Nap' if you want to save battery life."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "power_nap_on_battery", "setting": "powernap", "value": "1", "is_battery": True},
                )
            )
        elif (ac if has_battery else active).get("powernap") == 1:
            findings.append(
                Finding(
                    title="Background tasks run while plugged in",
                    description=(
                        "Power Nap is enabled. While on AC power this is fine, "
                        "it allows background tasks during sleep."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "power_nap_enabled", "setting": "powernap", "value": "1", "is_battery": False},
                )
            )

        # Wake for network access (pmset calls it womp)
        if has_battery and active.get("wakeonlan") == 1:
            findings.append(
                Finding(
                    title="Wake for network access is on on battery",
                    description=(
                        "This setting lets your Mac wake up from sleep if it receives "
                        "a network signal. It can use extra battery.\n\n"
                        "What to do: Open System Settings > Battery > Options and "
                        "set 'Wake for network access' to Never if you want to save battery "
                        "life."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "wake_on_lan_battery", "setting": "womp", "value": "1", "is_battery": True},
                )
            )
        elif (ac if has_battery else active).get("wakeonlan") == 1:
            findings.append(
                Finding(
                    title="Mac wakes up for network activity",
                    description=(
                        "Wake for network access is enabled. This allows the Mac to wake "
                        "from sleep when receiving network traffic."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "wake_on_lan_enabled", "setting": "womp", "value": "1", "is_battery": False},
                )
            )

        if active.get("disablesleep") == 1 or ac.get("disablesleep") == 1:
            findings.append(
                Finding(
                    title="Mac stays awake when screen is off",
                    description=(
                        "The Mac is configured to prevent sleep when the display is off. "
                        "This is typically used for servers/kiosks and will increase energy consumption."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "prevent_sleep_display_off", "setting": "disablesleep", "value": "1"},
                )
            )

        hibernation_mode = active.get("hibernatemode")
        if hibernation_mode is not None:
            findings.append(
                Finding(
                    title=f"Sleep (hibernation) mode: {hibernation_mode}",
                    description=(
                        f"Hibernation mode is set to {hibernation_mode}. "
                        f"Mode 0: Sleep only. Mode 3: Sleep + hibernation (default). Mode 25: Hibernate only."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "hibernation_mode", "setting": "hibernatemode", "value": hibernation_mode},
                )
            )

        if scheduled_events:
            findings.append(
                Finding(
                    title=f"Scheduled wake/sleep times: {len(scheduled_events)}",
                    description=(
                        f"Found {len(scheduled_events)} scheduled wake or sleep events. "
                        f"These can prevent the Mac from sleeping or wake it unexpectedly. "
                        f"Events: {'; '.join(scheduled_events)}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "scheduled_events", "event_count": len(scheduled_events), "events": scheduled_events},
                )
            )

        if not any(f.severity == Severity.WARNING for f in findings):
            findings.append(
                Finding(
                    title="Power settings look normal",
                    description=(
                        "Nothing in your power settings stands out. Your Mac should "
                        "sleep and manage energy normally."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "config_normal"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "display_sleep_disabled":
                actions.append(
                    Action(
                        title="Enable display sleep",
                        description=(
                            "Display sleep is disabled. To enable it, go to "
                            "System Settings > Displays > Lock screen (or Sleep). "
                            "Set an appropriate timeout (e.g., 5-10 minutes). "
                            "Or via command line: sudo pmset -a displaysleep 10"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                    )
                )

            elif check == "computer_sleep_disabled":
                actions.append(
                    Action(
                        title="Enable computer sleep",
                        description=(
                            "Computer sleep is disabled. To enable it, go to "
                            "System Settings > Energy Saver (or Battery). "
                            "Set 'Turn display off after' to an appropriate timeout (e.g., 10-30 minutes). "
                            "Or via command line: sudo pmset -a sleep 15"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                    )
                )

            elif check == "disk_sleep_disabled":
                actions.append(
                    Action(
                        title="Enable disk sleep",
                        description=(
                            "Disk sleep is disabled. Enable it to save energy. "
                            "Or via command line: sudo pmset -a disksleep 10"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                    )
                )

            elif check == "power_nap_on_battery":
                actions.append(
                    Action(
                        title="Disable Power Nap on battery",
                        description=(
                            "Power Nap is unnecessarily draining your battery while on battery power. "
                            "Go to System Settings > Battery, then disable 'Power Nap' "
                            "in the Battery section. "
                            "Or via command line: sudo pmset -b powernap 0"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                    )
                )

            elif check == "power_nap_enabled":
                actions.append(
                    Action(
                        title="Power Nap is enabled",
                        description=(
                            "Power Nap is enabled on AC power. This is acceptable for desktop Macs "
                            "but may increase energy consumption slightly. You can disable it via "
                            "System Settings > Battery if desired, or: sudo pmset -a powernap 0"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "wake_on_lan_battery":
                actions.append(
                    Action(
                        title="Disable Wake for network access on battery",
                        description=(
                            "Wake for network access is unnecessarily draining your battery. "
                            "Go to System Settings > General > Sharing, and uncheck "
                            "'Wake for network access' when on battery power. "
                            "Or via command line: sudo pmset -b wakeonlan 0"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                    )
                )

            elif check == "wake_on_lan_enabled":
                actions.append(
                    Action(
                        title="Wake for network access is enabled",
                        description=(
                            "Wake for network access is enabled. This allows the Mac to wake from sleep "
                            "when receiving network traffic. Disable in System Settings > General > Sharing "
                            "if you don't need this feature, or: sudo pmset -a wakeonlan 0"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "prevent_sleep_display_off":
                actions.append(
                    Action(
                        title="Prevent sleep when display is off is enabled",
                        description=(
                            "This setting prevents sleep when the display is off. "
                            "This is typically for servers/kiosks. Disable if you want normal sleep behavior: "
                            "sudo pmset -a disablesleep 0"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "hibernation_mode":
                mode_val = finding.data.get("value")
                actions.append(
                    Action(
                        title=f"Hibernation mode is {mode_val}",
                        description=(
                            f"Current hibernation mode: {mode_val}. "
                            "Mode 0: Sleep (RAM powered). "
                            "Mode 3: Sleep + hibernation (both RAM and disk saved). "
                            "Mode 25: Hibernate only (safe but slower to wake). "
                            "For most users, mode 3 is optimal. Change with: "
                            "sudo pmset -a hibernatemode 3"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "scheduled_events":
                event_count = finding.data.get("event_count")
                actions.append(
                    Action(
                        title=f"Scheduled wake/sleep events found ({event_count})",
                        description=(
                            f"You have {event_count} scheduled wake/sleep events. "
                            "These can prevent the Mac from sleeping or wake it unexpectedly. "
                            "Remove them in System Settings > General > Date & Time > Scheduled Power On/Off "
                            "if you don't need them. Or view all via: pmset -g sched"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "config_normal":
                actions.append(
                    Action(
                        title="Power management is properly configured",
                        description=(
                            "Your power management settings look good. Your Mac should sleep "
                            "correctly and manage energy efficiently. You can check settings anytime "
                            "with: pmset -g"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_pmset(self, cmd: list[str]) -> str:
        """Run a pmset command; "" if it failed or didn't answer."""
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        return result.stdout if result.returncode == 0 else ""


def _parse_pmset_custom(output: str) -> dict:
    """Split `pmset -g custom` into {"battery": {...}, "ac": {...}} setting dicts."""
    sections: dict[str, list[str]] = {}
    current = None
    for line in output.split("\n"):
        head = line.strip()
        if head == "Battery Power:":
            current = "battery"
            sections[current] = []
        elif head == "AC Power:":
            current = "ac"
            sections[current] = []
        elif current and head:
            sections[current].append(line)
    return {name: _parse_pmset("\n".join(lines)) for name, lines in sections.items()}


def _parse_pmset(output: str) -> dict:
    """Parse pmset -g output and extract power settings."""
    settings = {}

    # Parse display sleep (displaysleep)
    display_match = re.search(r"^\s*displaysleep\s+(\d+)", output, re.MULTILINE)
    if display_match:
        settings["display_sleep_minutes"] = int(display_match.group(1))

    # Parse computer/system sleep (sleep)
    sleep_match = re.search(r"^\s*sleep\s+(\d+)", output, re.MULTILINE)
    if sleep_match:
        settings["computer_sleep_minutes"] = int(sleep_match.group(1))

    # Parse disk sleep (disksleep)
    disk_match = re.search(r"disksleep\s+(\d+)", output)
    if disk_match:
        settings["disk_sleep_minutes"] = int(disk_match.group(1))

    # Parse Power Nap (powernap)
    powernap_match = re.search(r"powernap\s+(\d+)", output)
    if powernap_match:
        settings["powernap"] = int(powernap_match.group(1))

    # Parse Wake on LAN (wakeonlan)
    wakeonlan_match = re.search(r"^\s*(?:womp|wakeonlan)\s+(\d+)", output, re.MULTILINE)
    if wakeonlan_match:
        settings["wakeonlan"] = int(wakeonlan_match.group(1))

    # Parse prevent sleep (disablesleep)
    disablesleep_match = re.search(r"disablesleep\s+(\d+)", output)
    if disablesleep_match:
        settings["disablesleep"] = int(disablesleep_match.group(1))

    # Parse hibernation mode
    hibernatemode_match = re.search(r"hibernatemode\s+(\d+)", output)
    if hibernatemode_match:
        settings["hibernatemode"] = int(hibernatemode_match.group(1))

    return settings


def _parse_pmset_sched(output: str) -> list:
    """Parse pmset -g sched output and extract scheduled events."""
    events = []

    # Parse lines like:
    # Scheduled power on/off events:
    # 01/01/2024 08:00:00 [System]
    if not output or "No scheduled" in output:
        return events

    lines = output.strip().split("\n")
    for line in lines:
        line = line.strip()
        # Skip header and empty lines
        if not line or "Scheduled" in line or "No scheduled" in line:
            continue
        # Match date/time patterns
        if re.match(r"\d{2}/\d{2}/\d{4}", line):
            events.append(line)

    return events
