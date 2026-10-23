import re
import subprocess
from datetime import datetime, timezone
from typing import Optional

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
    name = "win_safe_mode_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_safe_mode_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        not_checked = []

        # Is Windows running in Safe Mode right now? (SAFEBOOT_OPTION is only set then)
        current_safeboot = self._check_current_safeboot()
        if current_safeboot is None:
            not_checked.append("whether Windows is running in Safe Mode right now")
        if current_safeboot:
            findings.append(
                Finding(
                    title=(
                        f"Your computer is currently running in Safe Mode ({current_safeboot})"
                    ),
                    description=(
                        f"Windows is currently in Safe Mode ({current_safeboot}). This "
                        "is a special startup mode that loads fewer drivers and services "
                        "to help fix problems. It just means your computer is running "
                        "with limited features right now.\n\n"
                        "What to do: Restart your computer normally. If it boots into "
                        "Safe Mode again, you may need to change the boot settings (see "
                        "the next finding)."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "current_safeboot", "mode": current_safeboot},
                )
            )

        # Is Safe Mode switched on in the boot settings (so every start uses it)?
        safeboot_default = self._check_safeboot_default()
        if safeboot_default is None:
            not_checked.append(
                "whether the boot settings force Safe Mode (reading them needs administrator rights)"
            )
        if safeboot_default:
            findings.append(
                Finding(
                    title="Your computer is set to always start in Safe Mode",
                    description=(
                        "Your computer's boot settings are configured to start in Safe Mode every time "
                        "you turn it on. This often happens if you entered Safe Mode to "
                        "fix a problem and forgot to switch it back.\n\n"
                        "What to do: Open the Start menu, type 'msconfig', and press Enter. "
                        "In the window that opens, go to the 'Boot' tab, uncheck 'Safe "
                        "boot', click Apply, then OK. Restart your computer."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "safeboot_default"},
                )
            )

        # Check system uptime
        uptime_info = self._get_uptime()
        if uptime_info:
            days = uptime_info.get("days", 0)
            uptime_str = uptime_info.get("uptime_str", "unknown")

            if days > 30:
                findings.append(
                    Finding(
                        title=f"Your computer hasn't restarted in a while ({uptime_str})",
                        description=(
                            f"Windows reports it has been running for {uptime_str} since its "
                            "last full start. Windows often needs a restart to install important "
                            "security updates. Note that 'Shut down' does not count when "
                            "Fast Startup is on; only 'Restart' does.\n\n"
                            "What to do: Choose Restart (not Shut down) when it is convenient "
                            "to ensure recent updates are installed."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"check": "high_uptime", "days": days, "uptime_str": uptime_str},
                    )
                )

        uptime_str = uptime_info.get("uptime_str") if uptime_info else None
        if uptime_info is None:
            not_checked.append("how long the computer has been running")

        if not_checked:
            findings.append(
                Finding(
                    title="Some boot checks couldn't be run",
                    description=(
                        "These were not checked, so they are not cleared: "
                        + "; ".join(not_checked) + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_safe_mode_check.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )
            if len(not_checked) >= 3:
                return CheckResult(
                    module_name=self.name,
                    supported=False,
                    unsupported_reason=(
                        "Safe Mode state, boot settings and uptime could not be "
                        "read. Nothing was checked."
                    ),
                )

        issues = [f for f in findings if f.severity != Severity.INFO]
        if not issues:
            if not not_checked:
                findings.append(
                    Finding(
                        title="System booting normally",
                        description=(
                            "Windows is not in Safe Mode and the boot settings do not force it. "
                            f"Current uptime: {uptime_str}."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "boot_normal"},
                    )
                )
        elif uptime_str:
            findings.append(
                Finding(
                    title=f"System uptime: {uptime_str}",
                    description=(
                        f"Current system uptime: {uptime_str}. "
                        "Review warnings above for boot configuration issues."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "uptime_info", "uptime_str": uptime_str},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "current_safeboot":
                safeboot_mode = finding.data.get("mode", "unknown")
                actions.append(
                    Action(
                        title=f"System running in Safe Mode ({safeboot_mode})",
                        description=(
                            f"System is currently running in {safeboot_mode} Safe Mode. "
                            "To boot normally: "
                            "(1) Open System Configuration (msconfig): Press Windows+R, type 'msconfig', press Enter. "
                            "(2) Go to Boot tab. "
                            "(3) Uncheck 'Safe boot' option. "
                            "(4) Click OK and restart the system. "
                            "If you need to stay in Safe Mode for troubleshooting, ensure you disable it "
                            "after completing your diagnostics."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "safeboot_default":
                actions.append(
                    Action(
                        title="Safe Mode is default boot option",
                        description=(
                            "Safe Mode is set as the default boot configuration. "
                            "This should be changed back to normal boot. "
                            "To fix: "
                            "(1) Open Command Prompt as Administrator. "
                            "(2) Run: bcdedit /deletevalue {current} safeboot "
                            "(3) Restart the system. "
                            "Alternatively, use System Configuration (msconfig) > Boot tab "
                            "and uncheck the 'Safe boot' option."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "high_uptime":
                days = finding.data.get("days", 0)
                actions.append(
                    Action(
                        title=f"System needs restart (uptime: {days} days)",
                        description=(
                            f"System uptime is {days} days, which may prevent Windows updates from being applied. "
                            "Recommended actions: "
                            "(1) Save all open work and close applications. "
                            "(2) Restart the system to allow pending updates to install. "
                            "(3) Check Windows Update (Settings > Update & Security > Windows Update) "
                            "after restart to ensure all updates are current. "
                            "Regular restarts are important for security and system stability."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "boot_normal":
                actions.append(
                    Action(
                        title="System booting normally",
                        description=(
                            "System is running in normal boot mode. "
                            "All drivers and services are loaded normally. "
                            "Continue regular system maintenance and updates."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "uptime_info":
                uptime_str = finding.data.get("uptime_str", "unknown")
                actions.append(
                    Action(
                        title=f"System uptime: {uptime_str}",
                        description=(
                            f"Current uptime: {uptime_str}. "
                            "Consider reviewing boot configuration warnings above."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _check_current_safeboot(self) -> Optional[str]:
        """'' if booted normally, the Safe Mode variant if in Safe Mode, None if unknown.

        Windows sets the SAFEBOOT_OPTION environment variable (MINIMAL, NETWORK
        or DSREPAIR) only for a session started in Safe Mode.
        """
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Write-Output ('SAFEBOOT=' + $env:SAFEBOOT_OPTION)"],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        m = re.search(r"SAFEBOOT=(\w*)", result.stdout)
        if not m:
            return None
        return _safeboot_label(m.group(1))

    def _check_safeboot_default(self) -> Optional[bool]:
        """True if the boot settings force Safe Mode, None if bcdedit couldn't be read.

        `bcdedit /enum {current}` lists "safeboot  Minimal" only when the
        flag is set. bcdedit needs administrator rights.
        """
        try:
            result = subprocess.run(
                ["bcdedit", "/enum", "{current}"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        for line in result.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "safeboot":
                return True
        return False

    def _get_uptime(self) -> Optional[dict]:
        """Time since the last boot, or None if it couldn't be read."""
        # Printed as a UTC ISO time: Windows PowerShell 5.1 would otherwise write
        # DateTime to JSON as "/Date(ms)/".
        ps_cmd = (
            "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime"
            ".ToUniversalTime().ToString('s') + 'Z'"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None
            last_boot = result.stdout.strip()
            boot_time = datetime.fromisoformat(last_boot.replace("Z", "+00:00"))
            if boot_time.tzinfo is None:
                boot_time = boot_time.replace(tzinfo=timezone.utc)
            uptime = datetime.now(timezone.utc) - boot_time
        except (OSError, subprocess.SubprocessError, TimeoutError, ValueError):
            return None
        if uptime.total_seconds() < 0:
            return None

        days = uptime.days
        hours = (uptime.seconds // 3600) % 24
        minutes = (uptime.seconds // 60) % 60
        return {
            "days": days,
            "hours": hours,
            "minutes": minutes,
            "uptime_str": f"{days}d {hours}h {minutes}m",
            "last_boot_time": last_boot,
        }


def _safeboot_label(value: str) -> str:
    v = value.strip().lower()
    if not v:
        return ""
    if v == "minimal":
        return "Minimal"
    if v == "network":
        return "Network"
    if v == "dsrepair":
        return "Directory Services Repair"
    return "Standard"
