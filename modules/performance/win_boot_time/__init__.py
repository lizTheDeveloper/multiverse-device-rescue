import re
import subprocess
from datetime import datetime, timedelta, timezone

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
    name = "win_boot_time"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get last boot time
        last_boot_time = self._get_last_boot_time()
        if not last_boot_time:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows did not report when it last started, so startup "
                    "time and uptime were not checked."
                ),
            )

        # Calculate uptime
        now = datetime.now(timezone.utc)
        uptime_delta = now - last_boot_time
        uptime_days = uptime_delta.days
        uptime_hours = uptime_delta.seconds // 3600
        uptime_str = f"{uptime_days}d {uptime_hours}h"

        # Get boot duration from event log
        boot_duration_seconds = self._get_boot_duration()

        # Check Fast Startup status
        fast_startup_enabled = self._is_fast_startup_enabled()

        # Build report with findings
        description_parts = []
        if boot_duration_seconds and boot_duration_seconds > 60:
            description_parts.append(
                f"Boot time is {boot_duration_seconds} seconds (exceeds 60s threshold)"
            )
            findings.append(
                Finding(
                    title=(
                        f"Your computer takes a while to start up ({boot_duration_seconds} "
                        "seconds)"
                    ),
                    description=(
                        f"Windows' own log says the last start-up took {boot_duration_seconds} "
                        "seconds. That is longer than the usual 60 seconds, which can "
                        "make using your device feel sluggish.\n\n"
                        "What to do: Restart your computer to clear out temporary files. "
                        "If it is still slow, check if your hard drive is running out "
                        "of space."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "slow_boot",
                        "boot_duration_seconds": boot_duration_seconds,
                        "uptime_days": uptime_days,
                        "fast_startup_enabled": fast_startup_enabled,
                    },
                )
            )
        elif boot_duration_seconds:
            description_parts.append(f"Boot time is {boot_duration_seconds} seconds")

        if uptime_days > 30:
            description_parts.append(
                f"System uptime is {uptime_str} (exceeds 30-day recommendation)"
            )
            findings.append(
                Finding(
                    title=f"Your computer hasn't restarted in a while ({uptime_str})",
                    description=(
                        f"Windows reports it has been on for {uptime_str} since its last full "
                        "start. Many Windows updates only finish installing when you "
                        "restart. 'Shut down' does not count when Fast Startup is on; "
                        "only 'Restart' does.\n\n"
                        "What to do: Save your work and choose Restart when it suits you."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "overdue_restart",
                        "uptime_days": uptime_days,
                        "uptime_hours": uptime_hours,
                        "boot_duration_seconds": boot_duration_seconds,
                        "fast_startup_enabled": fast_startup_enabled,
                    },
                )
            )

        # Always add an informational finding with current status
        status_parts = []
        if boot_duration_seconds:
            status_parts.append(f"boot time: {boot_duration_seconds}s")
        status_parts.append(f"uptime: {uptime_str}")
        if fast_startup_enabled is None:
            status_parts.append("Fast Startup: not reported by this PC")
        else:
            status_parts.append(
                f"Fast Startup: {'enabled' if fast_startup_enabled else 'disabled'}"
            )

        findings.append(
            Finding(
                title="Boot performance report",
                description="; ".join(status_parts).capitalize(),
                severity=Severity.INFO,
                category=self.category,
                data={
                    "boot_duration_seconds": boot_duration_seconds,
                    "uptime_days": uptime_days,
                    "uptime_hours": uptime_hours,
                    "fast_startup_enabled": fast_startup_enabled,
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if finding.severity == Severity.WARNING:
                if finding.data.get("check") == "slow_boot":
                    if finding.data.get("fast_startup_enabled") is False:
                        actions.append(
                            Action(
                                title="Enable Fast Startup",
                                description=(
                                    "Fast Startup can shorten start-up time. "
                                    "Enable via Control Panel > Power Options > "
                                    "Choose what the power buttons do > "
                                    "Change settings that are currently unavailable > "
                                    "Turn on fast startup."
                                ),
                                risk_level=RiskLevel.SAFE,
                                success=True,
                            )
                        )
                    actions.append(
                        Action(
                            title="Reduce startup items",
                            description=(
                                "Disable unnecessary startup programs in Task Manager > "
                                "Startup apps. Only keep essential applications."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                elif finding.data.get("check") == "overdue_restart":
                    actions.append(
                        Action(
                            title="Restart system",
                            description=(
                                "Restarting your system clears memory, applies updates, "
                                "and can improve performance. Schedule a restart soon."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
            elif finding.severity == Severity.INFO:
                actions.append(
                    Action(
                        title="Boot performance status",
                        description=finding.description,
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
        return FixResult(module_name=self.name, actions=actions)

    def _get_last_boot_time(self) -> datetime | None:
        """When Windows last started (UTC), or None if it could not be read.

        PowerShell prints a long, locale-dependent date for a bare DateTime,
        so the time is formatted as UTC ISO text inside PowerShell.
        """
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime"
                    ".ToUniversalTime().ToString('s') + 'Z'",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0 and result.stdout.strip():
                ts = datetime.fromisoformat(result.stdout.strip().replace("Z", "+00:00"))
                return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        return None

    def _get_boot_duration(self) -> int | None:
        """Seconds the last start-up took, from the Diagnostics-Performance log (event 100).

        Its BootTime field is in milliseconds. None if the log has no such
        event or can't be read.
        """
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    (
                        "$e = Get-WinEvent -FilterHashtable @{LogName="
                        "'Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100} "
                        "-MaxEvents 1 -ErrorAction SilentlyContinue; "
                        "if ($e) { ([xml]$e.ToXml()).Event.EventData.Data | "
                        "Where-Object { $_.Name -eq 'BootTime' } | "
                        "ForEach-Object { $_.'#text' } } else { 'N/A' }"
                    ),
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0 and result.stdout.strip():
                output = result.stdout.strip().splitlines()[0].strip()
                if output.isdigit():
                    return int(output) // 1000
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    def _is_fast_startup_enabled(self) -> bool | None:
        """True/False from HiberbootEnabled, None when the setting isn't reported."""
        try:
            result = subprocess.run(
                [
                    "reg",
                    "query",
                    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power",
                    "/v",
                    "HiberbootEnabled",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                m = re.search(r"HiberbootEnabled\s+REG_DWORD\s+0x([0-9a-fA-F]+)", result.stdout)
                if m:
                    return int(m.group(1), 16) == 1
        except (OSError, subprocess.SubprocessError):
            pass
        return None
