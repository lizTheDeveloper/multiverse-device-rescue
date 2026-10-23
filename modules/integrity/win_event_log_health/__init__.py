import json
import re
import subprocess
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
    name = "win_event_log_health"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_event_log_health.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check if Event Log service is running
        service_running = self._check_event_log_service()
        if service_running is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows would not say whether the Event Log service is "
                    "running, so the activity logs were not checked."
                ),
            )
        not_checked: list[str] = []
        if not service_running:
            findings.append(
                Finding(
                    title="Windows is not recording its activity logs",
                    description=(
                        "The background service that keeps a record of what your computer "
                        "is doing (called the Event Log) is currently stopped. This usually "
                        "happens if the computer crashed or if someone turned it off. "
                        "Without this service, Windows cannot keep a history of errors "
                        "or security events, which makes it harder to fix problems later. "
                        "\n\n"
                        "What to do: Open the Start menu, type 'Services', and press Enter. "
                        "Find 'Windows Event Log' in the list, right-click it, and select "
                        "'Start'. If it won't start, right-click again and select 'Properties', "
                        "then set 'Startup type' to 'Automatic' and click 'Start'."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    data={"check": "event_log_service_stopped"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Get critical/error events from System log
        system_errors = self._get_system_errors()
        if system_errors is None:
            not_checked.append("system errors")
        if system_errors and system_errors.get("error_count", 0) > 0:
            findings.append(
                Finding(
                    title=f"Windows logged {system_errors['error_count']} system errors in the last 7 days",
                    description=(
                        f"Your computer's activity log shows {system_errors['error_count']} "
                        "errors or critical entries in the last 7 days. Every Windows "
                        "computer logs some of these; most are harmless. They are usually caused by a driver glitch, "
                        "a piece of hardware acting up, or a program crashing. A few "
                        "errors are normal and often fix themselves, but a large number "
                        "might mean a part of your computer is failing.\n\n"
                        "What to do: Open the Start menu, type 'Event Viewer', and press "
                        "Enter. Click 'Windows Logs' then 'System' to see the specific "
                        "errors. If you see the same error repeating, search for that "
                        "specific error code online to see if a driver update is needed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "system_errors",
                        "error_count": system_errors["error_count"],
                    },
                )
            )

        # Check for BSODs (Event ID 1001)
        bsod_events = self._get_bsod_events()
        if bsod_events is None:
            not_checked.append("blue screens")
        if bsod_events and bsod_events.get("count", 0) > 0:
            findings.append(
                Finding(
                    title=f"Your computer crashed {bsod_events['count']} times in the last 30 days",
                    description=(
                        f"We found {bsod_events['count']} records, in the last 30 days, of your computer crashing "
                        "with a 'Blue Screen of Death'. This happens when Windows hits "
                        "a problem it can't fix and shuts down to protect your data. "
                        "\n\n"
                        "What to do: Check if your computer is running hot or if any "
                        "fans are loud. If crashes are frequent, back up your important "
                        "files and consider taking the computer to a technician to check "
                        "for failing hardware."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "bsod_events",
                        "count": bsod_events["count"],
                    },
                )
            )

        # Check for unexpected shutdown events (Event ID 41)
        shutdown_events = self._get_unexpected_shutdown_events()
        if shutdown_events is None:
            not_checked.append("unexpected shutdowns")
        if shutdown_events and shutdown_events.get("count", 0) > 0:
            findings.append(
                Finding(
                    title=(
                        f"Your computer shut down unexpectedly {shutdown_events['count']} times in the last 30 days"
                    ),
                    description=(
                        f"Your computer recorded {shutdown_events['count']} times when "
                        "it lost power or was turned off without a proper shutdown. This "
                        "often happens if you have a loose power cable, a failing power "
                        "supply, or if you are using a power strip that turned off.\n\n"
                        "What to do: Make sure your power cable is plugged in firmly "
                        "at both ends. If you use a power strip, try plugging the computer "
                        "directly into a wall outlet to see if the issue stops."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "shutdown_events",
                        "count": shutdown_events["count"],
                    },
                )
            )

        # Check for service crash events (Event ID 7031, 7034)
        service_crashes = self._get_service_crashes()
        if service_crashes is None:
            not_checked.append("crashed background programs")
        if service_crashes and service_crashes.get("count", 0) > 0:
            findings.append(
                Finding(
                    title=f"{service_crashes['count']} background program crashes in the last 30 days",
                    description=(
                        f"Windows logged {service_crashes['count']} times in the last 30 days that "
                        "a background program stopped responding or crashed. These are usually small helper "
                        "programs that run quietly in the background. If they crash, "
                        "some features might not work until you restart the computer, "
                        "but this is rarely a security risk.\n\n"
                        "What to do: Try restarting your computer. If the problem keeps "
                        "happening, check if any recently installed apps are causing "
                        "issues and consider uninstalling them."
                    ),
                    severity=Severity.WARNING if service_crashes["count"] >= 3 else Severity.INFO,
                    category=self.category,
                    data={
                        "check": "service_crashes",
                        "count": service_crashes["count"],
                    },
                )
            )

        # Check security audit failures
        security_failures = self._get_security_failures()
        if security_failures is None:
            not_checked.append("failed sign-ins (the Security log needs administrator rights)")
        if security_failures and security_failures.get("count", 0) > 0:
            findings.append(
                Finding(
                    title=f"Windows recorded {security_failures['count']} failed sign-in attempts in the last 7 days",
                    description=(
                        f"Your computer's security log shows {security_failures['count']} "
                        "failed sign-ins in the last 7 days. These often appear when a password is typed incorrectly "
                        "or when a program tries to access a protected area. A few of "
                        "these are normal, but a sudden large increase could mean someone "
                        "is trying to guess passwords.\n\n"
                        "What to do: If you are not seeing a sudden spike in these warnings, "
                        "you can ignore them. If you are worried, change your account "
                        "password to a strong, unique one and make sure your antivirus "
                        "is up to date."
                    ),
                    severity=Severity.WARNING if security_failures["count"] >= 10 else Severity.INFO,
                    category=self.category,
                    data={
                        "check": "security_failures",
                        "count": security_failures["count"],
                    },
                )
            )

        # Check event log sizes
        log_sizes = self._get_event_log_sizes()
        if log_sizes is None:
            not_checked.append("log sizes")
        if log_sizes:
            for log_name, size_info in log_sizes.items():
                capacity_pct = size_info.get("capacity_percent", 0)
                if capacity_pct > 90:
                    findings.append(
                        Finding(
                            title=f"Your {log_name} activity log is almost full",
                            description=(
                                f"The {log_name} log is {capacity_pct}% full. When this "
                                "log fills up, Windows automatically deletes the oldest "
                                "records to make room for new ones. This is normal maintenance, "
                                "but it means you might lose history of past events.\n\n"
                                "What to do: Nothing urgent is needed. If you want to "
                                "keep a longer history, you can increase the log size "
                                "in Event Viewer, but for most people, letting Windows "
                                "manage it is fine."
                            ),
                            severity=Severity.INFO,
                            category=self.category,
                            data={
                                "check": "log_full",
                                "log_name": log_name,
                                "capacity_percent": capacity_pct,
                                "current_size": size_info.get("current_size", "unknown"),
                                "max_size": size_info.get("max_size", "unknown"),
                            },
                        )
                    )

        if not_checked:
            what = ", ".join(not_checked)
            findings.append(
                Finding(
                    title="Some activity-log checks could not run",
                    description=(
                        f"These could not be read, so they were not checked: {what}. "
                        "That is not the same as a clean result."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_event_log_health.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        # Add informational finding about event log health if no issues found
        if not findings:
            findings.append(
                Finding(
                    title="Event Log health is good",
                    description=(
                        "Event Log service is running normally. In the recent past, no blue screens, "
                        "unexpected shutdowns, service crashes, many failed sign-ins or nearly full logs were found."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "log_health_good"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "event_log_service_stopped":
                actions.append(
                    Action(
                        title="Event Log service is not running",
                        description=(
                            "The Event Log service (EventLog) has stopped or crashed. "
                            "Recommendations: (1) Try restarting the Event Log service using Services.msc "
                            "or running: 'net start eventlog' in Command Prompt (Administrator). "
                            "(2) If it fails to start, check if the service startup type is Automatic. "
                            "(3) Check the System event log (if accessible) for related errors. "
                            "(4) If all else fails, system restore or fresh install may be needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "system_errors":
                error_count = finding.data.get("error_count", 0)
                actions.append(
                    Action(
                        title=f"Critical/error events found ({error_count} events)",
                        description=(
                            f"Found {error_count} critical or error events in the System event log. "
                            "Recommendations: (1) Open Event Viewer (eventvwr.msc) and navigate to Windows Logs > System. "
                            "(2) Review the most recent critical and error events for details. "
                            "(3) Note down the Event IDs and source components. "
                            "(4) Search online for the specific Event ID and error message for solutions. "
                            "(5) Check hardware if the events are hardware-related."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "bsod_events":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"BSOD/BugCheck events detected ({count} events)",
                        description=(
                            f"Found {count} Blue Screen of Death (BSOD) or BugCheck events (Event ID 1001). "
                            "Recommendations: (1) Open Event Viewer and check System log for Event ID 1001 entries. "
                            "(2) Look for the Stop code and driver information in the event details. "
                            "(3) Update drivers, especially GPU, chipset, and storage drivers. "
                            "(4) Run Windows Update to ensure all patches are applied. "
                            "(5) If crashes persist, consider system restore or reinstall."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "shutdown_events":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"Unexpected shutdown events ({count} events)",
                        description=(
                            f"Found {count} unexpected shutdown or power loss events (Event ID 41). "
                            "Recommendations: (1) Check power supply health and connections. "
                            "(2) Monitor system for thermal issues (CPU/GPU temperatures). "
                            "(3) Check for loose RAM or storage drive connections. "
                            "(4) Disable fast startup (Settings > System > Power & sleep > Additional power settings). "
                            "(5) If hardware issues persist, have components professionally tested."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "service_crashes":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"Service crash events ({count} events)",
                        description=(
                            f"Found {count} service crash or timeout events (Event ID 7031/7034). "
                            "Recommendations: (1) Open Event Viewer and check System log for Event ID 7031/7034. "
                            "(2) Identify which services are crashing. "
                            "(3) Try restarting the crashing service(s) in Services.msc. "
                            "(4) Update the service software or driver. "
                            "(5) If the service is a third-party component, check vendor support."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "security_failures":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"Security audit failures ({count} events)",
                        description=(
                            f"Found {count} security-related failure events in the Security log. "
                            "Recommendations: (1) Open Event Viewer and check Windows Logs > Security. "
                            "(2) Review recent failure events for unauthorized access attempts. "
                            "(3) Check if there are suspicious login attempts or privilege escalation attempts. "
                            "(4) Enable Windows Defender if it's disabled. "
                            "(5) Run a full antivirus/antimalware scan. "
                            "(6) Consider enabling audit logging for more detailed security monitoring."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "log_full":
                log_name = finding.data.get("log_name", "Unknown")
                capacity = finding.data.get("capacity_percent", 0)
                actions.append(
                    Action(
                        title=f"{log_name} log is full ({capacity}%)",
                        description=(
                            f"The {log_name} event log is at {capacity}% capacity. "
                            "Recommendations: (1) Open Event Viewer (eventvwr.msc). "
                            "(2) Right-click on the log ({log_name}) and select 'Properties'. "
                            "(3) Increase 'Maximum log size' (e.g., from 20 MB to 100 MB). "
                            "(4) Alternatively, select 'Overwrite events as needed' if you don't need old events. "
                            "(5) Archive important events before clearing the log. "
                            "(6) You can export the log using 'Save All Events As' before clearing."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "log_health_good":
                actions.append(
                    Action(
                        title="Event Log health is good",
                        description=(
                            "Event Log service is running normally with no critical issues detected. "
                            "Continue monitoring for any changes in system stability or suspicious events. "
                            "Periodically review the Event Viewer for any warning or error events."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _check_event_log_service(self) -> Optional[bool]:
        """True if the Event Log service is running, False if stopped,
        None if the state could not be read."""
        try:
            result = subprocess.run(
                ["sc", "query", "EventLog"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        out = result.stdout or ""
        # `sc query` prints "STATE : 4  RUNNING" / "STATE : 1  STOPPED"; match the
        # numeric state so it works on any display language.
        m = re.search(r"STATE\s*:\s*(\d+)", out)
        if not m:
            return None
        return m.group(1) == "4"

    def _count_events(self, filter_expr: str) -> Optional[int]:
        """Count events matching a Get-WinEvent filter hashtable, or None if the
        log could not be read (access denied, timeout, etc.).

        The command prints a bare integer. "No events found" is a normal
        zero, not an error.
        """
        ps_cmd = (
            "try { "
            f"@(Get-WinEvent -FilterHashtable {filter_expr} -MaxEvents 1000 -ErrorAction Stop).Count"
            " } catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 0 } "
            "else { [Console]::Error.WriteLine($_.Exception.Message); exit 1 } }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        return _parse_event_count(result.stdout)

    def _get_system_errors(self) -> Optional[dict]:
        """Critical/error entries in the System log in the last 7 days."""
        count = self._count_events("@{LogName='System'; Level=1,2; StartTime=(Get-Date).AddDays(-7)}")
        return None if count is None else {"error_count": count}

    def _get_bsod_events(self) -> Optional[dict]:
        """Event ID 1001 (BugCheck / blue screen) in the last 30 days."""
        count = self._count_events("@{LogName='System'; Id=1001; ProviderName='Microsoft-Windows-WER-SystemErrorReporting'; StartTime=(Get-Date).AddDays(-30)}")
        return None if count is None else {"count": count}

    def _get_unexpected_shutdown_events(self) -> Optional[dict]:
        """Event ID 41 (Kernel-Power: restarted without a clean shutdown), last 30 days."""
        count = self._count_events("@{LogName='System'; Id=41; StartTime=(Get-Date).AddDays(-30)}")
        return None if count is None else {"count": count}

    def _get_service_crashes(self) -> Optional[dict]:
        """Event IDs 7031, 7034 (service terminated unexpectedly), last 30 days."""
        count = self._count_events("@{LogName='System'; Id=7031,7034; StartTime=(Get-Date).AddDays(-30)}")
        return None if count is None else {"count": count}

    def _get_security_failures(self) -> Optional[dict]:
        """Event ID 4625 (failed sign-in) in the Security log, last 7 days.

        Needs administrator rights; returns None when it can't be read.
        """
        count = self._count_events("@{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-7)}")
        return None if count is None else {"count": count}

    def _get_event_log_sizes(self) -> Optional[dict]:
        """Check event log sizes and capacity."""
        try:
            ps_cmd = (
                "Get-WinEvent -ListLog System,Application,Security -ErrorAction SilentlyContinue | "
                "Select-Object LogName, @{Name='FileSize'; Expression={$_.FileSize}}, @{Name='MaxSize'; Expression={$_.MaximumSizeInBytes}} | "
                "ConvertTo-Json"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                return _parse_log_sizes(result.stdout)
            return None
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None


def _parse_event_count(output: str) -> Optional[int]:
    """Read a count from PowerShell output.

    Accepts a bare integer (what ``(...).Count`` prints) or the table that
    ``Measure-Object | Select-Object Count`` prints::

        Count
        -----
            5

    Returns None when no number is there (not 0).
    """
    for line in (output or "").splitlines():
        stripped = line.strip()
        if stripped.isdigit():
            return int(stripped)
    return None


def _parse_log_sizes(json_output: str) -> dict:
    """Parse PowerShell JSON output for log sizes."""
    sizes = {}

    if not json_output.strip():
        return None

    try:
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        for log in data:
            log_name = log.get("LogName", "Unknown")
            file_size = log.get("FileSize", 0)
            max_size = log.get("MaxSize", 1)

            if isinstance(file_size, int) and isinstance(max_size, int) and max_size > 0:
                capacity_pct = int((file_size / max_size) * 100)
                sizes[log_name] = {
                    "current_size": _format_bytes(file_size),
                    "max_size": _format_bytes(max_size),
                    "capacity_percent": capacity_pct,
                }

        return sizes if sizes else None
    except (json.JSONDecodeError, ValueError, KeyError):
        return None


def _format_bytes(bytes_value: int) -> str:
    """Convert bytes to human-readable format."""
    if not isinstance(bytes_value, int) or bytes_value == 0:
        return "0 B"

    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if bytes_value < 1024:
            return f"{bytes_value:.1f} {unit}"
        bytes_value /= 1024
    return f"{bytes_value:.1f} PB"
