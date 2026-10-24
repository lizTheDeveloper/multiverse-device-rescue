import subprocess
from collections import defaultdict
import re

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

# Thresholds
ERROR_COUNT_THRESHOLD = 50  # Only mention a high volume of System errors above this (last 7 days)
# Event sources (providers) that report storage, hardware or crash problems. Matched as
# whole provider names in the System log, not as words anywhere in a message.
KNOWN_BAD_SOURCES = [
    "disk",
    "ntfs",
    "volmgr",
    "microsoft-windows-whea-logger",
    "whea-logger",
    "bugcheck",
    "microsoft-windows-wer-systemerrorreporting",
]


class Module(ModuleBase):
    name = "win_event_errors"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 45
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_event_errors.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        system_errors = self._get_system_log_errors()
        app_errors = self._get_application_log_errors()

        if system_errors is None and app_errors is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "The Windows event logs could not be read, so recent errors were "
                    "not checked. That is not the same as no errors."
                ),
            )

        def _lines(text):
            return [ln.strip() for ln in (text or "").splitlines() if ln.strip()]

        system_error_lines = _lines(system_errors)
        app_error_lines = _lines(app_errors)

        if system_errors is None or app_errors is None:
            which = "System" if system_errors is None else "Application"
            findings.append(
                Finding(
                    title=f"Couldn't read the {which} event log",
                    description=(
                        f"The {which} event log could not be read, so it was not checked."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_event_errors.couldnt_check",
                    data={"check": "log_unreadable", "log": which},
                )
            )

        system_error_count = len(system_error_lines)
        app_error_count = len(app_error_lines)
        total_errors = system_error_count + app_error_count

        # If no errors found in the logs that could be read
        if not system_error_lines and not app_error_lines:
            findings.append(
                Finding(
                    title="No recent errors in Event Logs",
                    description=(
                        "The Windows Event Logs that could be read show no error-level "
                        "entries in the last 7 days."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"system_error_count": 0, "app_error_count": 0},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Each line is "Provider | EventId | time": one line per event
        error_sources = defaultdict(int)
        known_bad_errors = []

        for error_line in system_error_lines + app_error_lines:
            source = error_line.split("|")[0].strip()
            if source:
                error_sources[source] += 1

        for error_line in system_error_lines:
            source = error_line.split("|")[0].strip().lower()
            if source in KNOWN_BAD_SOURCES:
                known_bad_errors.append(error_line[:100])

        unique_sources = len(error_sources)
        top_sources = dict(
            sorted(error_sources.items(), key=lambda x: x[1], reverse=True)[:5]
        )

        if system_error_count > ERROR_COUNT_THRESHOLD:
            findings.append(
                Finding(
                    title=f"Your computer is reporting {system_error_count} system errors",
                    description=(
                        f"Your computer's System log has {system_error_count} error entries "
                        "in the last 7 days (the check reads at most 200). Most of them "
                        "come from a handful of sources: "
                        f"{', '.join(top_sources.keys())}. Many are harmless noise.\n\n"
                        "What to do: Check if your computer is running slowly or freezing. "
                        "If it feels normal, you can ignore this. If it feels "
                        "unstable, try restarting your computer."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "system_error_count": system_error_count,
                        "app_error_count": app_error_count,
                        "unique_sources": unique_sources,
                        "top_sources": top_sources,
                    },
                )
            )

        if known_bad_errors:
            findings.append(
                Finding(
                    title=(
                        f"Your computer logged {len(known_bad_errors)} hardware or crash errors"
                    ),
                    description=(
                        f"We found {len(known_bad_errors)} error entries from Windows' disk, "
                        "file-system, hardware-error or crash-reporting components in the "
                        f"last 7 days. Example: {known_bad_errors[0]}.\n\n"
                        "What to do: If your computer is working fine, no action is needed "
                        "right now. If you notice random shutdowns or blue screens, back "
                        "up your files and consider having a professional check your "
                        "hardware."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "known_bad_count": len(known_bad_errors),
                        "sample_errors": known_bad_errors[:3],
                    },
                )
            )

        if not any(f.severity != Severity.INFO for f in findings) and not any(
            f.data.get("system_error_count") is not None for f in findings
        ):
            findings.append(
                Finding(
                    title=f"Recent errors: {total_errors}",
                    description=(
                        f"The Windows Event Logs contain {system_error_count} System errors "
                        f"and {app_error_count} Application errors from the last 7 days across "
                        f"{unique_sources} different sources. "
                        f"Top sources: {', '.join(top_sources.keys()) if top_sources else 'None'}."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "system_error_count": system_error_count,
                        "app_error_count": app_error_count,
                        "unique_sources": unique_sources,
                        "top_sources": top_sources,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            if finding.data.get("system_error_count", 0) > ERROR_COUNT_THRESHOLD:
                # High error volume action
                actions.append(
                    Action(
                        title="Investigate high error volume in System Event Log",
                        description=(
                            f"The System Event Log shows {finding.data['system_error_count']} recent errors "
                            f"from {finding.data['unique_sources']} unique sources. "
                            f"Review the error sources and consider: "
                            f"(1) identifying which driver or service is generating errors, "
                            f"(2) checking if recently installed software is causing issues, "
                            f"(3) verifying Windows and driver updates are current, "
                            f"(4) running Windows built-in hardware diagnostics, or "
                            f"(5) reviewing the full Event Log with Event Viewer (eventvwr.msc)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.data.get("known_bad_count", 0) > 0:
                # Known-bad error action
                actions.append(
                    Action(
                        title="Address known-issue errors from hardware/system sources",
                        description=(
                            f"Detected {finding.data['known_bad_count']} error(s) "
                            f"from known-problematic sources (Disk, WHEA, BugCheck). "
                            f"Consider: (1) running Check Disk utility (chkdsk), "
                            f"(2) updating storage drivers, "
                            f"(3) checking Windows Event Viewer for detailed error context, "
                            f"(4) running Windows hardware diagnostics, or "
                            f"(5) investigating if recent hardware changes were made."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            else:
                # Normal errors - informational action
                total_errors = (
                    finding.data.get("system_error_count", 0) +
                    finding.data.get("app_error_count", 0)
                )
                actions.append(
                    Action(
                        title="Monitor Event Logs",
                        description=(
                            f"The Windows Event Logs show {total_errors} recent error(s) in normal ranges. "
                            f"Continue monitoring system performance and note any recurring issues. "
                            f"If you observe specific problems (crashes, slowdowns, freezes), "
                            f"check Event Viewer (eventvwr.msc) for more context."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_log_errors(self, log_name: str) -> str | None:
        """Error-level events from the last 7 days, one "Provider | Id | time" line each.

        Messages are left out on purpose: they can span several lines, which
        made one event count as many. None means the log could not be read.
        """
        ps = (
            "try { "
            f"Get-WinEvent -FilterHashtable @{{LogName='{log_name}'; Level=2; "
            "StartTime=(Get-Date).AddDays(-7)} -MaxEvents 200 -ErrorAction Stop | "
            "ForEach-Object { '{0} | {1} | {2:s}' -f $_.ProviderName, $_.Id, $_.TimeCreated } "
            "} catch { "
            "if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { exit 1 } "
            "}"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except Exception:
            return None
        if result.returncode != 0:
            return None
        return result.stdout

    def _get_system_log_errors(self) -> str | None:
        return self._get_log_errors("System")

    def _get_application_log_errors(self) -> str | None:
        return self._get_log_errors("Application")
