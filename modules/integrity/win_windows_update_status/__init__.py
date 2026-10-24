import json
import re
import subprocess
from datetime import datetime, timedelta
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
    name = "win_windows_update_status"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "20s"

    emits_codes = ["integrity.win_windows_update_status.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked: list[str] = []

        # Check Windows Update service status
        service_status = self._get_service_status()
        if service_status is None:
            not_checked.append("the Windows Update service setting")
        if service_status:
            if service_status.get("is_disabled"):
                findings.append(
                    Finding(
                        title="Windows Update is turned off",
                        description=(
                            "The background service that installs security updates is disabled. "
                            "This means your computer is not receiving important security "
                            "patches, which can leave it vulnerable to known threats. "
                            "This is a critical issue that needs attention.\n\n"
                            "What to do: Go to Settings > Windows Update and ensure updates "
                            "are enabled. If you recently changed this setting, turn it "
                            "back on."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        data={"check": "service_disabled"},
                    )
                )
            # A stopped service is normal: Windows starts it on demand.

        # Check if updates are paused
        pause_status = self._get_pause_status()
        if pause_status is None:
            not_checked.append("whether updates are paused")
        if pause_status and pause_status.get("is_paused"):
            findings.append(
                Finding(
                    title="Windows Update is paused",
                    description=(
                        f"Windows Update is currently paused until {pause_status.get('pause_expiry')}. "
                        "While paused, your computer will not download or install security fixes. "
                        "This is a common setting, but it leaves you vulnerable if left "
                        "on for a long time.\n\n"
                        "What to do: Go to Settings > Windows Update and turn off the "
                        "pause to resume updates."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "updates_paused", "expiry": pause_status.get("pause_expiry")},
                )
            )

        # Check last update install date
        last_update = self._get_last_update_date()
        if last_update is None:
            not_checked.append("when the last update was installed")
        if last_update:
            days_since_update = (datetime.now() - last_update).days
            if days_since_update > 90:
                findings.append(
                    Finding(
                        title=f"No update records in {days_since_update} days",
                        description=(
                            f"The newest update Windows lists was installed {days_since_update} "
                            f"days ago ({last_update.date()}). "
                            "That is a long gap, so your computer may be missing "
                            "fixes. (Windows does not list every kind of update here, "
                            "so check Settings to be sure.)\n\n"
                            "What to do: Go to Settings > Windows Update and click 'Check "
                            "for updates' to install the missing patches."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "no_recent_updates",
                            "days_since": days_since_update,
                            "last_date": last_update.isoformat(),
                        },
                    )
                )
            elif days_since_update > 45:
                findings.append(
                    Finding(
                        title=f"Last update was {days_since_update} days ago",
                        description=(
                            f"Your last security update was installed {days_since_update} "
                            f"days ago ({last_update.date()}). "
                            "Windows normally installs updates monthly, so it is "
                            "worth checking for new ones. "
                            "This is a routine maintenance reminder.\n\n"
                            "What to do: Go to Settings > Windows Update and click 'Check "
                            "for updates' to get your computer up to date."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "stale_updates",
                            "days_since": days_since_update,
                            "last_date": last_update.isoformat(),
                        },
                    )
                )
            else:
                findings.append(
                    Finding(
                        title=f"Last update installed {days_since_update} days ago",
                        description=(
                            f"The newest update Windows lists was installed on {last_update.date()}."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "updates_current",
                            "days_since": days_since_update,
                            "last_date": last_update.isoformat(),
                        },
                    )
                )

        # Check for pending updates
        pending_updates = self._get_pending_updates()
        if pending_updates is None:
            not_checked.append("whether updates are waiting to install")
        if pending_updates and pending_updates.get("total_count", 0) > 0:
            mandatory_count = pending_updates.get("mandatory_count", 0)
            total_count = pending_updates.get("total_count", 0)
            if mandatory_count > 0:
                findings.append(
                    Finding(
                        title=f"{mandatory_count} important updates are waiting",
                        description=(
                            f"There are {mandatory_count} security update(s) and {total_count - mandatory_count} "
                            "other update(s) waiting to be installed. "
                            "These are not installed yet, so your computer is missing "
                            "the latest protections. "
                            "Installing them is a standard maintenance task.\n\n"
                            "What to do: Go to Settings > Windows Update and click 'Download "
                            "and install' to apply these updates."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "pending_mandatory_updates",
                            "mandatory_count": mandatory_count,
                            "total_count": total_count,
                            "updates": pending_updates.get("updates", []),
                        },
                    )
                )
            else:
                findings.append(
                    Finding(
                        title=f"{total_count} optional update(s) available",
                        description=(
                            f"There are {total_count} optional update(s) available. "
                            "These are not mandatory security updates but may include improvements."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "pending_optional_updates",
                            "total_count": total_count,
                            "updates": pending_updates.get("updates", []),
                        },
                    )
                )

        # Check for failed updates
        failed_updates = self._get_failed_updates()
        if failed_updates is None:
            not_checked.append("failed update attempts")
        if failed_updates and failed_updates.get("failure_count", 0) > 0:
            findings.append(
                Finding(
                    title=f"{failed_updates['failure_count']} update attempts failed in the last 30 days",
                    description=(
                        f"Windows Update logged {failed_updates['failure_count']} "
                        "failed installs in the last 30 days. "
                        "This is usually a temporary glitch. "
                        "However, failed updates can sometimes block newer, important "
                        "security fixes.\n\n"
                        "What to do: Restart your computer and try checking for updates "
                        "again in Settings > Windows Update."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "failed_updates",
                        "failure_count": failed_updates["failure_count"],
                    },
                )
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Some Windows Update checks could not run",
                    description=(
                        "These could not be read, so they were not checked: "
                        + ", ".join(not_checked)
                        + ". That is not the same as a clean result."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_windows_update_status.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        if not findings:
            findings.append(
                Finding(
                    title="Windows Update status: no problems found",
                    description=(
                        "Windows Update is not turned off or paused, nothing is waiting to "
                        "install, and no failed installs were logged recently."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "status_healthy"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "service_disabled":
                actions.append(
                    Action(
                        title="Enable Windows Update service",
                        description=(
                            "The Windows Update service is disabled, preventing security updates. "
                            "Recommendations: (1) Open Settings > Apps > Optional features. "
                            "(2) Ensure Windows Update is enabled. "
                            "(3) Or use Services.msc to set 'Windows Update' (wuauserv) service to 'Automatic' and start it. "
                            "(4) Restart your computer. "
                            "(5) Run Windows Update to install pending security patches."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "service_not_running":
                actions.append(
                    Action(
                        title="Start Windows Update service",
                        description=(
                            "The Windows Update service is not running. "
                            "Recommendations: (1) Open Services.msc (services application). "
                            "(2) Find 'Windows Update' (wuauserv) and double-click it. "
                            "(3) Set Startup type to 'Automatic'. "
                            "(4) Click 'Start' to start the service. "
                            "(5) Click OK and restart your computer. "
                            "(6) Run Windows Update to install pending updates."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "updates_paused":
                expiry = finding.data.get("expiry", "unknown date")
                actions.append(
                    Action(
                        title="Resume Windows Update",
                        description=(
                            f"Windows Update is paused until {expiry}. "
                            "Recommendations: (1) Open Settings > System > About. "
                            "(2) Click on 'Advanced options' > 'Windows Update'. "
                            "(3) Under 'Pause updates', turn off the pause. "
                            "(4) Windows Update will automatically check for and install updates."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_recent_updates":
                days_since = finding.data.get("days_since", 0)
                actions.append(
                    Action(
                        title=f"Install critical updates (no updates in {days_since} days)",
                        description=(
                            f"No updates have been installed in {days_since} days. "
                            "This is a critical security risk. "
                            "Recommendations: (1) Open Settings > System > System update. "
                            "(2) Click 'Check for updates'. "
                            "(3) Let Windows download and install all available updates. "
                            "(4) Your computer may restart several times—do not interrupt the process. "
                            "(5) Ensure your device is plugged in and connected to the internet during this process."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "stale_updates":
                days_since = finding.data.get("days_since", 0)
                actions.append(
                    Action(
                        title=f"Install updates (no updates in {days_since} days)",
                        description=(
                            f"Updates are available but have not been installed in {days_since} days. "
                            "Recommendations: (1) Open Settings > System > System update. "
                            "(2) Click 'Check for updates'. "
                            "(3) Install all available updates. "
                            "(4) Restart when prompted."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "pending_mandatory_updates":
                mandatory_count = finding.data.get("mandatory_count", 0)
                actions.append(
                    Action(
                        title=f"Install {mandatory_count} mandatory update(s)",
                        description=(
                            f"There are {mandatory_count} mandatory security update(s) waiting to be installed. "
                            "Recommendations: (1) Open Settings > System > System update. "
                            "(2) You should see a notification or 'Install updates' button. "
                            "(3) Click to install updates. "
                            "(4) Your computer may restart—save your work first."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "pending_optional_updates":
                total_count = finding.data.get("total_count", 0)
                actions.append(
                    Action(
                        title=f"Optional: Install {total_count} optional update(s)",
                        description=(
                            f"There are {total_count} optional update(s) available. "
                            "These are not critical security updates but may include improvements. "
                            "Recommendations: (1) Open Settings > System > System update. "
                            "(2) Click 'Optional updates'. "
                            "(3) Review and install any that apply to your device."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "failed_updates":
                failure_count = finding.data.get("failure_count", 0)
                actions.append(
                    Action(
                        title=f"Resolve {failure_count} failed update(s)",
                        description=(
                            f"Windows Update has failed {failure_count} time(s). "
                            "Recommendations: (1) Restart your computer and try Windows Update again. "
                            "(2) If failures continue, try using Settings > System > Troubleshoot > Reset this PC. "
                            "(3) Or manually check: Settings > System > System update > Advanced options > Check now."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "updates_current" or check == "status_healthy":
                actions.append(
                    Action(
                        title="Windows Update status is healthy",
                        description=(
                            "Your system is current with security updates. "
                            "Continue to keep Windows Update enabled and allow updates to install regularly. "
                            "Consider enabling automatic updates in Settings > System > About > Advanced system settings > Automatic Updates."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_service_status(self) -> Optional[dict]:
        """Windows Update service state and whether its startup type is Disabled.

        ``sc query`` prints ``STATE : 4  RUNNING``; ``sc qc`` prints
        ``START_TYPE : 4  DISABLED`` (2 automatic, 3 manual, 4 disabled).
        """
        try:
            q = subprocess.run(
                ["sc", "query", "wuauserv"],
                capture_output=True, text=True, timeout=15,
                stdin=subprocess.DEVNULL,
            )
            c = subprocess.run(
                ["sc", "qc", "wuauserv"],
                capture_output=True, text=True, timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if q.returncode != 0 or c.returncode != 0:
            return None
        state = re.search(r"STATE\s*:\s*(\d+)", q.stdout or "")
        start = re.search(r"START_TYPE\s*:\s*(\d+)", (c.stdout or "") + (q.stdout or ""))
        if not state or not start:
            return None
        return {
            "is_disabled": start.group(1) == "4",
            "is_running": state.group(1) == "4",
        }

    def _get_pause_status(self) -> Optional[dict]:
        """Whether updates are paused right now.

        ``reg query`` prints ``PauseUpdatesExpiryTime    REG_SZ    2026-11-05T10:00:00Z``.
        A missing value (exit 1) means not paused. A leftover value whose date has
        passed is not a pause.
        """
        try:
            result = subprocess.run(
                ["reg", "query",
                 "HKLM\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings",
                 "/v", "PauseUpdatesExpiryTime"],
                capture_output=True, text=True, timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        out = result.stdout or ""
        if result.returncode != 0:
            err = ((result.stderr or "") + out).lower()
            if "unable to find" in err or "was unable" in err:
                return {"is_paused": False}
            return None
        m = re.search(r"PauseUpdatesExpiryTime\s+REG_SZ\s+(\S+)", out)
        if not m:
            return {"is_paused": False}
        try:
            expiry = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
        except ValueError:
            return None
        now = datetime.now(expiry.tzinfo) if expiry.tzinfo else datetime.now()
        if expiry <= now:
            return {"is_paused": False}
        return {"is_paused": True, "pause_expiry": expiry.date().isoformat()}

    def _get_last_update_date(self) -> Optional[datetime]:
        """Newest ``Get-HotFix`` install date, printed as yyyy-MM-dd."""
        ps_cmd = (
            "$h = Get-HotFix | Where-Object { $_.InstalledOn } | "
            "Sort-Object InstalledOn -Descending | Select-Object -First 1; "
            "if ($h) { $h.InstalledOn.ToString('yyyy-MM-dd') }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True, text=True, timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        for line in (result.stdout or "").splitlines():
            try:
                return datetime.strptime(line.strip(), "%Y-%m-%d")
            except ValueError:
                continue
        return None

    def _get_pending_updates(self) -> Optional[dict]:
        """List pending updates via PowerShell. An empty list is ``{total_count: 0}``."""
        ps_cmd = (
            "$u = @((New-Object -ComObject Microsoft.Update.Session)."
            "CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0').Updates | "
            "Select-Object Title, IsMandatory, MsrcSeverity, "
            "@{N='Categories';E={(@($_.Categories | ForEach-Object { $_.Name })) -join ','}}); "
            "if ($u.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $u }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True, text=True, timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0 or not (result.stdout or "").strip():
            return None
        parsed = _parse_pending_updates(result.stdout)
        if parsed is not None and parsed["total_count"] == 0:
            return {"mandatory_count": 0, "total_count": 0, "updates": []}
        return parsed

    def _get_failed_updates(self) -> Optional[dict]:
        """Failed installs (Windows Update client events 20 and 25) in the last 30 days."""
        ps_cmd = (
            "try { @(Get-WinEvent -FilterHashtable @{LogName='System'; "
            "ProviderName='Microsoft-Windows-WindowsUpdateClient'; Id=20,25; "
            "StartTime=(Get-Date).AddDays(-30)} -ErrorAction Stop).Count } "
            "catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 0 } "
            "else { exit 1 } }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True, text=True, timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        count = _parse_event_count(result.stdout)
        if count is None:
            return None
        return {"failure_count": count}


def _parse_pending_updates(json_output: str) -> Optional[dict]:
    """Parse PowerShell JSON output for pending updates."""
    if not json_output.strip():
        return None

    try:
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        updates = []
        mandatory_count = 0
        total_count = len(data)

        for update in data:
            title = update.get("Title", "Unknown")
            # IsMandatory is almost never set on security/cumulative updates, so classify
            # by category or MSRC severity as well.
            cats = str(update.get("Categories") or "").lower()
            is_mandatory = bool(
                update.get("IsMandatory", False)
                or "security updates" in cats
                or "critical updates" in cats
                or update.get("MsrcSeverity")
            )
            if is_mandatory:
                mandatory_count += 1
            updates.append({"title": title, "is_mandatory": is_mandatory})

        return {
            "mandatory_count": mandatory_count,
            "total_count": total_count,
            "updates": updates,
        }
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return None


def _parse_event_count(output: str) -> Optional[int]:
    """Read a count: a bare integer line, or the ``Count / ----- / N`` table.

    Returns None when no number is present (not 0).
    """
    for line in (output or "").splitlines():
        if line.strip().isdigit():
            return int(line.strip())
    return None
