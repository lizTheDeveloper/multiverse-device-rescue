import json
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
    name = "win_update_history"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_update_history.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check Windows Update service status
        service_status = self._check_update_service()
        if service_status is False:
            findings.append(
                Finding(
                    title="Windows Update is turned off",
                    description=(
                        "The background service that checks for Windows updates is set to "
                        "Disabled. This means your computer cannot download "
                        "security fixes, which leaves you open to known problems.\n\n"
                        "What to do: Open Start, type 'Services', and press Enter. Find "
                        "'Windows Update' in the list, open Properties, set 'Startup type' "
                        "to Manual, and click Start."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "service_stopped"},
                )
            )
        elif service_status is None:
            findings.append(
                Finding(
                    title="Could not check Windows Update status",
                    description=(
                        "The checkup could not read the Windows Update service settings. This is "
                        "not the same as everything being fine; we simply couldn't see "
                        "the status.\n\n"
                        "What to do: Run the checkup again as an administrator. On Windows, "
                        "right-click the app icon and select 'Run as administrator'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_update_history.couldnt_check",
                    data={"check": "service_check_failed"},
                )
            )

        # Get recent update history
        update_history = self._get_update_history()
        last_update_date = None
        list_is_recent = False

        history_unreadable = update_history is None
        if history_unreadable:
            findings.append(
                Finding(
                    title="Couldn't read the list of installed Windows updates",
                    description=(
                        "Windows did not return its list of installed updates, so how "
                        "recent your updates are was not checked."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_update_history.couldnt_check",
                    data={"check": "history_unreadable"},
                )
            )
        if update_history:
            recent_updates = update_history.get("recent_updates", [])
            last_update_date = update_history.get("last_update_date")

            if recent_updates:
                # Add INFO about recent updates
                update_summary = ", ".join(
                    [f"{u['kb']} ({u['date']})" for u in recent_updates[:5]]
                )
                findings.append(
                    Finding(
                        title="Recent Windows updates installed",
                        description=(
                            f"Found {len(recent_updates)} installed update(s). "
                            f"Recent updates: {update_summary}. "
                            f"Last update: {last_update_date}"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "recent_updates",
                            "update_count": len(recent_updates),
                            "recent_updates": recent_updates[:10],
                            "last_update_date": last_update_date,
                        },
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="No recent Windows updates found",
                        description=(
                            "Windows' list of installed fixes (Get-HotFix) is empty. "
                            "That list is incomplete on some Windows 11 builds, so this does not "
                            "by itself mean no updates were installed."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "no_update_history"},
                    )
                )

        # Check if updates are too old
        if last_update_date:
            try:
                # Parse date string (format: YYYY-MM-DD)
                last_date = datetime.strptime(last_update_date, "%Y-%m-%d")
                days_since_update = (datetime.now() - last_date).days
                list_is_recent = days_since_update < 30

                if days_since_update >= 90:
                    findings.append(
                        Finding(
                            title=f"No Windows updates in {days_since_update} days",
                            description=(
                                f"Windows' list of installed fixes shows the last one "
                                f"{days_since_update} days ago ({last_update_date}). That list "
                                "can miss some updates, but updates often fix security "
                                "holes that other software can exploit, so going this long "
                                "is worth checking.\n\n"
                                "What to do: Open Start, type 'Windows Update', and select "
                                "'Check for updates'. Install any available updates and "
                                "restart your computer if prompted."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            data={
                                "check": "no_updates_90_days",
                                "days_since_update": days_since_update,
                                "last_update_date": last_update_date,
                            },
                        )
                    )
                elif days_since_update >= 30:
                    findings.append(
                        Finding(
                            title=f"Last Windows update was {days_since_update} days ago",
                            description=(
                                f"Your last Windows update was {days_since_update} days "
                                f"ago ({last_update_date}). While not an emergency, it "
                                "is a good idea to stay current to ensure you have the "
                                "latest security patches.\n\n"
                                "What to do: Open Start, type 'Windows Update', and select "
                                "'Check for updates' to see if anything new is available."
                            ),
                            severity=Severity.INFO,
                            category=self.category,
                            data={
                                "check": "no_updates_30_days",
                                "days_since_update": days_since_update,
                                "last_update_date": last_update_date,
                            },
                        )
                    )
            except ValueError:
                # Could not parse date
                pass

        # Check for pending updates
        pending_updates = self._check_pending_updates()
        if pending_updates is None:
            findings.append(
                Finding(
                    title="Couldn't read the list of waiting Windows updates",
                    description=(
                        "Windows did not answer when asked which updates are waiting, so "
                        "that was not checked."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_update_history.couldnt_check",
                    data={"check": "pending_unreadable"},
                )
            )
        elif pending_updates:
            if pending_updates.get("count", 0) > 0:
                findings.append(
                    Finding(
                        title=f"{pending_updates['count']} pending Windows update(s)",
                        description=(
                            f"Windows' last-known list shows {pending_updates['count']} update(s) waiting to be installed. "
                            "Your system may require a restart to complete installations."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "pending_updates",
                            "pending_count": pending_updates["count"],
                        },
                    )
                )

        # Check for failed updates
        failed_updates = self._check_failed_updates()
        if failed_updates is None:
            findings.append(
                Finding(
                    title="Couldn't read the Windows Update error log",
                    description=(
                        "The Windows event log could not be read, so failed updates were "
                        "not checked."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_update_history.couldnt_check",
                    data={"check": "failed_unreadable"},
                )
            )
        elif failed_updates.get("count", 0) > 0:
            findings.append(
                Finding(
                    title=f"{failed_updates['count']} Windows update failures in the last 30 days",
                    description=(
                        f"Windows logged {failed_updates['count']} update installation failures in the last 30 days. "
                        "Windows retries these, and a failure may since have succeeded. These updates often contain important security "
                        "fixes, so the failures matter.\n\n"
                        "What to do: Open Start, type 'Windows Update', and select 'Check "
                        "for updates'. If they fail again, restart your computer and "
                        "try again. If problems persist, search for 'Troubleshoot' in "
                        "Settings and run the Windows Update troubleshooter."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "failed_updates",
                        "failed_count": failed_updates["count"],
                    },
                )
            )

        # If no findings yet, add a positive finding
        if not any(f.severity != Severity.INFO for f in findings) and not any(
            f.code for f in findings
        ) and not any(f.data.get("check") == "pending_updates" for f in findings):
            findings.append(
                Finding(
                    title="No Windows Update problems found",
                    description=(
                        "The Windows Update service is not disabled"
                        + (", the list of installed fixes is recent" if list_is_recent else "")
                        + " and no installation failures were logged in the last 30 days."
                        + ("" if list_is_recent else " (How recently updates were installed could not be confirmed.)")
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "all_healthy"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "service_stopped":
                actions.append(
                    Action(
                        title="Windows Update service is stopped",
                        description=(
                            "The Windows Update service (wuauserv) is not running. "
                            "To fix this: (1) Open Services (services.msc). "
                            "(2) Find 'Windows Update' in the list. "
                            "(3) Right-click and select 'Start'. "
                            "(4) Set Startup type to 'Manual' (the Windows default). "
                            "Alternatively, run as Administrator: "
                            "net start wuauserv"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "service_check_failed":
                actions.append(
                    Action(
                        title="Could not check Windows Update service",
                        description=(
                            "Failed to determine Windows Update service status. "
                            "Ensure you are running with Administrator privileges. "
                            "Run this tool again as Administrator."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_updates_90_days":
                days = finding.data.get("days_since_update", 90)
                actions.append(
                    Action(
                        title=f"Critical: No updates in {days} days",
                        description=(
                            f"Your system has not received updates for {days} days. "
                            "This is a critical security risk. "
                            "To fix: (1) Open Settings > Update & Security > Windows Update. "
                            "(2) Click 'Check for updates'. "
                            "(3) Install all available updates. "
                            "(4) Restart if prompted. "
                            "If updates fail to install, try: "
                            "(a) Disconnect from VPN if using one. "
                            "(b) Check disk space (need ~20GB free). "
                            "(c) Visit https://support.microsoft.com/help/ for manual updates."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_updates_30_days":
                days = finding.data.get("days_since_update", 30)
                actions.append(
                    Action(
                        title=f"Last update was {days} days ago",
                        description=(
                            f"It's been {days} days since the last Windows update. "
                            "To check for updates: (1) Open Settings > Update & Security > Windows Update. "
                            "(2) Click 'Check for updates'. "
                            "(3) Install any available updates and restart if needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "pending_updates":
                count = finding.data.get("pending_count", 0)
                actions.append(
                    Action(
                        title=f"{count} pending update(s) waiting",
                        description=(
                            f"There are {count} pending update(s) to be installed. "
                            "To complete installation: (1) Open Settings > Update & Security > Windows Update. "
                            "(2) Review pending updates. "
                            "(3) Click 'Restart now' when ready to install and restart. "
                            "Or schedule the restart for a convenient time."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "failed_updates":
                count = finding.data.get("failed_count", 0)
                actions.append(
                    Action(
                        title=f"{count} failed update(s) detected",
                        description=(
                            f"Found {count} failed update installation(s). "
                            "This may prevent future updates from installing successfully. "
                            "To fix: (1) Open Settings > Update & Security > Troubleshoot. "
                            "(2) Run 'Additional troubleshooters' > 'Windows Update'. "
                            "(3) Let it attempt to fix the issues. "
                            "If problems persist, restart the computer and try again, or "
                            "ask a technical helper to look at the Windows Update log."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "recent_updates":
                actions.append(
                    Action(
                        title="Recent updates installed",
                        description=(
                            "Your system has recent Windows updates installed. "
                            "Continue to check for updates regularly to stay secure."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check in ("all_healthy", "no_update_history"):
                actions.append(
                    Action(
                        title="Windows Update status is healthy",
                        description=(
                            "Windows Update service is running normally. "
                            "Continue to check for updates regularly (at least monthly) "
                            "to maintain security."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run(self, cmd, timeout=60):
        try:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _check_update_service(self) -> Optional[bool]:
        """False if the Windows Update service is Disabled, True if not, None if unreadable.

        Stopped is the service's normal resting state; only the start type matters.
        """
        result = self._run(["sc", "qc", "wuauserv"], 30)
        if result is None or result.returncode != 0 or "START_TYPE" not in result.stdout:
            return None
        disabled = any(
            "START_TYPE" in line and "DISABLED" in line for line in result.stdout.splitlines()
        )
        return not disabled

    def _get_update_history(self) -> Optional[dict]:
        """Recent installed fixes from Get-HotFix (None if it failed)."""
        ps_cmd = (
            "$ErrorActionPreference = 'Stop'; "
            "ConvertTo-Json -Compress -InputObject @(Get-HotFix | Where-Object { $_.InstalledOn } | "
            "Sort-Object InstalledOn -Descending | Select-Object -First 20 | "
            "ForEach-Object { [pscustomobject]@{ KB = [string]$_.HotFixID; "
            "InstalledOn = $_.InstalledOn.ToString('yyyy-MM-dd') } })"
        )
        result = self._run(["powershell", "-NoProfile", "-Command", ps_cmd], 120)
        if result is None or result.returncode != 0 or not result.stdout.strip():
            return None
        return _parse_update_history(result.stdout)

    def _check_pending_updates(self) -> Optional[dict]:
        """Updates Windows already knows are waiting (local search, no network).

        A failed search is reported as None, never as zero.
        """
        ps_cmd = (
            "$ErrorActionPreference = 'Stop'; "
            "$s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); "
            "$s.Online = $false; "
            "$s.Search('IsInstalled=0').Updates.Count"
        )
        result = self._run(["powershell", "-NoProfile", "-Command", ps_cmd], 120)
        if result is None or result.returncode != 0:
            return None
        text = result.stdout.strip()
        return {"count": int(text)} if text.isdigit() else None

    def _check_failed_updates(self) -> Optional[dict]:
        """Windows Update installation failures (event 20) in the last 30 days."""
        ps_cmd = (
            "try { "
            "$e = @(Get-WinEvent -FilterHashtable @{LogName='System'; "
            "ProviderName='Microsoft-Windows-WindowsUpdateClient'; Id=20; "
            "StartTime=(Get-Date).AddDays(-30)} -ErrorAction Stop); $e.Count "
            "} catch { "
            "if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 0 } else { exit 1 } "
            "}"
        )
        result = self._run(["powershell", "-NoProfile", "-Command", ps_cmd], 120)
        if result is None or result.returncode != 0 or not result.stdout.strip().isdigit():
            return None
        return {"count": int(result.stdout.strip())}


def _parse_update_history(json_output: str) -> dict:
    """Parse PowerShell JSON output from Get-HotFix."""
    info = {"recent_updates": [], "last_update_date": None}

    if not json_output.strip():
        return info

    try:
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        for update in data:
            kb = update.get("KB", "Unknown")
            installed_on = update.get("InstalledOn", "Unknown")
            info["recent_updates"].append({"kb": kb, "date": installed_on})

        if info["recent_updates"]:
            info["last_update_date"] = info["recent_updates"][0]["date"]

        return info
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return info
