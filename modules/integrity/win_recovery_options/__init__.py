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
    name = "win_recovery_options"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_recovery_options.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check WinRE status
        winre_status = self._check_winre()
        if not winre_status:
            findings.append(
                Finding(
                    title="Could not check Windows Recovery Environment",
                    description=(
                        "We tried to check if your computer's built-in repair tool (WinRE) "
                        "is working, but the check failed (it needs administrator rights "
                        "and an English-language Windows). This does not mean your computer "
                        "is broken; it just means we couldn't confirm "
                        "its status. This is not the same as saying everything is fine.\n\n"
                        "What to do: Try running the checkup again as an administrator. "
                        "If it still fails, you can manually check by searching for 'Create "
                        "a recovery drive' in the Start menu."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_recovery_options.couldnt_check",
                    data={"check": "winre_check_failed"},
                )
            )
        else:
            if not winre_status.get("enabled"):
                findings.append(
                    Finding(
                        title="Windows Recovery Environment is disabled",
                        description=(
                            "Your computer's built-in repair tool (WinRE) is currently "
                            "turned off. This matters because if Windows fails to start, "
                            "you might not be able to access the tools needed to fix it. "
                            "\n\n"
                            "What to do: Open Command Prompt as administrator and run "
                            "'reagentc /enable', or search for 'Create a recovery drive' in "
                            "the Start menu to make a USB recovery drive."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"check": "winre_disabled"},
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="Windows recovery tool is ready",
                        description=(
                            f"WinRE is enabled and ready. Location: {winre_status.get('location', 'Unknown')}. "
                            "Your system can recover if it fails to boot."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "winre_enabled", "location": winre_status.get("location")},
                    )
                )

        # Check System Restore status
        system_restore = self._check_system_restore()
        if not system_restore:
            findings.append(
                Finding(
                    title="Could not check System Restore status",
                    description=(
                        "We tried to check if your computer's System Restore feature is "
                        "on, but the check failed. This does not mean your computer is "
                        "broken; it just means we couldn't confirm "
                        "its status. This is not the same as saying everything is fine.\n\n"
                        "What to do: Try running the checkup again as an administrator. "
                        "If it still fails, you can manually check by searching for 'Create "
                        "a restore point' in the Start menu."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_recovery_options.couldnt_check",
                    data={"check": "system_restore_check_failed"},
                )
            )
        else:
            if not system_restore.get("enabled"):
                findings.append(
                    Finding(
                        title="System Restore is disabled",
                        description=(
                            "Your computer's System Restore feature is turned off (some new "
                            "Windows PCs ship this way). This "
                            "means you cannot roll back to a previous working state if "
                            "a bad update or new app breaks your system.\n\n"
                            "What to do: Search for 'Create a restore point' in the Start "
                            "menu, select your main drive, and click 'Configure' to turn "
                            "on System Restore."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "system_restore_disabled"},
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="System restore is on",
                        description=(
                            "System Restore is enabled and monitoring system changes. "
                            "You can roll back to previous system states if needed."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "system_restore_enabled"},
                    )
                )

        # Check restore points (only meaningful when System Restore is on)
        restore_points = (
            self._get_restore_points()
            if system_restore and system_restore.get("enabled")
            else None
        )
        if restore_points is not None:
            if len(restore_points) == 0:
                findings.append(
                    Finding(
                        title="No restore points available",
                        description=(
                            "System Restore is on, but there are no saved snapshots of "
                            "your system to roll back to yet. Windows creates them before "
                            "updates and installs, so this is normal on a freshly set-up PC.\n\n"
                            "What to do: To save one now, search for 'Create a restore point' "
                            "in the Start menu, click 'Create', and name the point."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "no_restore_points"},
                    )
                )
            else:
                # restore_points is sorted newest first
                latest_point = restore_points[0]
                point_age = latest_point.get("age_days", 0)

                if point_age > 30:
                    findings.append(
                        Finding(
                            title=f"Latest restore point is {point_age} days old",
                            description=(
                                f"Your most recent system snapshot is {point_age} days "
                                f"old (created {latest_point.get('creation_time', 'unknown')}). "
                                "If your system breaks now, rolling back would undo changes "
                                "made since then.\n\n"
                                "What to do: Search for 'Create a restore point' in the "
                                "Start menu and create a new point to have a more recent "
                                "backup state."
                            ),
                            severity=Severity.INFO,
                            category=self.category,
                            data={
                                "check": "old_restore_point",
                                "age_days": point_age,
                                "creation_time": latest_point.get("creation_time"),
                            },
                        )
                    )

                # Add info about restore points
                summary = f"{len(restore_points)} restore point(s) available. "
                summary += f"Most recent: {latest_point.get('creation_time', 'unknown')} ({point_age} days old). "

                findings.append(
                    Finding(
                        title="Restore points are available",
                        description=(
                            f"{summary}"
                            "You can roll back to a previous system state if needed."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "restore_points_available",
                            "count": len(restore_points),
                            "restore_points": restore_points,
                        },
                    )
                )

        if not winre_status and not system_restore:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows' recovery tools could not be read (they need "
                    "administrator rights), so nothing was checked."
                ),
            )

        # Summary
        findings.append(
            Finding(
                title="Your recovery settings",
                description=self._build_recovery_summary(findings),
                severity=Severity.INFO,
                category=self.category,
                data={"check": "recovery_summary"},
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "winre_disabled":
                actions.append(
                    Action(
                        title="Enable Windows Recovery Environment",
                        description=(
                            "WinRE is disabled. To enable it: (1) Open PowerShell as Administrator. "
                            "(2) Run: reagentc /enable. This will allow you to access recovery options "
                            "if Windows fails to boot. Note: This requires at least 250MB free space on "
                            "the system drive."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "winre_enabled":
                actions.append(
                    Action(
                        title="WinRE is properly configured",
                        description=(
                            "Windows Recovery Environment is enabled. Your system can recover from "
                            "critical boot failures. No action needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "system_restore_disabled":
                actions.append(
                    Action(
                        title="Enable System Restore",
                        description=(
                            "System Restore is disabled. To enable it: (1) Right-click 'This PC' or "
                            "'My Computer' > Properties. (2) Click 'System protection' in the left sidebar. "
                            "(3) Select the system drive and click 'Configure...'. (4) Choose 'Restore system "
                            "settings and previous versions of files' and click OK. (5) Restart your computer. "
                            "Once enabled, Windows will automatically create restore points."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "system_restore_enabled":
                actions.append(
                    Action(
                        title="System Restore is properly configured",
                        description=(
                            "System Restore is enabled. Windows will automatically create restore points "
                            "when system changes occur. You can also manually create restore points. "
                            "No action needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_restore_points":
                actions.append(
                    Action(
                        title="Create a manual restore point",
                        description=(
                            "You have no restore points. Create one now: (1) Right-click 'This PC' or "
                            "'My Computer' > Properties. (2) Click 'System protection' in the left sidebar. "
                            "(3) Click 'Create...' button. (4) Enter a description (e.g., 'Before major "
                            "update') and click 'Create'. The backup may take 5-10 minutes. After it "
                            "completes, you'll have a restore point to roll back to if needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "old_restore_point":
                age_days = finding.data.get("age_days", "unknown")
                actions.append(
                    Action(
                        title=f"Create a fresh restore point (latest is {age_days} days old)",
                        description=(
                            "Your most recent restore point is more than 30 days old. Create a fresh one: "
                            "(1) Right-click 'This PC' or 'My Computer' > Properties. (2) Click 'System "
                            "protection' in the left sidebar. (3) Click 'Create...' button. (4) Enter a "
                            "description and click 'Create'. This ensures you have a recent state to "
                            "restore if needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "restore_points_available":
                actions.append(
                    Action(
                        title="Restore points are available",
                        description=(
                            "Your system has restore points available for recovery. Restore points are "
                            "automatically created, but you can also manually create one before major "
                            "system changes. To manually create: Right-click 'This PC' > Properties > "
                            "System protection > Create."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "winre_check_failed" or check == "system_restore_check_failed":
                actions.append(
                    Action(
                        title="Unable to assess recovery options",
                        description=(
                            "Could not verify Windows recovery configuration. Ensure you have "
                            "Administrator privileges and run the diagnostic again. If issues persist, "
                            "open PowerShell as Administrator and try: reagentc /info and vssadmin list "
                            "shadows"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _check_winre(self) -> Optional[dict]:
        """Check Windows Recovery Environment status via reagentc."""
        try:
            result = subprocess.run(
                ["reagentc", "/info"],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None

            return _parse_reagentc_output(result.stdout)
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _check_system_restore(self) -> Optional[dict]:
        """Whether System Restore is on for the system drive, from reserved snapshot space.

        `vssadmin list shadowstorage` lists "For volume: (C:)..." when Windows
        has space set aside for restore points there, and prints "No items
        found" when System Protection is off everywhere. Needs administrator
        rights; None when it can't be read.
        """
        try:
            result = subprocess.run(
                ["vssadmin", "list", "shadowstorage"],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        out = result.stdout
        if re.search(r"For volume:\s*\(C:\)", out, re.IGNORECASE):
            return {"enabled": True}
        if "no items found" in out.lower() or "for volume:" in out.lower():
            return {"enabled": False}
        return None

    def _get_restore_points(self) -> Optional[list]:
        """List restore points via Get-ComputerRestorePoint (needs admin).

        CreationTime is a DMTF string ("20261023101500.123456-000"), so it is
        converted to ISO text inside PowerShell.
        """
        ps_cmd = (
            "$ErrorActionPreference = 'Stop'; "
            "ConvertTo-Json -Compress -InputObject @(Get-ComputerRestorePoint | "
            "ForEach-Object { [pscustomobject]@{ Description = [string]$_.Description; "
            "CreationTime = [Management.ManagementDateTimeConverter]::ToDateTime($_.CreationTime).ToString('s') } })"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0 or not result.stdout.strip():
                return None

            return _parse_restore_points(result.stdout)
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _build_recovery_summary(self, findings: list) -> str:
        """Build a summary of recovery configuration."""
        summary_parts = []

        winre_status = next(
            (f for f in findings if f.data.get("check") == "winre_enabled"), None
        ) or next((f for f in findings if f.data.get("check") == "winre_disabled"), None)

        restore_status = next(
            (f for f in findings if f.data.get("check") == "system_restore_enabled"),
            None,
        ) or next(
            (f for f in findings if f.data.get("check") == "system_restore_disabled"), None
        )

        restore_points = next(
            (f for f in findings if f.data.get("check") == "restore_points_available"), None
        ) or next((f for f in findings if f.data.get("check") == "no_restore_points"), None)

        if winre_status:
            winre_text = "WinRE: Enabled" if winre_status.data.get("check") == "winre_enabled" else "WinRE: Disabled"
            summary_parts.append(winre_text)

        if restore_status:
            restore_text = (
                "System Restore: Enabled"
                if restore_status.data.get("check") == "system_restore_enabled"
                else "System Restore: Disabled"
            )
            summary_parts.append(restore_text)

        if restore_points:
            if restore_points.data.get("check") == "restore_points_available":
                count = restore_points.data.get("count", 0)
                restore_text = f"Restore Points: {count} available"
            else:
                restore_text = "Restore Points: None"
            summary_parts.append(restore_text)

        if summary_parts:
            return " | ".join(summary_parts) + ". Your system recovery readiness has been assessed."
        else:
            return "Recovery status could not be fully assessed. Check admin privileges."


def _parse_reagentc_output(output: str) -> Optional[dict]:
    r"""Parse English `reagentc /info` output; None when the status line is missing.

    Real layout::

        Windows RE status:         Enabled
        Windows RE location:       \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE
    """
    info = {"enabled": None, "location": None}

    for line in output.splitlines():
        key, sep, value = line.strip().partition(":")
        if not sep:
            continue
        key_l = key.strip().lower()
        value = value.strip()
        if key_l == "windows re status":
            if value.lower() == "enabled":
                info["enabled"] = True
            elif value.lower() == "disabled":
                info["enabled"] = False
        elif key_l == "windows re location" and value:
            info["location"] = value

    if info["enabled"] is None:
        return None
    return info


def _parse_restore_points(json_output: str) -> list:
    """Parse PowerShell JSON output from Get-ComputerRestorePoint."""
    restore_points = []

    if not json_output.strip():
        return restore_points

    try:
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        now = datetime.now()

        for point in data:
            description = point.get("Description", "Unknown")
            creation_time_str = point.get("CreationTime", "")

            try:
                # Parse ISO format datetime
                # PowerShell returns something like "2024-07-05T10:30:45.1234567"
                if "T" in creation_time_str:
                    creation_time = datetime.fromisoformat(creation_time_str.split(".")[0])
                else:
                    creation_time = datetime.strptime(creation_time_str, "%Y-%m-%d %H:%M:%S")

                age_days = (now - creation_time).days
                formatted_time = creation_time.strftime("%Y-%m-%d %H:%M:%S")

                restore_points.append(
                    {
                        "description": description,
                        "creation_time": formatted_time,
                        "age_days": age_days,
                    }
                )
            except (ValueError, AttributeError):
                # If we can't parse the date, skip this entry
                continue

        # Sort by creation time descending (newest first)
        restore_points.sort(key=lambda x: x.get("age_days", float("inf")))

        return restore_points
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return restore_points
