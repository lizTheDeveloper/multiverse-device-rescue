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
    name = "win_restore_points"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_restore_points.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Reserved space (tells whether System Restore is on for the system drive)
        # and the restore point list. Both need administrator rights.
        storage_info = self._get_restore_storage()
        restore_points = self._get_restore_points()

        if storage_info is None and restore_points is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows' System Restore information could not be read (it needs "
                    "administrator rights), so nothing was checked."
                ),
            )

        if storage_info is not None:
            is_enabled = storage_info["enabled"]
        elif restore_points:
            is_enabled = True
        else:
            is_enabled = None

        if is_enabled is None:
            findings.append(
                Finding(
                    title="We could not check your System Restore status",
                    description=(
                        "We tried to look at your System Restore settings, but the check "
                        "didn't finish, so we can't say whether it is on. "
                        "That isn't the same as it being off.\n\n"
                        "What to do: Type 'Create a restore point' in the Start menu to "
                        "see the settings yourself."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_restore_points.couldnt_check",
                    data={"check": "status_check_failed"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # System Restore off: some new Windows PCs ship that way, so it is only an FYI
        if not is_enabled:
            findings.append(
                Finding(
                    title="System Restore is turned off",
                    description=(
                        "No space is reserved for restore points on your main drive, so "
                        "System Restore is off for it. Some new Windows PCs ship this way. "
                        "System Restore is a built-in safety net that saves snapshots of your "
                        "system so you can roll back after a bad update; it does not replace "
                        "backups.\n\n"
                        "What to do: Search for 'Create a restore point' in the Start "
                        "menu. Click 'Configure' next to your main drive and select 'Turn "
                        "on system protection'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "restore_disabled"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        if restore_points is None:
            findings.append(
                Finding(
                    title="Couldn't read the list of restore points",
                    description=(
                        "System Restore is on, but the list of restore points could not be read, "
                        "so their number and age were not checked."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_restore_points.couldnt_check",
                    data={"check": "points_unreadable"},
                )
            )
        elif not restore_points:
            findings.append(
                Finding(
                    title="System Restore is on, but no snapshots exist yet",
                    description=(
                        "System Restore is enabled, but there are no saved snapshots (restore "
                        "points) right now. Windows creates them before updates and installs, "
                        "so this is normal on a freshly set-up PC.\n\n"
                        "What to do: Search for 'Create a restore point' in the Start "
                        "menu, click 'Create', and name it 'Checkup' to make a fresh snapshot."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "no_restore_points"},
                )
            )
            restore_points = []

        # Check if the most recent restore point is too old (>30 days)
        if restore_points:
            latest_point = restore_points[0]
            point_date = latest_point.get("date")
            if point_date:
                try:
                    age_days = (datetime.now() - point_date).days
                    if age_days > 30:
                        findings.append(
                            Finding(
                                title=(
                                    f"Your latest System Restore snapshot is {age_days} days old"
                                ),
                                description=(
                                    "Your most recent System Restore snapshot is from "
                                    f"{age_days} days ago. If you have installed updates "
                                    "or changed settings since then, this snapshot might "
                                    "not help you recover if something breaks today. "
                                    "\n\n"
                                    "What to do: Search for 'Create a restore point' "
                                    "in the Start menu, click 'Create', and name it 'Checkup' "
                                    "to make a fresh snapshot."
                                ),
                                severity=Severity.INFO,
                                category=self.category,
                                data={
                                    "check": "old_restore_point",
                                    "days_old": age_days,
                                    "date": point_date.isoformat(),
                                },
                            )
                        )
                except (TypeError, ValueError):
                    pass

        # Space Windows reserves for restore points on the system drive
        if storage_info and storage_info.get("max_space"):
            findings.append(
                Finding(
                    title="System Restore storage",
                    description=(
                        f"System Restore is using {storage_info.get('used_space', 'an unknown amount')} "
                        f"of the {storage_info['max_space']} Windows may use for restore points on "
                        "your main drive."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "restore_storage", **storage_info},
                )
            )

        # Add informational finding about available restore points
        if restore_points:
            point_list = ", ".join(
                [
                    f"{rp.get('description', 'Unknown')} ({rp.get('date', 'Unknown').strftime('%Y-%m-%d') if rp.get('date') else 'Unknown'})"
                    for rp in restore_points[:5]
                ]
            )
            findings.append(
                Finding(
                    title=f"System Restore is on ({len(restore_points)} points)",
                    description=(
                        f"System Restore is active and protecting your system. "
                        f"Recent restore points: {point_list}. "
                        f"You can use these to recover your system if needed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "restore_points_available",
                        "point_count": len(restore_points),
                        "points": [
                            {
                                "description": rp.get("description"),
                                "date": rp.get("date").isoformat() if rp.get("date") else None,
                            }
                            for rp in restore_points
                        ],
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "restore_disabled":
                actions.append(
                    Action(
                        title="System Restore is disabled",
                        description=(
                            "System Restore is not enabled, leaving your system vulnerable to data loss. "
                            "To enable System Restore: "
                            "(1) Right-click 'This PC' and select Properties. "
                            "(2) Click 'System Protection' or 'Advanced system settings'. "
                            "(3) Click 'System Protection' tab. "
                            "(4) Select your drive and click 'Configure'. "
                            "(5) Check 'Turn on system protection' and click OK. "
                            "Alternatively, use PowerShell (as Administrator): "
                            "Enable-ComputerRestore -Drive 'C:\\'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_restore_points":
                actions.append(
                    Action(
                        title="No restore points available",
                        description=(
                            "System Restore is enabled but no restore points have been created yet. "
                            "Windows should create automatic restore points on schedule, but you can "
                            "manually create one now: "
                            "(1) Search for 'Create a restore point' in Windows. "
                            "(2) Click 'Create' in the System Protection tab. "
                            "(3) Enter a description (e.g., 'Before installing updates'). "
                            "(4) Click 'Create' and wait for completion. "
                            "You can also use PowerShell (as Administrator): "
                            "Checkpoint-Computer -Description 'Manual restore point'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "old_restore_point":
                days_old = finding.data.get("days_old", "unknown")
                actions.append(
                    Action(
                        title=f"Latest restore point is {days_old} days old",
                        description=(
                            f"Your most recent restore point is {days_old} days old. "
                            "Consider creating a fresh restore point, especially after installing updates "
                            "or making major system changes. "
                            "To create a new restore point: "
                            "(1) Search for 'Create a restore point' in Windows. "
                            "(2) Click 'Create' in the System Protection tab. "
                            "(3) Enter a description for the restore point. "
                            "(4) Click 'Create' and wait for completion."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "restore_storage":
                actions.append(
                    Action(
                        title="System Restore disk allocation",
                        description=(
                            f"Windows may use {finding.data.get('max_space', 'an unknown amount')} "
                            f"for restore points and is using {finding.data.get('used_space', 'an unknown amount')}. "
                            "To adjust System Restore storage: "
                            "(1) Right-click 'This PC' and select Properties. "
                            "(2) Click 'Advanced system settings'. "
                            "(3) Click 'System Protection' tab. "
                            "(4) Select your drive and click 'Configure'. "
                            "(5) Adjust the disk space slider as needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "restore_points_available":
                point_count = finding.data.get("point_count", 0)
                actions.append(
                    Action(
                        title=f"System Restore is healthy with {point_count} restore point(s)",
                        description=(
                            f"System Restore is enabled and protecting your system with {point_count} available restore point(s). "
                            "Your system is well-protected. Continue to make regular backups in addition to System Restore "
                            "for comprehensive data protection."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "status_check_failed":
                actions.append(
                    Action(
                        title="Unable to check System Restore status",
                        description=(
                            "The System Restore status check failed. "
                            "Ensure you have Administrator privileges and run the diagnostic again. "
                            "You can also manually check System Restore: "
                            "(1) Search for 'Create a restore point' in Windows. "
                            "(2) The System Protection tab shows the status of each drive. "
                            "Or use PowerShell (as Administrator): Get-ComputerRestorePoint | Select-Object SequenceNumber, CreationTime, Description."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_restore_points(self) -> Optional[list]:
        """List restore points, newest first; [] if none, None if it could not be read.

        CreationTime is a DMTF string ("20261023101500.123456-000"), so it is
        converted to ISO text inside PowerShell.
        """
        ps_cmd = (
            "$ErrorActionPreference = 'Stop'; "
            "ConvertTo-Json -Compress -InputObject @(Get-ComputerRestorePoint | "
            "ForEach-Object { [pscustomobject]@{ SequenceNumber = $_.SequenceNumber; "
            "Description = [string]$_.Description; "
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
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        return _parse_restore_points(result.stdout) or []

    def _get_restore_storage(self) -> Optional[dict]:
        r"""Space reserved for restore points on C:, from `vssadmin list shadowstorage`.

        {"enabled": False} when Windows lists no association for C: (System
        Protection off); None if vssadmin could not be read (needs admin).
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
        blocks = re.split(r"(?=^\s*For volume:)", out, flags=re.MULTILINE | re.IGNORECASE)
        for block in blocks:
            if re.match(r"\s*For volume:\s*\(C:\)", block, re.IGNORECASE):
                used = re.search(r"Used Shadow Copy Storage space:\s*([^\n(]+?)\s*(?:\(|$)", block, re.MULTILINE)
                mx = re.search(r"Maximum Shadow Copy Storage space:\s*([^\n(]+?)\s*(?:\(|$)", block, re.MULTILINE)
                return {
                    "enabled": True,
                    "used_space": used.group(1).strip() if used else None,
                    "max_space": mx.group(1).strip() if mx else None,
                }
        if "no items found" in out.lower() or "for volume:" in out.lower():
            return {"enabled": False}
        return None


def _parse_restore_points(json_output: str) -> Optional[list]:
    """Parse PowerShell JSON output from Get-ComputerRestorePoint."""
    if not json_output.strip():
        return None

    try:
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        restore_points = []
        for point in data:
            try:
                # Parse the creation time string
                creation_time_str = point.get("CreationTime", "")
                if creation_time_str:
                    # PowerShell returns datetime in ISO format with Z suffix
                    # Remove timezone info to match datetime.now() (which is naive)
                    dt = datetime.fromisoformat(
                        creation_time_str.replace("Z", "+00:00")
                    )
                    # Convert to naive datetime by removing timezone
                    creation_time = dt.replace(tzinfo=None)
                else:
                    creation_time = None

                restore_points.append(
                    {
                        "sequence_number": point.get("SequenceNumber"),
                        "date": creation_time,
                        "description": point.get("Description", "Unknown"),
                    }
                )
            except (ValueError, TypeError):
                continue

        # Sort by date descending (most recent first)
        restore_points.sort(
            key=lambda x: x["date"] if x["date"] else datetime.min,
            reverse=True,
        )
        return restore_points if restore_points else None
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return None


def _format_bytes(bytes_value: int) -> str:
    """Convert bytes to human-readable format."""
    if not isinstance(bytes_value, int) or bytes_value == 0:
        return "Unknown"

    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if bytes_value < 1024:
            return f"{bytes_value:.1f} {unit}"
        bytes_value /= 1024
    return f"{bytes_value:.1f} PB"
