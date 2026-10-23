import json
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
    name = "win_disk_health"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "15s"

    emits_codes = ["integrity.win_disk_health.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get physical disk information
        disk_info = self._get_disk_info()
        if not disk_info:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows did not report the health of your drives (Get-PhysicalDisk "
                    "failed or returned nothing), so drive health was not checked. "
                    "That is not the same as the drives being healthy."
                ),
            )

        # Check for unhealthy disks
        unhealthy_disks = disk_info.get("unhealthy_disks", [])
        if unhealthy_disks:
            for disk in unhealthy_disks:
                findings.append(
                    Finding(
                        title=f"Your {disk['type']} drive is reporting it is unhealthy",
                        description=(
                            f"Your computer's {disk['type']} drive ({disk['size']}) is "
                            f"reporting a health status of {disk['health_status']} ({disk['operational_status']}). "
                            "This can mean the physical drive is failing or has bad "
                            "sectors. \n\n"
                            "What to do: Back up your important files to a cloud service "
                            "or an external drive as soon as possible. If you have a "
                            "warranty, contact the manufacturer. If not, plan to replace "
                            "the drive."
                        ),
                        severity=(
                            Severity.CRITICAL
                            if disk["health_status"].lower() == "unhealthy"
                            else Severity.WARNING
                        ),
                        category=self.category,
                        data={
                            "check": "unhealthy_disk",
                            "disk_type": disk["type"],
                            "health_status": disk["health_status"],
                            "operational_status": disk["operational_status"],
                            "size": disk["size"],
                        },
                    )
                )

        # Check for disk errors in event log
        disk_errors = self._get_disk_errors()
        if disk_errors is None:
            findings.append(
                Finding(
                    title="Couldn't check the Windows event log for drive errors",
                    description=(
                        "The drive-error part of this check could not read the event "
                        "log, so it was not checked. That is not the same as no errors."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_disk_health.couldnt_check",
                    data={"check": "disk_errors_unreadable"},
                )
            )
        elif disk_errors["error_count"] > 0:
            findings.append(
                Finding(
                    title=f"Windows reported {disk_errors['error_count']} disk errors",
                    description=(
                        f"Windows logged {disk_errors['error_count']} drive or file-system "
                        "errors in the last 30 days (from the disk and Ntfs sources). "
                        "That can include an external or USB drive. A few are "
                        "usually minor glitches, but if they keep happening, it can mean "
                        "a drive is wearing out. \n\n"
                        "What to do: If you see this often, back up your important files. "
                        "You can check for more details by opening the Start menu, typing "
                        "'Event Viewer', and looking under 'Windows Logs' > 'System' "
                        "for disk-related entries."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "disk_errors",
                        "error_count": disk_errors["error_count"],
                    },
                )
            )

        # Add informational findings about healthy disks
        healthy_disks = disk_info.get("healthy_disks", [])
        if healthy_disks and not unhealthy_disks:
            # Add summary info about all healthy disks
            disk_summary = ", ".join(
                [f"{disk['count']} {disk['type']}" for disk in healthy_disks]
            )
            total_capacity = disk_info.get("total_capacity", "unknown")

            findings.append(
                Finding(
                    title="Windows reports your disks as healthy",
                    description=(
                        f"Windows reports all physical disks as healthy. Disk configuration: {disk_summary}. "
                        f"Total capacity: {total_capacity}. This is Windows' own health "
                        "status, not a full surface test."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "disks_healthy",
                        "disk_summary": disk_summary,
                        "healthy_disks": healthy_disks,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "unhealthy_disk":
                disk_type = finding.data.get("disk_type")
                health_status = finding.data.get("health_status")
                actions.append(
                    Action(
                        title=f"Disk {disk_type} unhealthy",
                        description=(
                            f"A {disk_type} disk is reporting unhealthy status: {health_status}. "
                            "This may indicate disk failure. "
                            "Recommendations: (1) Back up all data immediately to an external drive. "
                            "(2) Verify backups are readable and complete. "
                            "(3) Do not continue using the device for critical work. "
                            "(4) Contact a qualified technician or manufacturer support "
                            "for disk replacement."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "disk_errors":
                error_count = finding.data.get("error_count", 0)
                actions.append(
                    Action(
                        title=f"Disk errors detected ({error_count} events)",
                        description=(
                            f"Found {error_count} disk-related error events in the System event log. "
                            "Recommendations: (1) Back up important data immediately. "
                            "(2) Run Windows Disk Check (chkdsk) to scan for file system errors. "
                            "(3) Monitor disk health closely for recurring errors. "
                            "(4) If errors persist, prepare for disk replacement."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "disk_info_failed":
                actions.append(
                    Action(
                        title="Unable to assess disk health",
                        description=(
                            "The Get-PhysicalDisk command failed. "
                            "Ensure you have Administrator privileges and run the diagnostic again. "
                            "Try running the following in PowerShell (as Administrator): "
                            "Get-PhysicalDisk | Select-Object MediaType, HealthStatus, OperationalStatus"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "disks_healthy":
                actions.append(
                    Action(
                        title="All disks healthy",
                        description=(
                            "All physical disks are healthy and functioning normally. "
                            "Continue regular backups to protect your data."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_disk_info(self) -> Optional[dict]:
        """Get disk information from PowerShell Get-PhysicalDisk.

        Windows PowerShell 5.1 writes the enum properties (MediaType,
        HealthStatus, OperationalStatus) to JSON as numbers, so they are cast
        to strings in PowerShell.
        """
        ps_cmd = (
            "Get-PhysicalDisk | ForEach-Object { [pscustomobject]@{ "
            "MediaType = [string]$_.MediaType; "
            "HealthStatus = [string]$_.HealthStatus; "
            "OperationalStatus = ((@($_.OperationalStatus) | ForEach-Object { [string]$_ }) -join ','); "
            "Size = [int64]$_.Size } } | ConvertTo-Json -Compress"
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
        info = _parse_disk_info(result.stdout)
        if not (info["healthy_disks"] or info["unhealthy_disks"] or info["unknown_disks"]):
            return None
        return info

    def _get_disk_errors(self) -> Optional[dict]:
        """Count disk / NTFS error events in the System log over the last 30 days.

        None when the log could not be read (as opposed to a count of 0).
        Event IDs: disk 7 (bad block), 11 (controller error), 51 (paging
        error); Ntfs 55 (file system corruption).
        """
        ps_cmd = (
            "try { "
            "$e = @(Get-WinEvent -FilterHashtable @{LogName='System'; "
            "ProviderName='disk','Ntfs'; Id=7,11,51,55; StartTime=(Get-Date).AddDays(-30)} "
            "-ErrorAction Stop); $e.Count "
            "} catch { "
            "if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 0 } else { exit 1 } "
            "}"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        text = result.stdout.strip()
        if not text.isdigit():
            return None
        return {"error_count": int(text)}


_UNHEALTHY_OPERATIONAL = (
    "predictive failure", "failed media", "io error", "lost communication",
    "no media", "not usable", "unrecognized metadata",
)


def _parse_disk_info(json_output: str) -> dict:
    """Parse the JSON the Get-PhysicalDisk query prints."""
    info = {
        "healthy_disks": [],
        "unhealthy_disks": [],
        "unknown_disks": [],
        "total_capacity": "unknown",
    }

    if not json_output.strip():
        return info

    try:
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        disk_counts = {}
        total_bytes = 0

        for disk in data:
            if not isinstance(disk, dict):
                continue
            media_type = str(disk.get("MediaType") or "Unspecified")
            if media_type.lower() in ("unspecified", "0", ""):
                media_type = "Unspecified-type"
            health_status = str(disk.get("HealthStatus") or "")
            operational_status = str(disk.get("OperationalStatus") or "")
            size = disk.get("Size", 0)

            total_bytes += size if isinstance(size, int) else 0

            health_l = health_status.lower()
            op_l = operational_status.lower()
            if health_l in ("warning", "unhealthy") or any(k in op_l for k in _UNHEALTHY_OPERATIONAL):
                info["unhealthy_disks"].append(
                    {
                        "type": media_type,
                        "health_status": health_status or "Unknown",
                        "operational_status": operational_status or "Unknown",
                        "size": _format_bytes(size),
                    }
                )
            elif health_l == "healthy":
                disk_counts[media_type] = disk_counts.get(media_type, 0) + 1
            else:
                # Windows did not report a usable health status for this disk
                info["unknown_disks"].append({"type": media_type, "size": _format_bytes(size)})

        for disk_type, count in disk_counts.items():
            info["healthy_disks"].append({"type": disk_type, "count": count})

        if total_bytes > 0:
            info["total_capacity"] = _format_bytes(total_bytes)

        return info
    except (json.JSONDecodeError, ValueError, KeyError):
        return info


def _format_bytes(bytes_value: int) -> str:
    """Convert bytes to human-readable format."""
    if not isinstance(bytes_value, int) or bytes_value == 0:
        return "Unknown"

    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if bytes_value < 1024:
            return f"{bytes_value:.1f} {unit}"
        bytes_value /= 1024
    return f"{bytes_value:.1f} PB"
