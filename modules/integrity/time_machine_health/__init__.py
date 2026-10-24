import shutil
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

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
    name = "time_machine_health"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "15s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check if backup destination is configured (CRITICAL if not)
        destination_info, destination_error = self._get_destination_info()
        if destination_error:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    f"Couldn't read the Time Machine settings ({destination_error}), "
                    "so backups were not checked. This is not the same as having no "
                    "backups; open System Settings > General > Time Machine to look."
                ),
            )
        if destination_info is None:
            findings.append(
                Finding(
                    title="No Time Machine backup destination is set up",
                    description=(
                        "Your Mac is not currently set up to make automatic backups. This "
                        "means that if your computer breaks or you accidentally delete "
                        "files, you may not be able to get them back.\n\n"
                        "What to do: Plug in an external drive, open System Settings > "
                        "General > Time Machine, click Add Backup Disk, and choose it."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "no_destination_configured"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Check if destination is connected
        is_network = (destination_info.get("kind") or "").lower() == "network"
        # A NAS or Time Capsule is only mounted while a backup runs, so "not
        # mounted" is normal for it; it is judged by its last backup date instead.
        if not destination_info.get("connected", False) and not is_network:
            findings.append(
                Finding(
                    title=(
                        f"Your backup drive '{destination_info.get('name') or 'unnamed'}' "
                        "is not connected"
                    ),
                    description=(
                        "Time Machine is set up to use this drive, but it is currently "
                        "unplugged or not powered on. Your computer is not making backups "
                        "right now.\n\n"
                        "What to do: Plug your backup drive back in. Backups will resume "
                        "automatically once it is connected."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "destination_disconnected", "destination": destination_info},
                )
            )

        # Check available space on destination
        bytes_available = destination_info.get("bytes_available")
        bytes_total = destination_info.get("bytes_total")
        if bytes_available is not None and bytes_total is not None and bytes_total > 0:
            percent_free = (bytes_available / bytes_total) * 100
            if percent_free < 10:
                findings.append(
                    Finding(
                        title=f"Your backup drive is almost full ({percent_free:.1f}% free)",
                        description=(
                            "Your backup drive is nearly full. Time Machine makes room "
                            "by deleting your oldest backups, so you keep less history "
                            "the fuller it gets.\n\n"
                            "What to do: Nothing urgent. If you want to keep older versions "
                            "of your files, move to a larger backup drive."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "low_destination_space",
                            "percent_free": percent_free,
                            "bytes_available": bytes_available,
                            "bytes_total": bytes_total,
                        },
                    )
                )
            else:
                # INFO level for good space status
                findings.append(
                    Finding(
                        title=f"Backup destination has {percent_free:.1f}% free space",
                        description=f"Available: {self._format_bytes(bytes_available)} / {self._format_bytes(bytes_total)}",
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "destination_space_ok",
                            "percent_free": percent_free,
                            "bytes_available": bytes_available,
                            "bytes_total": bytes_total,
                        },
                    )
                )

        # Check last backup date
        reachable = destination_info.get("connected") or is_network
        last_backup = self._get_last_backup() if reachable else None
        if last_backup is None and is_network:
            last_backup = self._get_last_snapshot_date()
        if not reachable:
            pass  # the drive is unplugged: the "not connected" finding above covers it
        elif last_backup is not None:
            days_since = (datetime.now() - last_backup).days
            if days_since > 7:
                findings.append(
                    Finding(
                        title=f"It has been {days_since} days since your last backup",
                        description=(
                            f"Your last backup was on {last_backup.strftime('%Y-%m-%d %H:%M:%S')}. "
                            "Backups should happen regularly to keep your data safe. "
                            "If your drive is connected, check why it is not running.\n\n"
                            "What to do: Open System Settings > General > Time Machine to ensure "
                            "backups are turned on and the drive is selected."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "backup_stale",
                            "last_backup": last_backup.isoformat(),
                            "days_since": days_since,
                        },
                    )
                )
            else:
                # INFO level for recent backup
                findings.append(
                    Finding(
                        title="Last backup is recent",
                        description=f"Last backup: {last_backup.strftime('%Y-%m-%d %H:%M:%S')} ({days_since} days ago)",
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "backup_current",
                            "last_backup": last_backup.isoformat(),
                            "days_since": days_since,
                        },
                    )
                )
        else:
            findings.append(
                Finding(
                    title="We could not check your last backup date",
                    description=(
                        "We could not read the history of your backups, so we do not know "
                        "when the last one happened. That is not the same as there being "
                        "no recent backup.\n\n"
                        "What to do: Open System Settings > General > Time Machine to "
                        "check the status."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "backup_date_unknown"},
                )
            )

        # Check if backup is currently running
        backup_running = self._check_backup_running()
        if backup_running is True:
            findings.append(
                Finding(
                    title="Time Machine backup is currently running",
                    description="A backup operation is in progress.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "backup_running"},
                )
            )

        # Check for recent backup errors in system log
        has_errors = self._check_recent_errors()
        if has_errors:
            findings.append(
                Finding(
                    title="Time Machine reported recent backup errors",
                    description=(
                        "Your Mac's backup system has reported errors recently. This usually "
                        "means a backup did not finish completely. \n\n"
                        "What to do: Open System Settings > General > Time Machine to see if there "
                        "are any specific messages about the backup drive."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "recent_errors"},
                )
            )

        # Add destination info if available
        if destination_info is not None:
            findings.append(
                Finding(
                    title="Time Machine destination info",
                    description=f"Destination: {destination_info.get('name') or 'unnamed'} ({destination_info.get('kind') or 'type not reported'})",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "destination_info", "destination": destination_info},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "no_destination_configured":
                actions.append(
                    Action(
                        title="Configure Time Machine backup destination",
                        description=(
                            "Open System Settings > General > Time Machine, "
                            "click 'Select Backup Disk', and choose an external drive or network destination. "
                            "Your data is at risk without a backup."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "destination_disconnected":
                dest_name = finding.data.get("destination", {}).get("name", "backup disk")
                actions.append(
                    Action(
                        title=f"Reconnect '{dest_name}'",
                        description=f"Connect the Time Machine backup disk '{dest_name}' to resume automatic backups.",
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "low_destination_space":
                actions.append(
                    Action(
                        title="Free up space on Time Machine destination",
                        description=(
                            "The backup drive is running low on space. Connect an external drive with more capacity, "
                            "or delete old backups in Time Machine settings to make room for new ones."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "backup_stale":
                actions.append(
                    Action(
                        title="Trigger manual Time Machine backup",
                        description=(
                            "Click the Time Machine icon in the menu bar and select 'Back Up Now' "
                            "to create an immediate backup."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "backup_date_unknown":
                actions.append(
                    Action(
                        title="Check Time Machine configuration",
                        description=(
                            "Open System Settings > General > Time Machine to verify backup "
                            "destination and backup history."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "recent_errors":
                actions.append(
                    Action(
                        title="Review Time Machine error logs",
                        description=(
                            "Open Console.app and search for 'Time Machine' to review recent backup errors. "
                            "Common issues include destination disconnection or insufficient permissions."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_destination_info(self) -> tuple[dict | None, str | None]:
        """Read `tmutil destinationinfo`.

        Returns (info, error). info is None with error None when tmutil says no
        destination is configured ("tmutil: No destinations configured.");
        error is a short plain reason when tmutil could not be read at all.
        """
        try:
            result = subprocess.run(
                ["tmutil", "destinationinfo"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
        except subprocess.TimeoutExpired:
            return None, "tmutil took too long"
        except (OSError, subprocess.SubprocessError):
            return None, "tmutil couldn't be run"
        text = (result.stdout or "") + (result.stderr or "")
        if "no destinations configured" in text.lower():
            return None, None
        if result.returncode != 0 or not result.stdout.strip():
            return None, "tmutil failed"
        info = self._parse_destination_info(result.stdout)
        if info is None:
            return None, "tmutil's answer wasn't understood"
        return info, None

    def _parse_destination_info(self, output: str) -> dict | None:
        """Parse tmutil destinationinfo output.

        Real layout, one block per destination between '====' lines:
            Name          : Backup Drive
            Kind          : Local
            Mount Point   : /Volumes/Backup Drive      (only while it is plugged in)
            ID            : 9F5ABDA2-...
        """
        blocks = []
        current: dict = {}
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("===="):
                if current:
                    blocks.append(current)
                current = {}
                continue
            if ":" in line:
                key, value = line.split(":", 1)
                current[key.strip().lower()] = value.strip()
        if current:
            blocks.append(current)
        blocks = [b for b in blocks if "name" in b or "id" in b]
        if not blocks:
            return None
        # Prefer a destination that is plugged in
        block = next((b for b in blocks if b.get("mount point")), blocks[0])
        info = {
            "name": block.get("name"),
            "kind": block.get("kind"),
            "id": block.get("id"),
            "connected": bool(block.get("mount point")),
        }
        mount = block.get("mount point")
        if mount:
            info["mount_point"] = mount
            try:
                usage = shutil.disk_usage(mount)
                info["bytes_total"] = usage.total
                info["bytes_available"] = usage.free
            except OSError:
                pass  # space unknown: no space finding is made
        return info

    def _get_last_snapshot_date(self) -> datetime | None:
        """Newest SnapshotDates entry in Time Machine's preferences (no mount needed)."""
        try:
            result = subprocess.run(
                ["defaults", "read", "/Library/Preferences/com.apple.TimeMachine", "Destinations"],
                capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        import re
        dates = re.findall(r'"?(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', result.stdout)
        if not dates:
            return None
        try:
            return max(datetime.strptime(d, "%Y-%m-%d %H:%M:%S") for d in dates)
        except ValueError:
            return None

    def _get_last_backup(self) -> datetime | None:
        """Get the date of the last backup using tmutil latestbackup."""
        try:
            result = subprocess.run(
                ["tmutil", "latestbackup"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
            if result.returncode == 0 and result.stdout.strip():
                path = result.stdout.strip()
                try:
                    backup_path = Path(path)
                    stat = backup_path.stat()
                    return datetime.fromtimestamp(stat.st_mtime)
                except (OSError, ValueError):
                    pass
            return None
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None

    def _check_backup_running(self) -> bool | None:
        """Check if backup is currently running via tmutil status."""
        try:
            result = subprocess.run(
                ["tmutil", "status"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
            if result.returncode == 0 and result.stdout.strip():
                output = result.stdout.strip()
                return "Running" in output or "backing up" in output.lower()
            return None
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None

    def _check_recent_errors(self) -> bool:
        """Check for backup errors in system log from last 24 hours."""
        try:
            result = subprocess.run(
                [
                    "log",
                    "show",
                    "--predicate",
                    'subsystem == "com.apple.TimeMachine"',
                    "--last",
                    "24h",
                    "--style",
                    "compact",
                ],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
            if result.returncode == 0 and result.stdout.strip():
                # Check if any line contains error keywords
                output = result.stdout.lower()
                error_keywords = ["error", "failed", "failure", "exception"]
                return any(keyword in output for keyword in error_keywords)
            return False
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return False

    def _format_bytes(self, bytes_value: int) -> str:
        """Format bytes to human-readable format."""
        for unit in ["B", "KB", "MB", "GB", "TB"]:
            if bytes_value < 1024:
                return f"{bytes_value:.1f} {unit}"
            bytes_value /= 1024
        return f"{bytes_value:.1f} PB"
