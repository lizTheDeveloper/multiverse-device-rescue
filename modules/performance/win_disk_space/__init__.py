import json
import subprocess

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

WARNING_THRESHOLD = 0.80
CRITICAL_THRESHOLD = 0.95


class Module(ModuleBase):
    name = "win_disk_space"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 80
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        drives = self._get_drives()
        if drives is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows would not report the drives' free space, so disk space "
                    "was not checked. That is not the same as plenty of room."
                ),
            )
        for caption, size, free in drives:
            if size == 0:
                continue
            used = size - free
            used_pct = used / size
            if used_pct >= CRITICAL_THRESHOLD:
                findings.append(
                    self._make_finding(caption, size, used, free, used_pct, Severity.CRITICAL)
                )
            elif used_pct >= WARNING_THRESHOLD:
                findings.append(
                    self._make_finding(caption, size, used, free, used_pct, Severity.WARNING)
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            actions.append(
                Action(
                    title=f"Disk space report for {finding.data.get('caption', 'unknown')}",
                    description=(
                        f"Drive is {finding.data.get('used_pct_str', '?')} full. "
                        f"Free: {_fmt_bytes(finding.data.get('free_bytes', 0))}. "
                        "Consider running Disk Cleanup (cleanmgr.exe) to free space."
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    def _get_drives(self) -> list[tuple[str, int, int]] | None:
        """Fixed drives as (letter, size, free), or None if Windows would not say.

        ``wmic`` was removed from current Windows 11, so this asks CIM for local
        fixed disks (DriveType 3). An empty list is a real "no fixed drives".
        """
        ps = (
            "ConvertTo-Json -InputObject @(Get-CimInstance Win32_LogicalDisk "
            "-Filter 'DriveType=3' | Select-Object DeviceID, Size, FreeSpace)"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict):
            data = [data]
        drives = []
        for row in data if isinstance(data, list) else []:
            try:
                drives.append((str(row["DeviceID"]), int(row["Size"] or 0), int(row["FreeSpace"] or 0)))
            except (KeyError, TypeError, ValueError):
                continue
        return drives

    def _make_finding(
        self, caption: str, size: int, used: int, free: int, used_pct: float, severity: Severity
    ) -> Finding:
        return Finding(
            title=f"Drive {caption} is {used_pct:.0%} full",
            description=(
                f"Your {caption} drive is {used_pct:.0%} full, with {_fmt_bytes(free)} "
                f"of space left. Currently, {_fmt_bytes(used)} of {_fmt_bytes(size)} is "
                "being used.\n\n"
                "When a drive gets very full, your computer may slow down or stop saving "
                "new files.\n\n"
                "What to do: Open the Start menu, type 'Disk Cleanup', and select the "
                "drive to remove temporary files safely."
            ),
            severity=severity,
            category=self.category,
            data={
                "caption": caption,
                "used_pct": used_pct,
                "used_pct_str": f"{used_pct:.0%}",
                "free_bytes": free,
                "total_bytes": size,
            },
        )


def _parse_logicaldisk_output(output: str) -> list[tuple[str, int, int]]:
    """Parse `wmic logicaldisk get size,freespace,caption` table output.

    `wmic ... get` sorts columns alphabetically regardless of the order
    fields were requested in, so the header is always::

        Caption  FreeSpace     Size
        C:       107374182400  256060514304
        D:       53687091200   107374182400
    """
    drives: list[tuple[str, int, int]] = []
    lines = [line for line in output.splitlines() if line.strip()]
    if len(lines) < 2:
        return drives
    for line in lines[1:]:
        parts = line.split()
        if len(parts) != 3:
            continue
        caption, free_str, size_str = parts
        try:
            free = int(free_str)
            size = int(size_str)
        except ValueError:
            continue
        drives.append((caption, size, free))
    return drives


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
