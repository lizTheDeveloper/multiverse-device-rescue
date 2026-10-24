import re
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

# Thresholds
WINSXS_WARNING_THRESHOLD = 5 * 1024**3  # 5 GB for WinSxS component store
TEMP_WARNING_THRESHOLD = 5 * 1024**3  # 5 GB total for temp folders
TOTAL_RECLAIMABLE_WARNING_THRESHOLD = 10 * 1024**3  # 10 GB total


class Module(ModuleBase):
    name = "win_disk_cleanup"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "30s"

    emits_codes = ["performance.win_disk_cleanup.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        not_measured = []

        def _size(label, value):
            """Bytes for a measured folder (0 if absent); counts as not measured when unreadable."""
            if value is None:
                not_measured.append(label)
                return 0
            return value

        # Windows' own figure for the component store (needs administrator rights)
        winsxs_size = _size("the Windows component store (WinSxS)", self._get_winsxs_size())

        wu_cache_size = _size(
            "the Windows Update download cache",
            self._get_directory_size_powershell(r"C:\Windows\SoftwareDistribution\Download"),
        )
        windows_old_size = _size(
            "the old Windows installation (Windows.old)",
            self._get_directory_size_powershell(r"C:\Windows.old"),
        )
        windows_old_exists = windows_old_size > 0
        recycle_bin_size = _size("the Recycle Bin", self._get_recycle_bin_size())
        system_temp_size = _size(
            "C:\\Windows\\Temp",
            self._get_directory_size_powershell(r"C:\Windows\Temp"),
        )
        user_temp_size = _size(
            "your user Temp folder",
            self._get_directory_size_powershell("$env:TEMP"),
        )

        temp_total = system_temp_size + user_temp_size

        # WinSxS is not freeable as a whole (it holds files Windows needs), so it is
        # reported but not added to the total.
        total_reclaimable = (
            wu_cache_size + windows_old_size + recycle_bin_size + temp_total
        )

        # Report WinSxS component store
        if winsxs_size > 0:
            findings.append(
                Finding(
                    title=f"Windows component store is using {_fmt_bytes(winsxs_size)}",
                    description=(
                        "Your computer's component store (C:\\Windows\\WinSxS) is taking "
                        f"up {_fmt_bytes(winsxs_size)} (Windows' own figure for its real size). This folder holds old versions "
                        "of Windows files so you can roll back updates if needed. It "
                        "is normal for this to grow over time. Only part of it can be "
                        "removed, so it is not counted in the total below.\n\n"
                        "What to do: Open Settings > System > Storage > Temporary files, "
                        "check 'Windows Update Cleanup', and click 'Remove files'. This "
                        "safely removes unused old components."
                    ),
                    severity=Severity.INFO,  # several GB is normal for the component store
                    category=self.category,
                    data={
                        "type": "winsxs",
                        "size_bytes": winsxs_size,
                        "size_formatted": _fmt_bytes(winsxs_size),
                    },
                )
            )

        # Report Windows Update cache
        if wu_cache_size > 0:
            findings.append(
                Finding(
                    title=f"Windows Update cache: {_fmt_bytes(wu_cache_size)}",
                    description=(
                        f"Windows Update cache (C:\\Windows\\SoftwareDistribution\\Download) "
                        f"contains {_fmt_bytes(wu_cache_size)} that can be removed after "
                        f"updates are installed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "windows_update",
                        "size_bytes": wu_cache_size,
                        "size_formatted": _fmt_bytes(wu_cache_size),
                    },
                )
            )

        # Report Windows.old folder
        if windows_old_exists:
            findings.append(
                Finding(
                    title=f"Old Windows installation is using {_fmt_bytes(windows_old_size)}",
                    description=(
                        "Your computer has a folder called C:\\Windows.old taking up "
                        f"{_fmt_bytes(windows_old_size)}. This is a backup of your previous "
                        "Windows version, created when you upgraded. It is safe to remove "
                        "if your current Windows is working well.\n\n"
                        "What to do: Open Settings > System > Storage > Temporary files, "
                        "check 'Previous Windows installation(s)', and click 'Remove "
                        "files'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "windows_old",
                        "size_bytes": windows_old_size,
                        "size_formatted": _fmt_bytes(windows_old_size),
                    },
                )
            )

        # Report Recycle Bin
        if recycle_bin_size > 0:
            findings.append(
                Finding(
                    title=f"Recycle Bin: {_fmt_bytes(recycle_bin_size)}",
                    description=(
                        f"Recycle Bin contains {_fmt_bytes(recycle_bin_size)} "
                        f"of deleted files. Permanently delete to reclaim space."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "recycle_bin",
                        "size_bytes": recycle_bin_size,
                        "size_formatted": _fmt_bytes(recycle_bin_size),
                    },
                )
            )

        # Report system temp folder
        if system_temp_size > 0:
            findings.append(
                Finding(
                    title=f"System TEMP directory: {_fmt_bytes(system_temp_size)}",
                    description=(
                        f"System temporary files (C:\\Windows\\Temp) contain "
                        f"{_fmt_bytes(system_temp_size)} of files that can typically be safely removed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "system_temp",
                        "size_bytes": system_temp_size,
                        "size_formatted": _fmt_bytes(system_temp_size),
                    },
                )
            )

        # Report user temp folder
        if user_temp_size > 0:
            findings.append(
                Finding(
                    title=f"User TEMP directory: {_fmt_bytes(user_temp_size)}",
                    description=(
                        f"User temporary files (%TEMP%) contain "
                        f"{_fmt_bytes(user_temp_size)} of files that can typically be safely removed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "user_temp",
                        "size_bytes": user_temp_size,
                        "size_formatted": _fmt_bytes(user_temp_size),
                    },
                )
            )

        # Add total reclaimable space finding
        if total_reclaimable > 0:
            findings.insert(
                0,
                Finding(
                    title=f"Found {_fmt_bytes(total_reclaimable)} of freeable disk space",
                    description=(
                        f"We found {_fmt_bytes(total_reclaimable)} of space you can free "
                        "up. This is the sum of temporary files, the update download cache, "
                        "any old Windows installation, and the Recycle Bin (which holds "
                        "files you deleted, so look before emptying it).\n\n"
                        "What to do: Look at the other cards in this section for specific "
                        "steps to clean up each area."
                    ),
                    severity=Severity.WARNING if total_reclaimable > TOTAL_RECLAIMABLE_WARNING_THRESHOLD else Severity.INFO,
                    category=self.category,
                    data={
                        "type": "total_reclaimable",
                        "size_bytes": total_reclaimable,
                        "size_formatted": _fmt_bytes(total_reclaimable),
                    },
                )
            )

        if not_measured:
            if len(not_measured) == 6:
                return CheckResult(
                    module_name=self.name,
                    supported=False,
                    unsupported_reason=(
                        "None of the cleanup folders could be measured, so nothing was checked."
                    ),
                )
            findings.append(
                Finding(
                    title="Some folders couldn't be measured",
                    description=(
                        "These could not be measured, so they are not in the totals: "
                        + ", ".join(not_measured) + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.win_disk_cleanup.couldnt_check",
                    data={"type": "couldnt_check", "not_measured": not_measured},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            finding_type = finding.data.get("type", "unknown")
            size_str = finding.data.get("size_formatted", "unknown")

            if finding_type == "total_reclaimable":
                actions.append(
                    Action(
                        title="Total reclaimable space report",
                        description=(
                            f"Total: {size_str}. Review individual findings below to understand "
                            f"what can be safely removed. Use Windows Disk Cleanup (cleanmgr.exe) "
                            f"or Storage Sense for automated cleanup."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "winsxs":
                actions.append(
                    Action(
                        title=f"WinSxS component store: {size_str}",
                        description=(
                            f"WinSxS component store ({size_str}) can be cleaned. "
                            f"Run as Administrator: "
                            f"Dism.exe /Online /Cleanup-Image /StartComponentCleanup /ResetBase "
                            f"(can recover several GB on older systems with many updates)"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "windows_update":
                actions.append(
                    Action(
                        title=f"Windows Update cache: {size_str}",
                        description=(
                            f"Windows Update cache ({size_str}) can be safely removed after "
                            f"updates are installed. Use: Disk Cleanup (cleanmgr.exe) or "
                            f"Settings > System > Storage > Temporary files."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "windows_old":
                actions.append(
                    Action(
                        title=f"Windows.old folder: {size_str}",
                        description=(
                            f"Windows.old folder ({size_str}) can be safely deleted. "
                            f"Use: Disk Cleanup (cleanmgr.exe) and select 'Previous Windows installations' "
                            f"or manually delete C:\\Windows.old with admin rights."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "recycle_bin":
                actions.append(
                    Action(
                        title=f"Recycle Bin: {size_str}",
                        description=(
                            f"Recycle Bin ({size_str}) can be emptied. "
                            f"Right-click Recycle Bin on desktop and select 'Empty Recycle Bin'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "system_temp":
                actions.append(
                    Action(
                        title=f"System TEMP directory: {size_str}",
                        description=(
                            f"System TEMP directory ({size_str}) can typically be safely cleaned. "
                            f"Close all applications before deleting. "
                            f"Use: del /q /s C:\\Windows\\Temp\\* (run as Administrator)"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "user_temp":
                actions.append(
                    Action(
                        title=f"User TEMP directory: {size_str}",
                        description=(
                            f"User TEMP directory ({size_str}) can typically be safely cleaned. "
                            f"Close all applications before deleting. "
                            f"Use: del /q /s %TEMP%\\* or Disk Cleanup (cleanmgr.exe)"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_winsxs_size(self) -> int | None:
        """Actual size of the component store from DISM, or None when it can't be read.

        Real output: "Actual Size of Component Store : 6.52 GB". (The "Windows
        Explorer Reported" figure counts hard links twice and is ignored.)
        """
        try:
            result = subprocess.run(
                ["dism.exe", "/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
                capture_output=True,
                text=True,
                timeout=600,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        m = re.search(
            r"Actual Size of Component Store\s*:\s*([\d.,]+)\s*(KB|MB|GB|TB)",
            result.stdout,
            re.IGNORECASE,
        )
        if not m:
            return None
        try:
            number = float(m.group(1).replace(",", ""))
        except ValueError:
            return None
        factor = {"KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}[m.group(2).upper()]
        return int(number * factor)

    def _get_directory_size_powershell(self, path: str) -> int | None:
        """Folder size in bytes; 0 if the folder does not exist; None if it could not be measured."""
        ps = (
            f'$p = "{path}"; '
            "if (-not (Test-Path -LiteralPath $p)) { 'MISSING' } else { "
            "$s = (Get-ChildItem -LiteralPath $p -Recurse -Force -File -ErrorAction SilentlyContinue | "
            "Measure-Object Length -Sum).Sum; if ($s) { [int64]$s } else { 0 } }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        text = result.stdout.strip()
        if text == "MISSING":
            return 0
        return int(text) if text.isdigit() else None

    def _get_recycle_bin_size(self) -> int | None:
        """Recycle Bin size via the Shell; None if it could not be measured."""
        ps = (
            "$shell = New-Object -ComObject Shell.Application; "
            "$bin = $shell.Namespace(10); "
            "if ($bin) { $s = ($bin.Items() | Measure-Object -Property Size -Sum).Sum; "
            "if ($s) { [int64]$s } else { 0 } } else { 'UNAVAILABLE' }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        text = result.stdout.strip()
        if result.returncode != 0 or not text.isdigit():
            return None
        return int(text)


def _fmt_bytes(n: int) -> str:
    """Format bytes as human-readable string."""
    if n is None or n == 0:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
