import os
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
WU_CACHE_WARNING_THRESHOLD = 1 * 1024**3  # 1 GB for Windows Update cache
TOTAL_RECLAIMABLE_WARNING_THRESHOLD = 5 * 1024**3  # 5 GB total


class Module(ModuleBase):
    name = "win_temp_files"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "15s"

    emits_codes = ["performance.win_temp_files.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []


        # Measure each location (None = could not be measured)
        sizes = {
            "windows_update": self._get_directory_size_powershell(
                r"%windir%\SoftwareDistribution\Download"
            ),
            "installer_cache": self._get_directory_size_powershell(r"%windir%\Installer"),
            "prefetch": self._get_directory_size_powershell(r"%windir%\Prefetch"),
            "user_temp": self._get_directory_size_powershell(r"%LOCALAPPDATA%\Temp"),
            "recycle_bin": self._get_recycle_bin_size(),
        }
        labels = {
            "windows_update": "the Windows Update download folder",
            "installer_cache": "the Windows Installer folder",
            "prefetch": "the Prefetch folder",
            "user_temp": "your temporary files folder",
            "recycle_bin": "the Recycle Bin",
        }
        not_measured = [labels[k] for k, v in sizes.items() if v is None]
        if all(v is None for v in sizes.values()):
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "None of the temporary-file folders could be measured, so they were "
                    "not checked. That is not the same as a clean result."
                ),
            )
        wu_cache_size = sizes["windows_update"] or 0
        installer_cache_size = sizes["installer_cache"] or 0
        prefetch_size = sizes["prefetch"] or 0
        user_temp_size = sizes["user_temp"] or 0
        recycle_bin_size = sizes["recycle_bin"] or 0

        # The Installer folder and Prefetch are not clutter to clear (see below),
        # so they are listed but not counted as space you can free up.
        total_reclaimable = wu_cache_size + user_temp_size + recycle_bin_size

        # Report each location's size
        if wu_cache_size > 0:
            findings.append(
                Finding(
                    title=f"Windows Update files are taking up {_fmt_bytes(wu_cache_size)}",
                    description=(
                        "Your computer keeps a copy of Windows Update files in the folder "
                        "C:\\Windows\\SoftwareDistribution\\Download. Right now, these "
                        f"files take up {_fmt_bytes(wu_cache_size)}. This is normal, but "
                        "if the number is large, it can slow down your disk.\n\n"
                        "What to do: You can safely remove these files. Open Settings, "
                        "go to System > Storage, and click on 'Temporary files'. Check "
                        "the box for 'Windows Update Cleanup' and click 'Remove files'."
                    ),
                    severity=Severity.WARNING if wu_cache_size > WU_CACHE_WARNING_THRESHOLD else Severity.INFO,
                    category=self.category,
                    data={
                        "type": "windows_update",
                        "size_bytes": wu_cache_size,
                        "size_formatted": _fmt_bytes(wu_cache_size),
                    },
                )
            )

        if installer_cache_size > 0:
            findings.append(
                Finding(
                    title=f"Windows Installer folder: {_fmt_bytes(installer_cache_size)}",
                    description=(
                        f"The Windows Installer folder (C:\\Windows\\Installer) holds "
                        f"{_fmt_bytes(installer_cache_size)}. Windows needs these files to "
                        "repair, update or uninstall the programs you have installed, so "
                        "do not delete them by hand. It is not counted in the space you "
                        "can free up."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "installer_cache",
                        "size_bytes": installer_cache_size,
                        "size_formatted": _fmt_bytes(installer_cache_size),
                    },
                )
            )

        if prefetch_size > 0:
            findings.append(
                Finding(
                    title=f"App startup data: {_fmt_bytes(prefetch_size)}",
                    description=(
                        f"The Prefetch folder (C:\\Windows\\Prefetch) holds "
                        f"{_fmt_bytes(prefetch_size)} of data that helps apps start faster. "
                        "Windows manages it itself and rebuilds it as you use apps, so "
                        "there is no need to clear it."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "prefetch",
                        "size_bytes": prefetch_size,
                        "size_formatted": _fmt_bytes(prefetch_size),
                    },
                )
            )

        if user_temp_size > 0:
            findings.append(
                Finding(
                    title=f"Your temporary files: {_fmt_bytes(user_temp_size)}",
                    description=(
                        f"User temporary files (%LOCALAPPDATA%\\Temp) contain "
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

        # Add total reclaimable space finding
        if total_reclaimable > 0:
            findings.insert(
                0,
                Finding(
                    title=f"You can free up {_fmt_bytes(total_reclaimable)} of space",
                    description=(
                        "We checked several folders where your computer stores temporary "
                        f"files and found {_fmt_bytes(total_reclaimable)} of space that "
                        "is not being used. Cleaning these up can help your computer "
                        "run smoother, especially if your hard drive is getting full.\n\n"
                        "What to do: Open Settings, go to System > Storage, and click "
                        "on 'Temporary files'. Review the list and click 'Remove files' "
                        "to clear them."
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
            findings.append(
                Finding(
                    title="Some folders could not be measured",
                    description=(
                        "These could not be measured, so they are not included above: "
                        + ", ".join(not_measured)
                        + ". That is not the same as them being empty."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.win_temp_files.couldnt_check",
                    data={"type": "couldnt_check", "not_measured": not_measured},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            finding_type = finding.data.get("type", "unknown")
            size_str = finding.data.get("size_formatted", "0 B")

            if finding_type == "total_reclaimable":
                actions.append(
                    Action(
                        title="Total recoverable space report",
                        description=(
                            f"Total: {size_str}. Review individual findings below to understand "
                            f"what can be safely removed. Use Windows Disk Cleanup (cleanmgr.exe) "
                            f"or Storage Sense for automated cleanup."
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
            elif finding_type == "installer_cache":
                actions.append(
                    Action(
                        title=f"Windows Installer folder: {size_str}",
                        description=(
                            f"The Windows Installer folder ({size_str}) is needed to repair, "
                            f"update and uninstall installed programs. Do not delete files "
                            f"from it by hand. Nothing to do."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "prefetch":
                actions.append(
                    Action(
                        title=f"Prefetch directory: {size_str}",
                        description=(
                            f"Windows manages the Prefetch folder ({size_str}) itself and "
                            f"rebuilds it as you use apps. There is no need to clear it."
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

        return FixResult(module_name=self.name, actions=actions)

    def _get_directory_size_powershell(self, path: str) -> int | None:
        """Size in bytes of the files under a folder, or None if it could not be measured.

        ``path`` may hold %ENV% variables; they are expanded by PowerShell. (A
        single-quoted ``'$env:TEMP'`` is never expanded, so that always measured
        a folder that does not exist and read 0.) A folder that does not exist
        is 0; a folder that exists but could not be read is None.
        """
        # The path reaches PowerShell through the environment, never the
        # command text, so no character in it can end a string early.
        script = (
            "$p = [Environment]::ExpandEnvironmentVariables($env:RC_DIR_PATH); "
            "if (-not (Test-Path -LiteralPath $p)) { 0 } else { "
            "$e = $null; "
            "$s = (Get-ChildItem -LiteralPath $p -Recurse -Force -File "
            "-ErrorAction SilentlyContinue -ErrorVariable e | "
            "Measure-Object Length -Sum).Sum; "
            "if ($e -and -not $s) { exit 3 } elseif ($s) { [int64]$s } else { 0 } }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=45,
                stdin=subprocess.DEVNULL,
                env={**os.environ, "RC_DIR_PATH": path},
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        try:
            return int(float(result.stdout.strip() or "0"))
        except ValueError:
            return None

    def _get_recycle_bin_size(self) -> int | None:
        """Recycle Bin size in bytes, or None if it could not be measured."""
        script = (
            "$shell = New-Object -ComObject Shell.Application; "
            "$recycleBin = $shell.Namespace(10); "
            "if ($recycleBin) { "
            "$s = ($recycleBin.Items() | Measure-Object -Property Size -Sum).Sum; "
            "if ($s) { [int64]$s } else { 0 } "
            "} else { exit 3 }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        try:
            return int(float(result.stdout.strip() or "0"))
        except ValueError:
            return None


def _fmt_bytes(n: int) -> str:
    """Format bytes as human-readable string."""
    if n is None or n == 0:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
