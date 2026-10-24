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

WARNING_THRESHOLD = 1 * 1024**3  # 1 GB


class Module(ModuleBase):
    name = "win_temp_cleanup"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 70
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["performance.win_temp_cleanup.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []


        # Measure each location (None = could not be measured)
        sizes = {
            "user_temp": self._get_directory_size_powershell(r"%TEMP%"),
            "windows_temp": self._get_directory_size_powershell(r"%windir%\Temp"),
            "windows_update": self._get_directory_size_powershell(
                r"%windir%\SoftwareDistribution\Download"
            ),
            "recycle_bin": self._get_recycle_bin_size(),
            "prefetch": self._get_directory_size_powershell(r"%windir%\Prefetch"),
        }
        labels = {
            "user_temp": "your temporary files folder",
            "windows_temp": "the system temporary folder",
            "windows_update": "the Windows Update download folder",
            "recycle_bin": "the Recycle Bin",
            "prefetch": "the Prefetch folder",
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
        temp_size = sizes["user_temp"] or 0
        windows_temp_size = sizes["windows_temp"] or 0
        windows_update_size = sizes["windows_update"] or 0
        recycle_bin_size = sizes["recycle_bin"] or 0
        prefetch_size = sizes["prefetch"] or 0

        # Prefetch is listed but not counted: Windows manages it and rebuilds it.
        total_reclaimable = (
            temp_size + windows_temp_size + windows_update_size + recycle_bin_size
        )

        # Create findings for each location
        if temp_size > 0:
            findings.append(
                Finding(
                    title=f"Your temporary files folder is using {_fmt_bytes(temp_size)}",
                    description=(
                        "Your personal temporary files folder (%TEMP%) is holding onto "
                        f"{_fmt_bytes(temp_size)} of old data. These are leftovers from "
                        "apps and are safe to remove.\n\n"
                        "What to do: Open Settings > System > Storage, then click on "
                        "'Temporary files' and select them to remove."
                    ),
                    severity=Severity.WARNING if temp_size > WARNING_THRESHOLD else Severity.INFO,
                    category=self.category,
                    data={
                        "type": "user_temp",
                        "size_bytes": temp_size,
                        "size_formatted": _fmt_bytes(temp_size),
                    },
                )
            )

        if windows_temp_size > 0:
            findings.append(
                Finding(
                    title=f"System temporary files are using {_fmt_bytes(windows_temp_size)}",
                    description=(
                        "Windows keeps a system-wide temporary folder (C:\\Windows\\Temp) "
                        f"that is currently using {_fmt_bytes(windows_temp_size)}. These "
                        "are safe to delete and help free up space.\n\n"
                        "What to do: Open Settings > System > Storage, then click on "
                        "'Temporary files' and select them to remove."
                    ),
                    severity=Severity.WARNING if windows_temp_size > WARNING_THRESHOLD else Severity.INFO,
                    category=self.category,
                    data={
                        "type": "windows_temp",
                        "size_bytes": windows_temp_size,
                        "size_formatted": _fmt_bytes(windows_temp_size),
                    },
                )
            )

        if windows_update_size > 0:
            findings.append(
                Finding(
                    title=f"Windows Update cache is using {_fmt_bytes(windows_update_size)}",
                    description=(
                        "Windows Update stores downloaded installers in a cache folder, "
                        f"currently using {_fmt_bytes(windows_update_size)}. You can safely "
                        "remove these files once your updates are installed.\n\n"
                        "What to do: Open Settings > System > Storage, then click on "
                        "'Temporary files' and select them to remove."
                    ),
                    severity=Severity.WARNING if windows_update_size > WARNING_THRESHOLD else Severity.INFO,
                    category=self.category,
                    data={
                        "type": "windows_update",
                        "size_bytes": windows_update_size,
                        "size_formatted": _fmt_bytes(windows_update_size),
                    },
                )
            )

        if recycle_bin_size > 0:
            findings.append(
                Finding(
                    title=f"Your Recycle Bin is using {_fmt_bytes(recycle_bin_size)}",
                    description=(
                        f"Your Recycle Bin is holding {_fmt_bytes(recycle_bin_size)} of "
                        "files you have already deleted. Emptying it will free up this "
                        "space.\n\n"
                        "What to do: Right-click the Recycle Bin icon on your desktop "
                        "and select 'Empty Recycle Bin'."
                    ),
                    severity=Severity.WARNING if recycle_bin_size > WARNING_THRESHOLD else Severity.INFO,
                    category=self.category,
                    data={
                        "type": "recycle_bin",
                        "size_bytes": recycle_bin_size,
                        "size_formatted": _fmt_bytes(recycle_bin_size),
                    },
                )
            )

        if prefetch_size > 0:
            findings.append(
                Finding(
                    title=f"Application prefetch data is using {_fmt_bytes(prefetch_size)}",
                    description=(
                        "Windows keeps a folder of 'prefetch' data to help apps start "
                        f"faster. It is currently using {_fmt_bytes(prefetch_size)}. This "
                        "is normal system behavior. You can clear it, but Windows will "
                        "just rebuild it over time.\n\n"
                        "What to do: Nothing is required. If you want to clear it, open "
                        "Settings > System > Storage and select 'Temporary files'."
                    ),
                    severity=Severity.WARNING if prefetch_size > WARNING_THRESHOLD else Severity.INFO,
                    category=self.category,
                    data={
                        "type": "prefetch",
                        "size_bytes": prefetch_size,
                        "size_formatted": _fmt_bytes(prefetch_size),
                    },
                )
            )

        # Add total reclaimable space finding at the beginning
        if total_reclaimable > 0:
            findings.insert(
                0,
                Finding(
                    title=f"You can free up {_fmt_bytes(total_reclaimable)} of disk space",
                    description=(
                        f"Your computer has {_fmt_bytes(total_reclaimable)} of space taken "
                        "up by temporary files, caches, and the Recycle Bin. Cleaning "
                        "these up is a safe way to free up space and keep your computer "
                        "running smoothly. This is routine maintenance.\n\n"
                        "What to do: Open Settings > System > Storage and use the 'Temporary "
                        "files' option to clean up."
                    ),
                    severity=Severity.WARNING if total_reclaimable > WARNING_THRESHOLD else Severity.INFO,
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
                    code="performance.win_temp_cleanup.couldnt_check",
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
                        title="Total reclaimable space report",
                        description=(
                            f"Total: {size_str}. Review individual findings below to "
                            f"understand what can be safely removed."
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
                            f"The user TEMP directory ({size_str}) can typically be safely cleaned. "
                            f"Close all applications before deleting. "
                            f"Or use: del /q /s %TEMP%\\* or Disk Cleanup (cleanmgr.exe)"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "windows_temp":
                actions.append(
                    Action(
                        title=f"Windows TEMP directory: {size_str}",
                        description=(
                            f"System temp files ({size_str}) can often be safely removed. "
                            f"Close applications and use: del /q /s C:\\Windows\\Temp\\*"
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
                            f"PowerShell: Remove-Item -Recurse -Force "
                            f"C:\\Windows\\SoftwareDistribution\\Download\\*"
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
                            f"The Recycle Bin ({size_str}) can be emptied. "
                            f"Right-click Recycle Bin on desktop and select 'Empty Recycle Bin'."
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
                            f"Prefetch data ({size_str}) is managed by Windows. "
                            f"Windows rebuilds it as applications are run, so there is "
                            f"no need to clear it."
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
