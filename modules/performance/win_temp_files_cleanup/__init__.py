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

# Thresholds for warnings
TEMP_SIZE_WARNING_GB = 5  # 5 GB of temp files
WINDOWS_UPDATE_CACHE_WARNING_GB = 2  # 2 GB of stale updates
RECYCLE_BIN_WARNING_GB = 2  # 2 GB of forgotten deletions


class Module(ModuleBase):
    name = "win_temp_files_cleanup"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "30s"

    emits_codes = ["performance.win_temp_files_cleanup.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        """Audit Windows temp file accumulation."""
        findings = []
        temp_breakdown = {}
        total_reclaimable = 0

        not_measured = []

        try:
            # Real temporary files: they are safe to clear and counted in the total
            for label, key, getter in (
                ("your user Temp folder", "user_temp", self._get_user_temp_size),
                ("C:\\Windows\\Temp", "windows_temp", self._get_windows_temp_size),
                ("the Windows Update download cache", "update_cache", self._get_windows_update_cache_size),
            ):
                size = getter()
                if size is None:
                    not_measured.append(label)
                else:
                    temp_breakdown[key] = size
                    total_reclaimable += size
            user_temp_size = temp_breakdown.get("user_temp")
            windows_temp_size = temp_breakdown.get("windows_temp")
            update_cache_size = temp_breakdown.get("update_cache")

            # Prefetch is Windows' own app-launch cache: shown for information, not
            # counted as junk (clearing it just makes the next launches slower).
            prefetch_size = self._get_prefetch_size()
            if prefetch_size is None:
                not_measured.append("C:\\Windows\\Prefetch")
            else:
                temp_breakdown["prefetch"] = prefetch_size

            # The Recycle Bin is the user's own deleted files, reported on its own
            recycle_bin_size = self._get_recycle_bin_size()
            if recycle_bin_size is None:
                not_measured.append("the Recycle Bin")

            if len(not_measured) == 5:
                return CheckResult(
                    module_name=self.name,
                    supported=False,
                    unsupported_reason=(
                        "None of the temporary-file folders could be measured, so "
                        "nothing was checked."
                    ),
                )

            # Count old files in temp directories (None when it could not be counted)
            old_files_count = self._count_old_temp_files()

            # Check for warnings based on thresholds
            if total_reclaimable > TEMP_SIZE_WARNING_GB * (1024**3):
                findings.append(
                    Finding(
                        title=(
                            f"Your computer has a lot of unused temporary files ({_fmt_bytes(total_reclaimable)})"
                        ),
                        description=(
                            f"Your computer is holding onto {_fmt_bytes(total_reclaimable)} "
                            f"of temporary files (user Temp, Windows Temp and the update download "
                            f"cache). This is more than {TEMP_SIZE_WARNING_GB}GB. These are mostly "
                            "leftovers from apps and updates, and most can be removed.\n\n"
                            "What to do: Open the Start menu, type 'Disk Cleanup', and "
                            "select your main drive. Check the boxes for 'Temporary files' "
                            "and 'Windows Update Cleanup', then click 'Clean up system "
                            "files'."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "temp_files",
                            "total_size": total_reclaimable,
                            "breakdown": temp_breakdown,
                            "old_files_count": old_files_count,
                        },
                    )
                )

            if update_cache_size and update_cache_size > WINDOWS_UPDATE_CACHE_WARNING_GB * (1024**3):
                findings.append(
                    Finding(
                        title=(
                            f"Windows Update files are using {_fmt_bytes(update_cache_size)}"
                        ),
                        description=(
                            f"Old Windows Update downloads are using {_fmt_bytes(update_cache_size)}, "
                            f"over {WINDOWS_UPDATE_CACHE_WARNING_GB}GB. Once updates are "
                            "installed they aren't needed.\n\n"
                            "What to do: Open Settings > System > Storage > Temporary "
                            "files, tick Windows Update Cleanup, and click Remove files."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "update_cache",
                            "cache_size": update_cache_size,
                            "location": "C:\\Windows\\SoftwareDistribution\\Download",
                        },
                    )
                )

            if recycle_bin_size and recycle_bin_size > RECYCLE_BIN_WARNING_GB * (1024**3):
                findings.append(
                    Finding(
                        title=f"Your Recycle Bin is using {_fmt_bytes(recycle_bin_size)}",
                        description=(
                            f"Your Recycle Bin holds {_fmt_bytes(recycle_bin_size)}, over "
                            f"{RECYCLE_BIN_WARNING_GB}GB of files you've already deleted.\n\n"
                            "What to do: Look through it, then right-click the Recycle "
                            "Bin and choose Empty Recycle Bin. Emptied files can't be "
                            "brought back."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "recycle_bin", "recycle_bin_size": recycle_bin_size},
                    )
                )

            # Always add INFO finding with breakdown
            parts = [f"Temporary files that can usually be removed: {_fmt_bytes(total_reclaimable)}."]
            if "prefetch" in temp_breakdown:
                parts.append(f"Prefetch (Windows' launch cache, not counted): {_fmt_bytes(temp_breakdown['prefetch'])}.")
            if old_files_count is not None:
                parts.append(f"{old_files_count} files in the Temp folders are older than 30 days.")
            if not_measured:
                parts.append("Not measured: " + ", ".join(not_measured) + ".")
            findings.append(
                Finding(
                    title="Your temporary files report",
                    description=" ".join(parts),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "total_reclaimable": total_reclaimable,
                        "breakdown": temp_breakdown,
                        "old_files_count": old_files_count,
                        "not_measured": not_measured,
                    },
                )
            )
            if not_measured:
                findings.append(
                    Finding(
                        title="Some folders couldn't be measured",
                        description=(
                            "These could not be measured, so they are not in the numbers: "
                            + ", ".join(not_measured) + "."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="performance.win_temp_files_cleanup.couldnt_check",
                        data={"check": "couldnt_check", "not_measured": not_measured},
                    )
                )

        except Exception as e:
            findings.append(
                Finding(
                    title="Could not check temporary files",
                    description=f"Failed to audit temp file accumulation: {str(e)}",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"error": str(e)},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Provide informational actions for temp file cleanup.

        This is a diagnostic tool - it suggests cleanup actions but does NOT actually
        delete files, as temp cleanup should be done with Windows Disk Cleanup utility
        or manual deletion with proper validation.
        """
        actions = []

        for finding in findings.findings:
            if finding.data.get("check") == "temp_files":
                total_size = finding.data.get("total_size", 0)
                breakdown = finding.data.get("breakdown", {})

                action_desc = (
                    f"Run Windows Disk Cleanup (cleanmgr) to safely remove temp files:\n"
                    f"  Total space to reclaim: {_fmt_bytes(total_size)}\n"
                    f"\nBreakdown by location:\n"
                )
                for location, size in breakdown.items():
                    action_desc += f"  {location}: {_fmt_bytes(size)}\n"

                action_desc += (
                    "\nAlternatively, manually delete:\n"
                    "  User temp: %TEMP% (typically C:\\Users\\<user>\\AppData\\Local\\Temp)\n"
                    "  Windows temp: C:\\Windows\\Temp\n"
                    "  Prefetch: C:\\Windows\\Prefetch (*.pf files)\n"
                )

                actions.append(
                    Action(
                        title="Excessive temp file accumulation",
                        description=action_desc,
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif finding.data.get("check") == "update_cache":
                cache_size = finding.data.get("cache_size", 0)
                actions.append(
                    Action(
                        title="Clean Windows Update cache",
                        description=(
                            f"Run Windows Disk Cleanup (cleanmgr) and select "
                            f"'Windows Update Cleanup' to remove {_fmt_bytes(cache_size)} "
                            f"of stale updates.\n\n"
                            f"Or manually delete: C:\\Windows\\SoftwareDistribution\\Download"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif finding.data.get("check") == "recycle_bin":
                recycle_size = finding.data.get("recycle_bin_size", 0)
                actions.append(
                    Action(
                        title="Empty Recycle Bin",
                        description=(
                            f"Recycle Bin contains {_fmt_bytes(recycle_size)} of forgotten deletions. "
                            f"Right-click Recycle Bin and select 'Empty Recycle Bin' to permanently "
                            f"delete these files."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_ps(self, script: str, timeout: int = 120):
        try:
            return subprocess.run(
                ["powershell", "-Command", script],
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.SubprocessError, OSError):
            return None

    def _size_of(self, script: str) -> int | None:
        """Bytes printed by a Measure-Object -Sum script: 0 when it printed nothing
        (an empty or missing folder has a null sum), None when the command failed."""
        result = self._run_ps(script)
        if result is None or result.returncode != 0:
            return None
        text = result.stdout.strip()
        if not text:
            return 0
        try:
            return int(float(text))
        except ValueError:
            return None

    def _get_user_temp_size(self) -> int | None:
        """Get size of user temp directory via PowerShell."""
        return self._size_of(
            "(Get-ChildItem -Recurse $env:TEMP -ErrorAction SilentlyContinue | "
            "Measure-Object -Property Length -Sum).Sum"
        )

    def _get_windows_temp_size(self) -> int | None:
        """Get size of Windows temp directory."""
        return self._size_of(
            "(Get-ChildItem -Recurse 'C:\\Windows\\Temp' -ErrorAction SilentlyContinue | "
            "Measure-Object -Property Length -Sum).Sum"
        )

    def _get_prefetch_size(self) -> int | None:
        """Get size of Prefetch directory."""
        return self._size_of(
            "(Get-ChildItem -Recurse 'C:\\Windows\\Prefetch' -ErrorAction SilentlyContinue | "
            "Measure-Object -Property Length -Sum).Sum"
        )

    def _get_windows_update_cache_size(self) -> int | None:
        """Get size of Windows Update cache."""
        return self._size_of(
            "(Get-ChildItem -Recurse 'C:\\Windows\\SoftwareDistribution\\Download' "
            "-ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum"
        )

    def _get_recycle_bin_size(self) -> int | None:
        """Get size of Recycle Bin via PowerShell COM object."""
        return self._size_of(
            "((New-Object -ComObject Shell.Application).NameSpace(10).Items() | "
            "Measure-Object -Property Size -Sum).Sum"
        )

    def _count_old_temp_files(self) -> int | None:
        """Count files older than 30 days in temp directories (None if it couldn't be counted)."""
        result = self._run_ps(
            "$cutoff = (Get-Date).AddDays(-30); "
            "$count = (Get-ChildItem -Recurse $env:TEMP -ErrorAction SilentlyContinue | "
            "Where-Object { $_.LastWriteTime -lt $cutoff } | Measure-Object).Count; "
            "$count2 = (Get-ChildItem -Recurse 'C:\\Windows\\Temp' -ErrorAction SilentlyContinue | "
            "Where-Object { $_.LastWriteTime -lt $cutoff } | Measure-Object).Count; "
            "$count + $count2"
        )
        if result is None or result.returncode != 0:
            return None
        text = result.stdout.strip()
        return int(text) if text.isdigit() else None


def _fmt_bytes(n: int) -> str:
    """Format bytes as human-readable string."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
