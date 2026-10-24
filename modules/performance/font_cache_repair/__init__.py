import os
import subprocess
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
from rescue.fsbounds import is_file_nofollow

# Thresholds
FONT_CACHE_SIZE_WARNING = 500 * 1024 * 1024  # 500 MB
FONT_COUNT_WARNING = 1000


class Module(ModuleBase):
    name = "font_cache_repair"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Per-user font caches (com.apple.ATS before macOS 14, com.apple.FontRegistry now)
        var_folders_cache_size = self._get_var_folders_cache_size()

        # Check system font cache
        system_cache_size = self._get_system_cache_size()

        # Count installed font files
        font_count = self._count_installed_fonts()

        # Check font server status (None: not applicable here, or couldn't be checked)
        font_server_responsive = self._is_font_server_responsive()

        couldnt = []
        if var_folders_cache_size is None:
            couldnt.append("the size of your font cache folder")
        if font_count is None:
            couldnt.append("how many font files are installed")
        if couldnt:
            findings.append(
                Finding(
                    title="Part of the font check couldn't run",
                    description=(
                        "Not checked: " + " and ".join(couldnt) + ". macOS didn't let "
                        "Reclaim City read it, so nothing is reported for it."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.font_cache_repair.couldnt_check",
                    data={"type": "couldnt_check", "items": couldnt},
                )
            )

        # Calculate total font cache size (only from what could be measured)
        total_cache_size = (var_folders_cache_size or 0) + system_cache_size

        # Add findings
        if var_folders_cache_size is not None and total_cache_size > FONT_CACHE_SIZE_WARNING:
            findings.append(
                Finding(
                    title=f"Your font cache is very large ({_fmt_bytes(total_cache_size)})",
                    description=(
                        f"The font cache is {_fmt_bytes(total_cache_size)}, over the usual "
                        "500 MB. A cache this big can make text look wrong, slow apps "
                        "down, or make them crash.\n\n"
                        "What to do: Start your Mac once in Safe Mode (that clears the "
                        "font caches), then restart normally."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "bloated_cache",
                        "cache_size_bytes": total_cache_size,
                        "cache_size_formatted": _fmt_bytes(total_cache_size),
                    },
                )
            )

        if font_server_responsive is False:
            findings.append(
                Finding(
                    title="The font service isn't responding",
                    description=(
                        "The part of macOS that serves fonts to apps didn't answer. That "
                        "can make text look wrong or apps crash.\n\n"
                        "What to do: Restart your Mac. If it keeps happening, start once "
                        "in Safe Mode to clear the font caches, then restart normally."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "font_server_unresponsive",
                    },
                )
            )

        if font_count is not None and font_count > FONT_COUNT_WARNING:
            findings.append(
                Finding(
                    title=f"You have a lot of fonts installed ({font_count})",
                    description=(
                        f"Your Mac has {font_count} fonts, more than {FONT_COUNT_WARNING}. "
                        "A very long font list can slow startup and apps.\n\n"
                        "What to do: Open Font Book and turn off or remove fonts you "
                        "don't use."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "excessive_fonts",
                        "font_count": font_count,
                    },
                )
            )

        # Add informational findings
        if var_folders_cache_size is not None:
            findings.append(
                Finding(
                    title=f"Font cache size: {_fmt_bytes(total_cache_size)}",
                    description=(
                        f"Font cache status:\n"
                        f"  User font cache folder: {_fmt_bytes(var_folders_cache_size)}\n"
                        f"  System cache: {_fmt_bytes(system_cache_size)}\n"
                        f"  Total: {_fmt_bytes(total_cache_size)}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "cache_info",
                        "var_folders_size": var_folders_cache_size,
                        "system_cache_size": system_cache_size,
                        "total_size": total_cache_size,
                    },
                )
            )

        if font_count is not None:
            findings.append(
                Finding(
                    title=f"Installed font files: {font_count}",
                    description=(
                        f"Found {font_count} font files in the system, shared and personal "
                        f"font folders. (Warning threshold: {FONT_COUNT_WARNING}+)"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "font_count",
                        "font_count": font_count,
                    },
                )
            )

        if font_server_responsive is not None:
            findings.append(
                Finding(
                    title=(
                        f"Font server status: {'responsive' if font_server_responsive else 'unresponsive'}"
                    ),
                    description=(
                        f"The atsutil font server is {'responding normally' if font_server_responsive else 'not responding'}."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "font_server_status",
                        "responsive": font_server_responsive,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            finding_type = finding.data.get("type", "unknown")

            if finding_type == "bloated_cache":
                size_str = finding.data.get("cache_size_formatted", "unknown")
                actions.append(
                    Action(
                        title=f"Font cache is bloated: {size_str}",
                        description=(
                            "Font cache exceeds 500 MB and should be rebuilt. Quit all "
                            "applications and restart your Mac. If text still looks wrong, "
                            "start once in Safe Mode, which clears the font caches, then "
                            "restart normally. On a Mac with Apple silicon: shut down, "
                            "press and hold the power button until startup options appear, "
                            "choose your startup disk, hold Shift and click Continue in "
                            "Safe Mode. On an Intel Mac: restart and hold Shift until the "
                            "login window appears."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif finding_type == "font_server_unresponsive":
                actions.append(
                    Action(
                        title="Font server is not responding",
                        description=(
                            f"The atsutil font server is unresponsive. To restart it:\n"
                            f"  1. Quit all applications\n"
                            f"  2. Run: sudo atsutil server -shutdown\n"
                            f"  3. Run: sudo atsutil server -ping\n"
                            f"  4. Restart your Mac if the server does not start\n"
                            f"\n"
                            f"If the server continues to be unresponsive, also run:\n"
                            f"  sudo atsutil databases -removeUser"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif finding_type == "excessive_fonts":
                font_count = finding.data.get("font_count", 0)
                actions.append(
                    Action(
                        title=f"Excessive fonts installed: {font_count}",
                        description=(
                            f"The system has {font_count} fonts installed ({FONT_COUNT_WARNING}+ is excessive). "
                            f"To manage fonts:\n"
                            f"  1. Open Font Book (Applications > Font Book)\n"
                            f"  2. Review installed fonts\n"
                            f"  3. Disable or remove unused fonts\n"
                            f"\n"
                            f"This will improve font rendering speed and reduce memory usage."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )


        return FixResult(module_name=self.name, actions=actions)

    def _get_var_folders_cache_size(self) -> int | None:
        """Size of the per-user font cache folders; None if the folder can't be located."""
        try:
            result = subprocess.run(
                ["getconf", "DARWIN_USER_CACHE_DIR"],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        cache_dir = result.stdout.strip()
        if result.returncode != 0 or not cache_dir:
            return None
        total = 0
        for name in ("com.apple.ATS", "com.apple.FontRegistry"):
            path = Path(cache_dir) / name
            if path.exists():
                total += self._get_directory_size(path)
        return total

    def _get_system_cache_size(self) -> int:
        """Size of /System/Library/Caches/com.apple.ATS (0 if absent, as on macOS 14+)."""
        try:
            system_cache = Path("/System/Library/Caches/com.apple.ATS")
            if system_cache.exists():
                return self._get_directory_size(system_cache)
        except (OSError, PermissionError):
            pass

        return 0

    def _font_folders(self) -> list[Path]:
        return [Path("/System/Library/Fonts"), Path("/Library/Fonts"), Path.home() / "Library" / "Fonts"]

    def _count_installed_fonts(self) -> int | None:
        """Count font files in the system, shared and personal font folders.

        (system_profiler SPFontsDataType takes over 10 s on a normal Mac, so it is not used.)
        """
        folders = self._font_folders()
        extensions = (".ttf", ".otf", ".ttc", ".otc", ".dfont", ".pfb")
        count = 0
        readable = 0
        for folder in folders:
            if not folder.is_dir():
                continue
            readable += 1
            for _root, _dirs, files in os.walk(folder):
                count += sum(1 for f in files if f.lower().endswith(extensions))
        return count if readable else None

    def _is_font_server_responsive(self) -> bool | None:
        """atsutil server -ping: True/False, or None if it doesn't apply or couldn't run.

        macOS 14 and later print "ATS is not supported starting macOS 14." and exit 0,
        which is not an answer from a running font server.
        """
        try:
            result = subprocess.run(
                ["atsutil", "server", "-ping"],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if "not supported" in (result.stdout + result.stderr).lower():
            return None
        return result.returncode == 0

    def _get_directory_size(self, path: Path) -> int:
        """Calculate total size of all files in directory."""
        if not path.exists():
            return 0

        total_size = 0
        try:
            if path.is_file():
                return path.stat().st_size
            for item in path.rglob("*"):
                try:
                    if is_file_nofollow(item):
                        total_size += item.stat().st_size
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            pass

        return total_size


def _fmt_bytes(n: int) -> str:
    """Format bytes as human-readable string."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
