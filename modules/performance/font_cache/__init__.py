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

FONT_COUNT_WARNING_THRESHOLD = 500


class Module(ModuleBase):
    name = "font_cache"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "5s"

    emits_codes = ["performance.font_cache.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Count installed fonts
        font_count = self._count_installed_fonts()
        if font_count > FONT_COUNT_WARNING_THRESHOLD:
            findings.append(
                Finding(
                    title=f"You have a lot of fonts installed ({font_count})",
                    description=(
                        f"Your Mac has {font_count} fonts installed. Having more than "
                        f"{FONT_COUNT_WARNING_THRESHOLD} fonts can slow down how text "
                        "appears in apps and sometimes cause display glitches.\n\n"
                        "What to do: If your Mac feels slow, you can remove fonts you "
                        "don't use. Open the 'Font Book' app (search for it in Spotlight) "
                        "to see your list and delete unused ones. If everything looks "
                        "normal, you can ignore this."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"font_count": font_count},
                )
            )

        # Check font cache size and location
        cache_location, cache_size = self._find_font_cache()
        if cache_location:
            findings.append(
                Finding(
                    title=f"Font cache location: {cache_location}",
                    description=(
                        f"Font cache located at: {cache_location}\n"
                        f"Cache size: {_fmt_bytes(cache_size)}\n"
                        f"If the font cache is corrupted, it can cause app crashes "
                        f"and slow rendering. The cache is automatically rebuilt "
                        f"if removed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "cache_location": cache_location,
                        "cache_size_bytes": cache_size,
                        "cache_size_formatted": _fmt_bytes(cache_size),
                    },
                )
            )

        # Is the font service (fontd) running? (`atsutil server` was retired; fontd is
        # what macOS uses now.)
        running = self._is_atsutil_running()
        if running is None:
            findings.append(
                Finding(
                    title="Couldn't check the font service",
                    description=(
                        "macOS did not say whether its font service (fontd) is running, "
                        "so this was not checked."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.font_cache.couldnt_check",
                    data={"atsutil_running": None},
                )
            )
        else:
            state = "running" if running else "not running"
            findings.append(
                Finding(
                    title=f"Font service status: {state}",
                    description=(
                        "macOS's font service (fontd) looks after font caching and "
                        f"loading. Current status: {state}. It starts by itself when an "
                        "app needs fonts, so \"not running\" is not a problem on its own. "
                        "If fonts look wrong, restarting your Mac rebuilds the font cache."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"atsutil_running": running},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            if finding.data.get("font_count"):
                actions.append(
                    Action(
                        title="Font count is excessive",
                        description=(
                            f"Found {finding.data.get('font_count')} fonts. "
                            f"To manage fonts on macOS, use Font Book (Applications > Font Book) "
                            f"to disable or remove unused fonts. This can improve rendering speed "
                            f"and prevent display issues."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.data.get("cache_location"):
                actions.append(
                    Action(
                        title="Font cache reset (informational)",
                        description=(
                            f"If you experience font rendering issues or app crashes related to fonts:\n"
                            f"1. Quit all applications\n"
                            f"2. Restart your Mac (macOS rebuilds its font cache at startup). "
                            f"If it is still wrong, restart in Safe Mode once (Apple silicon: shut "
                            f"down, hold the power button until startup options appear, select your "
                            f"disk, hold Shift and choose Continue in Safe Mode; Intel: hold Shift "
                            f"while starting), which clears system caches, then restart normally.\n"
                            f"\n"
                            f"Do not delete anything in {finding.data.get('cache_location')} yourself; "
                            f"only do this if you see font-related problems."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.data.get("atsutil_running") is not None and "atsutil_running" in finding.data:
                if finding.data.get("atsutil_running"):
                    actions.append(
                        Action(
                            title="Font server is running normally",
                            description=(
                                "The font service (fontd) is running. "
                                "No action needed."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                else:
                    actions.append(
                        Action(
                            title="Font server is not running",
                            description=(
                                "The font service (fontd) is not running right now. "
                                "It starts by itself when needed. If you experience font issues, "
                                "try restarting your Mac."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

        return FixResult(module_name=self.name, actions=actions)

    def _count_installed_fonts(self) -> int:
        """Count fonts installed by the user or an app (not the ones macOS ships)."""
        font_paths = [
            # Fonts someone installed. /System/Library/Fonts ships with macOS and
            # cannot be removed, so it is not counted.
            Path("/Library/Fonts"),
            Path.home() / "Library/Fonts",
        ]

        total_fonts = 0
        for font_path in font_paths:
            if font_path.exists():
                try:
                    # Count font files (common extensions)
                    font_extensions = {".ttf", ".otf", ".dfont", ".ttc"}
                    fonts = [
                        f for f in font_path.rglob("*")
                        if f.is_file() and f.suffix.lower() in font_extensions
                    ]
                    total_fonts += len(fonts)
                except (OSError, PermissionError):
                    pass

        return total_fonts

    def _find_font_cache(self) -> tuple[str | None, int]:
        """Find font cache location in /var/folders and return (path, size)."""
        try:
            var_folders = Path("/var/folders")
            if not var_folders.exists():
                return None, 0

            # Search for com.apple.FontRegistry in /var/folders
            # The cache lives at /var/folders/<xx>/<hash>/C/com.apple.FontRegistry; a
            # targeted glob avoids walking every temp file on the machine (~7 s).
            cache_locations = list(var_folders.glob("*/*/C/com.apple.FontRegistry"))

            if cache_locations:
                # Return the largest cache directory
                largest = max(cache_locations, key=lambda p: self._get_directory_size(p))
                size = self._get_directory_size(largest)
                return str(largest), size
        except (OSError, PermissionError):
            pass

        return None, 0

    def _is_atsutil_running(self) -> bool | None:
        """Is fontd (macOS's font service) running? None if that could not be checked."""
        try:
            result = subprocess.run(
                ["pgrep", "-x", "fontd"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
        except Exception:
            return None
        if result.returncode == 0:
            return True
        if result.returncode == 1:  # pgrep: no process matched
            return False
        return None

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
