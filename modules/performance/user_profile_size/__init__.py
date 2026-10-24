import os
import subprocess
import time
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
from rescue.fsbounds import is_dir_nofollow

# Thresholds
USER_DIR_WARNING_THRESHOLD = 50 * 1024**3  # 50 GB
LIBRARY_WARNING_THRESHOLD = 10 * 1024**3  # 10 GB

# `du` on a big home folder can take minutes, but a scan gives each check 60 s.
# Each call gets a limit and the whole check a total budget well inside that
# (subprocess.run kills du when its timeout passes); whatever is not
# measured in time is reported as not measured, never as 0.
DU_TIMEOUT_SECONDS = 20
TOTAL_BUDGET_SECONDS = 40

# System directories to skip
SKIP_DIRS = {"Shared", "Guest"}

# Subdirectories to analyze for current user
SUBDIRS_TO_CHECK = {
    "Desktop",
    "Documents",
    "Downloads",
    "Movies",
    "Music",
    "Pictures",
    "Library",
}


class Module(ModuleBase):
    name = "user_profile_size"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 75
    depends_on = []
    estimated_duration = "10s"

    # Traversal roots, as attributes so a test can point them at a fixture tree
    # instead of the real filesystem. Overriding these is the only supported way
    # to exercise check() off a real macOS box.
    emits_codes = ["performance.user_profile_size.couldnt_check"]

    users_root = Path("/Users")
    home_root: Path | None = None  # None => Path.home()

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        self._size_cache: dict[str, int | None] = {}
        self._deadline = time.monotonic() + TOTAL_BUDGET_SECONDS
        not_measured: list[str] = []

        # Get all user directories
        users_dir = Path(self.users_root)
        user_dirs = self._get_user_directories(users_dir)

        if not user_dirs:
            return CheckResult(module_name=self.name, findings=[])

        # The person's own folders first, Library last: the whole-home and
        # Library totals are the slow ones, and when they run out of time the
        # smaller folders should already be measured.
        current_user = Path(self.home_root) if self.home_root else Path.home()
        subdir_sizes, subdir_missed = self._get_current_user_breakdown(current_user)

        # Check each user directory
        large_users = []
        all_users_sizes = []

        for user_dir in user_dirs:
            try:
                size_bytes = self._get_directory_size(user_dir)
                user_name = user_dir.name
                if size_bytes is None:
                    not_measured.append(f"/Users/{user_name}")
                    continue
                all_users_sizes.append((user_name, size_bytes))

                if size_bytes > USER_DIR_WARNING_THRESHOLD:
                    large_users.append((user_name, size_bytes))
            except Exception:
                # Skip directories we can't access
                continue

        # Check Library directory bloat for current user (measured above)
        library_path = current_user / "Library"
        library_size = 0
        library_bloat = False

        try:
            if library_path.exists():
                measured = self._get_directory_size(library_path)
                if measured is None:
                    not_measured.append("Library")
                else:
                    library_size = measured
                    if library_size > LIBRARY_WARNING_THRESHOLD:
                        library_bloat = True
        except Exception:
            pass

        # Create findings for large user directories
        for user_name, size_bytes in large_users:
            findings.append(
                Finding(
                    title=(
                        f"Your account folder is taking up {_fmt_bytes(size_bytes)} of space"
                    ),
                    description=(
                        f"Your personal folder at /Users/{user_name} is using {_fmt_bytes(size_bytes)}. "
                        "This is larger than usual and is likely filled with old downloads, "
                        "documents, or app data that has built up over time.\n\n"
                        "What to do: Open Finder, go to your home folder, and check the "
                        "Downloads and Documents folders for files you no longer need. "
                        "You can also check the Library folder for large app caches."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "large_user_dir",
                        "user_name": user_name,
                        "size_bytes": size_bytes,
                        "size_formatted": _fmt_bytes(size_bytes),
                    },
                )
            )

        # Create finding for Library bloat
        if library_bloat:
            findings.append(
                Finding(
                    title=f"Your hidden Library folder is using {_fmt_bytes(library_size)}",
                    description=(
                        f"Your hidden Library folder is using {_fmt_bytes(library_size)}. "
                        "This folder stores temporary files and settings for your apps. "
                        "It can grow large over time, but this is normal and not a sign "
                        "of a problem.\n\n"
                        "What to do: Nothing urgent. If you are running low on disk space, "
                        "you can open Finder, press Command+Shift+G, type ~/Library/Caches, "
                        "and delete folders for apps you no longer use."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "library_bloat",
                        "size_bytes": library_size,
                        "size_formatted": _fmt_bytes(library_size),
                    },
                )
            )

        # Create INFO finding with all user directories
        if all_users_sizes:
            user_details = "\n".join(
                [f"  {name}: {_fmt_bytes(size)}" for name, size in sorted(all_users_sizes, key=lambda x: x[1], reverse=True)]
            )
            findings.append(
                Finding(
                    title=f"Storage used by {len(all_users_sizes)} user accounts",
                    description=(
                        f"Found {len(all_users_sizes)} user directories:\n{user_details}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "user_summary",
                        "user_count": len(all_users_sizes),
                        "users": all_users_sizes,
                    },
                )
            )

        # Create breakdown for current user's subdirectories
        current_user_name = os.getenv("USER", "unknown")
        not_measured.extend(n for n in subdir_missed if n not in not_measured)

        if subdir_sizes:
            subdir_details = "\n".join(
                [
                    f"  {name}: {_fmt_bytes(size)}"
                    for name, size in sorted(subdir_sizes.items(), key=lambda x: x[1], reverse=True)
                ]
            )
            findings.append(
                Finding(
                    title=f"Storage breakdown for {current_user_name}",
                    description=(
                        f"Directory sizes for {current_user_name}:\n{subdir_details}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "subdir_breakdown",
                        "user_name": current_user_name,
                        "subdirs": subdir_sizes,
                    },
                )
            )

        if not_measured:
            findings.append(
                Finding(
                    title="Some folder sizes could not be measured",
                    description=(
                        "These folders were too big or too slow to measure in "
                        "the time allowed, so they are left out of the sizes "
                        "above rather than shown as empty: "
                        + ", ".join(sorted(set(not_measured)))
                        + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.user_profile_size.couldnt_check",
                    data={"type": "couldnt_check", "folders": sorted(set(not_measured))},
                )
            )
            if not all_users_sizes and not subdir_sizes and not library_size:
                return CheckResult(
                    module_name=self.name,
                    supported=False,
                    unsupported_reason=(
                        "The folder sizes could not be measured (the disk "
                        "usage command failed or ran out of time)."
                    ),
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Provide informational cleanup suggestions for profile bloat."""
        actions = []

        for finding in findings.findings:
            finding_type = finding.data.get("type", "unknown")

            if finding_type == "large_user_dir":
                user_name = finding.data.get("user_name", "unknown")
                size_str = finding.data.get("size_formatted", "unknown")
                actions.append(
                    Action(
                        title=f"Review {user_name}'s profile ({size_str})",
                        description=(
                            f"User {user_name}'s profile (/Users/{user_name}) is {size_str}. "
                            f"Check the following directories for cleanup opportunities:\n"
                            f"  - ~/Downloads (old installers, archived files)\n"
                            f"  - ~/Library/Caches (safe to remove, will be regenerated)\n"
                            f"  - ~/Library/Application Support (app-specific data)\n"
                            f"  - ~/Library/Logs (old logs can be archived)\n"
                            f"  - ~/Movies, ~/Music (old media files)\n"
                            f"Consider running: du -sh ~/[Desktop,Documents,Downloads,Movies,Music,Library]"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif finding_type == "library_bloat":
                size_str = finding.data.get("size_formatted", "unknown")
                actions.append(
                    Action(
                        title=f"Review Library directory ({size_str})",
                        description=(
                            f"The Library directory is {size_str}, which is unusually large. "
                            f"Use these commands to identify the largest subdirectories:\n"
                            f"  du -sh ~/Library/*\n"
                            f"  du -sh ~/Library/Caches/*\n"
                            f"  du -sh ~/Library/Application\\ Support/*\n"
                            f"Then consider removing old caches or application support data. "
                            f"Always backup before removing files."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif finding_type == "user_summary":
                actions.append(
                    Action(
                        title="User directory size report",
                        description=(
                            "This is informational. The report shows all user directories found on the system. "
                            "Individual users with directories over 50GB are flagged above. "
                            f"Total users found: {finding.data.get('user_count', 0)}"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif finding_type == "subdir_breakdown":
                actions.append(
                    Action(
                        title="Current user subdirectory breakdown",
                        description=(
                            "This shows how space is distributed across the current user's major directories. "
                            "Focus cleanup efforts on the largest directories (typically Downloads, Library, Documents)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_user_directories(self, users_dir: Path) -> list[Path]:
        """Get all user home directories, excluding system directories."""
        user_dirs = []
        try:
            for item in users_dir.iterdir():
                if not is_dir_nofollow(item):
                    continue
                if item.name in SKIP_DIRS:
                    continue
                if item.name.startswith("."):
                    continue
                user_dirs.append(item)
        except (OSError, PermissionError):
            pass
        return sorted(user_dirs)

    def _get_directory_size(self, path: Path) -> int | None:
        """Size in bytes using du -sk, or None when it could not be measured.

        Results are cached for the run so a folder is measured once even when
        it is part of a bigger folder that is also reported.
        """
        key = str(path)
        cache = self.__dict__.setdefault("_size_cache", {})
        if key in cache:
            return cache[key]
        cache[key] = self._du(path)
        return cache[key]

    def _du(self, path: Path) -> int | None:
        remaining = getattr(self, "_deadline", None)
        timeout = DU_TIMEOUT_SECONDS
        if remaining is not None:
            timeout = min(timeout, remaining - time.monotonic())
            if timeout <= 1:
                return None
        try:
            result = subprocess.run(
                ["du", "-sk", str(path)],
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
            )
            # du exits 1 when it could not read some subfolders but still
            # prints the total of what it could read.
            if result.stdout.strip():
                # du outputs size in 1024-byte blocks
                return int(result.stdout.split()[0]) * 1024
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        return None

    def _get_current_user_breakdown(self, current_user: Path):
        """Sizes of the current user's major folders, and the names not measured."""
        breakdown = {}
        missed: list[str] = []

        for subdir in sorted(SUBDIRS_TO_CHECK, key=lambda name: (name == "Library", name)):
            subdir_path = current_user / subdir
            if subdir_path.exists():
                try:
                    size = self._get_directory_size(subdir_path)
                except Exception:
                    size = None
                if size is None:
                    missed.append(subdir)
                elif size > 0:
                    breakdown[subdir] = size

        return breakdown, missed


def _fmt_bytes(n: int) -> str:
    """Format bytes as human-readable string."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
