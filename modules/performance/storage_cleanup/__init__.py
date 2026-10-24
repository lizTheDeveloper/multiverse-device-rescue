import os
import time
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
from rescue.fsbounds import is_dir_nofollow, is_file_nofollow

# Thresholds
OLD_FILES_DAYS = 90
LARGE_CACHE_SIZE = 500 * 1024 * 1024  # 500 MB
WARNING_THRESHOLD = 1024 * 1024 * 1024  # 1 GB
SCAN_BUDGET_SECONDS = 25  # whole scan; a full scan has ~60 s per module


def _on_disk_size(st: os.stat_result) -> int:
    """Space a file really takes on disk (sparse files take far less than st_size)."""
    blocks = getattr(st, "st_blocks", None)
    if blocks is None:
        return st.st_size
    return blocks * 512


class Module(ModuleBase):
    name = "storage_cleanup"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 70
    depends_on = []
    estimated_duration = "15s"

    emits_codes = ["performance.storage_cleanup.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        home = Path.home()
        self._deadline = time.monotonic() + SCAN_BUDGET_SECONDS
        self._out_of_time = False

        # Scan each storage category
        downloads_old = self._scan_old_downloads(home / "Downloads")
        large_caches = self._scan_large_caches(home / "Library/Caches")
        trash_size = self._get_trash_size(home / ".Trash")
        dmg_files = self._scan_dmg_files(home / "Downloads")
        app_support = self._scan_app_support(home / "Library/Application Support")

        # Total of things that are plainly leftovers. Application Support is not
        # included: it holds the data apps need (Signal, Steam, Claude...), and
        # we can't tell which folders belong to apps that were removed.
        # (Old downloads and .dmg files can overlap, so count each file once.)
        total_reclaimable = (
            downloads_old["size"]
            + large_caches["size"]
            + trash_size
            + dmg_files["size"]
        )

        # Create findings for each category with content
        if downloads_old["size"] > 0:
            findings.append(
                Finding(
                    title=(
                        f"Old files in your Downloads folder: {_fmt_bytes(downloads_old['size'])}"
                    ),
                    description=(
                        f"~/Downloads contains {downloads_old['count']} files older than {OLD_FILES_DAYS} days "
                        f"using {_fmt_bytes(downloads_old['size'])}. These are likely forgotten."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "old_downloads",
                        "size_bytes": downloads_old["size"],
                        "size_formatted": _fmt_bytes(downloads_old["size"]),
                        "file_count": downloads_old["count"],
                    },
                )
            )

        if large_caches["size"] > 0:
            findings.append(
                Finding(
                    title=(
                        f"Large temporary storage folders: {_fmt_bytes(large_caches['size'])}"
                    ),
                    description=(
                        f"Found {large_caches['count']} cache directories larger than {_fmt_bytes(LARGE_CACHE_SIZE)} "
                        f"using a total of {_fmt_bytes(large_caches['size'])}. "
                        f"Apps rebuild most cache files, though they may start slower the first time."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "large_caches",
                        "size_bytes": large_caches["size"],
                        "size_formatted": _fmt_bytes(large_caches["size"]),
                        "directory_count": large_caches["count"],
                    },
                )
            )

        if trash_size > 0:
            findings.append(
                Finding(
                    title=f"Trash folder size: {_fmt_bytes(trash_size)}",
                    description=(
                        f"Trash (~/.Trash) contains {_fmt_bytes(trash_size)} of deleted files. "
                        f"These can be permanently removed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "trash",
                        "size_bytes": trash_size,
                        "size_formatted": _fmt_bytes(trash_size),
                    },
                )
            )

        if dmg_files["size"] > 0:
            findings.append(
                Finding(
                    title=f"Old installer files: {_fmt_bytes(dmg_files['size'])}",
                    description=(
                        f"Found {dmg_files['count']} .dmg installer files in ~/Downloads "
                        f"using {_fmt_bytes(dmg_files['size'])}. "
                        f"These are typically safe to delete after installation."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "dmg_files",
                        "size_bytes": dmg_files["size"],
                        "size_formatted": _fmt_bytes(dmg_files["size"]),
                        "file_count": dmg_files["count"],
                    },
                )
            )

        if app_support["size"] > 0:
            findings.append(
                Finding(
                    title=f"App data in Application Support: {_fmt_bytes(app_support['size'])}",
                    description=(
                        f"~/Library/Application Support has {app_support['count']} folders "
                        f"using {_fmt_bytes(app_support['size'])}. Most of this is data "
                        "your apps are using right now (messages, game files, settings). "
                        "Some may belong to apps you have since removed, but this check "
                        "can't tell which, so it is not counted as space you can clear."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "app_support",
                        "size_bytes": app_support["size"],
                        "size_formatted": _fmt_bytes(app_support["size"]),
                        "directory_count": app_support["count"],
                    },
                )
            )

        # Add overall warning if significant space is reclaimable
        if total_reclaimable >= WARNING_THRESHOLD:
            findings.insert(
                0,
                Finding(
                    title=f"About {_fmt_bytes(total_reclaimable)} you may be able to clear",
                    description=(
                        f"Old downloads, installers, the Trash and large app caches add up "
                        f"to about {_fmt_bytes(total_reclaimable)}. This is not a problem "
                        "with your Mac; it is only space you could get back. See the "
                        "other findings for what is using it.\n\n"
                        "What to do: Review the other findings below to identify specific "
                        "items you can safely remove. If you are unsure about a specific "
                        "file or folder, it is safer to leave it alone than to delete "
                        "it by mistake."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "total_reclaimable",
                        "size_bytes": total_reclaimable,
                        "size_formatted": _fmt_bytes(total_reclaimable),
                    },
                ),
            )

        if self._out_of_time:
            findings.append(
                Finding(
                    title="Storage check stopped early",
                    description=(
                        f"Looking through your folders took longer than "
                        f"{SCAN_BUDGET_SECONDS} seconds, so the check stopped. The sizes "
                        "above are at least this much, and some folders weren't counted."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.storage_cleanup.couldnt_check",
                    data={"type": "couldnt_check"},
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
                        title="Total reclaimable storage report",
                        description=(
                            f"Total: {size_str}. Review individual findings below to understand "
                            f"which categories have the most reclaimable space."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "old_downloads":
                file_count = finding.data.get("file_count", 0)
                actions.append(
                    Action(
                        title=f"Old files in Downloads: {size_str}",
                        description=(
                            f"{file_count} files in ~/Downloads older than {OLD_FILES_DAYS} days "
                            f"using {size_str}. Look through them and delete what you no "
                            f"longer need."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "large_caches":
                dir_count = finding.data.get("directory_count", 0)
                actions.append(
                    Action(
                        title=f"Large cache directories: {size_str}",
                        description=(
                            f"{dir_count} cache directories using {size_str}. "
                            f"Apps rebuild most cache files, though they may start slower "
                            f"the first time. To clear one: in Finder choose Go > Go to "
                            f"Folder, enter ~/Library/Caches, and move the large folders "
                            f"you recognise to the Trash."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "trash":
                actions.append(
                    Action(
                        title=f"Trash: {size_str}",
                        description=(
                            f"Trash contains {size_str} of deleted files. "
                            f"Empty the Trash to permanently delete these files and free space. "
                            f"Use Finder > Empty Trash (look through it first; this can't be undone)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "dmg_files":
                file_count = finding.data.get("file_count", 0)
                actions.append(
                    Action(
                        title=f"Large .dmg installer files: {size_str}",
                        description=(
                            f"Found {file_count} .dmg installer files in ~/Downloads using {size_str}. "
                            f"These are typically used for installation and can be deleted after "
                            f"the application is installed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "app_support":
                dir_count = finding.data.get("directory_count", 0)
                actions.append(
                    Action(
                        title=f"App data: {size_str}",
                        description=(
                            f"Found {dir_count} directories in ~/Library/Application Support "
                            f"using {size_str}. Most of this is data your apps are using. "
                            f"Only remove a folder if you know the app is gone."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _scan_old_downloads(self, downloads_dir: Path) -> dict:
        """Scan Downloads for files older than OLD_FILES_DAYS days."""
        if not downloads_dir.exists():
            return {"size": 0, "count": 0}

        cutoff = datetime.now() - timedelta(days=OLD_FILES_DAYS)
        total_size = 0
        count = 0

        try:
            for item in downloads_dir.iterdir():
                try:
                    if is_file_nofollow(item) and item.suffix.lower() != ".dmg":
                        st = item.stat()
                        mtime = datetime.fromtimestamp(st.st_mtime)
                        if mtime < cutoff:
                            total_size += _on_disk_size(st)
                            count += 1
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            pass

        return {"size": total_size, "count": count}

    def _scan_large_caches(self, caches_dir: Path) -> dict:
        """Scan for cache directories larger than LARGE_CACHE_SIZE."""
        if not caches_dir.exists():
            return {"size": 0, "count": 0}

        total_size = 0
        count = 0

        try:
            for item in caches_dir.iterdir():
                try:
                    if is_dir_nofollow(item):
                        dir_size = self._get_directory_size(item)
                        if dir_size > LARGE_CACHE_SIZE:
                            total_size += dir_size
                            count += 1
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            pass

        return {"size": total_size, "count": count}

    def _get_trash_size(self, trash_dir: Path) -> int:
        """Get total size of Trash."""
        if not trash_dir.exists():
            return 0

        total_size = 0
        try:
            for item in trash_dir.iterdir():
                try:
                    if is_file_nofollow(item):
                        total_size += _on_disk_size(item.stat())
                    elif is_dir_nofollow(item):
                        total_size += self._get_directory_size(item)
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            pass

        return total_size

    def _scan_dmg_files(self, downloads_dir: Path) -> dict:
        """Scan Downloads for large .dmg files."""
        if not downloads_dir.exists():
            return {"size": 0, "count": 0}

        total_size = 0
        count = 0

        try:
            for item in downloads_dir.iterdir():
                try:
                    if is_file_nofollow(item) and item.suffix.lower() == ".dmg":
                        total_size += _on_disk_size(item.stat())
                        count += 1
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            pass

        return {"size": total_size, "count": count}

    def _scan_app_support(self, app_support_dir: Path) -> dict:
        """Scan Application Support for directories of uninstalled apps."""
        if not app_support_dir.exists():
            return {"size": 0, "count": 0}

        total_size = 0
        count = 0

        try:
            for item in app_support_dir.iterdir():
                try:
                    if is_dir_nofollow(item):
                        # Simple heuristic: count directories (can't easily detect uninstalled apps)
                        dir_size = self._get_directory_size(item)
                        total_size += dir_size
                        count += 1
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            pass

        return {"size": total_size, "count": count}

    def _get_directory_size(self, path: Path) -> int:
        """Space on disk used by regular files under path (never follows symlinks).

        Stops when the scan's time budget runs out, flagging the result as partial.
        """
        total_size = 0
        deadline = getattr(self, "_deadline", None)
        stack = [str(path)]
        while stack:
            if deadline is not None and time.monotonic() > deadline:
                self._out_of_time = True
                break
            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                total_size += _on_disk_size(entry.stat(follow_symlinks=False))
                        except OSError:
                            continue
            except OSError:
                continue
        return total_size


def _fmt_bytes(n: int) -> str:
    """Format bytes as human-readable string."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
