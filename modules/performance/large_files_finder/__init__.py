import os
import time
from pathlib import Path
from datetime import datetime, timedelta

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
LARGE_FILE_SIZE = 1024 * 1024 * 1024  # 1 GB
OLD_FILES_DAYS = 90
OLD_FILE_SIZE = 500 * 1024 * 1024  # 500 MB
SEARCH_BUDGET_SECONDS = 45  # a scan gives this check 60 s in all
CRITICAL_TOTAL_SIZE = 50 * 1024 * 1024 * 1024  # 50 GB

# File extensions for categorization
VIDEO_EXTENSIONS = {".mp4", ".mkv", ".mov", ".avi", ".flv", ".m4v", ".wmv", ".webm"}
DISK_IMAGE_EXTENSIONS = {".dmg", ".iso", ".img"}
ARCHIVE_EXTENSIONS = {".zip", ".tar", ".gz", ".bz2", ".7z", ".rar", ".xz"}
VM_IMAGE_EXTENSIONS = {".vmdk", ".vdi", ".vhdx"}


class Module(ModuleBase):
    name = "large_files_finder"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "30s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        home = Path.home()

        # Find all large files
        self.__dict__["_scan_note"] = None
        self.__dict__["_scan_failed"] = False
        large_files = self._find_large_files(home)
        scan_note = self.__dict__.get("_scan_note")
        if self.__dict__.get("_scan_failed") and not large_files:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "The search for big files couldn't run, so nothing was checked. "
                    + (scan_note or "")
                ).strip(),
            )
        old_downloads = self._find_old_large_downloads(home / "Downloads")
        desktop_files = self._find_large_desktop_files(home / "Desktop")

        # Categorize files
        categorized = self._categorize_files(large_files)

        # Calculate total size
        total_size = sum(info["size"] for info in large_files)

        # Create findings

        # Top 10 largest files (INFO)
        if large_files:
            # Sort by size descending
            sorted_files = sorted(large_files, key=lambda x: x["size"], reverse=True)[:10]
            top_files_desc = "\n".join(
                [
                    f"  {_fmt_bytes(f['size']).rjust(10)} - {f['path']}"
                    for f in sorted_files
                ]
            )
            findings.append(
                Finding(
                    title=f"Your 10 biggest files: {_fmt_bytes(total_size)}",
                    description=(
                        f"Found {len(large_files)} files larger than {_fmt_bytes(LARGE_FILE_SIZE)}:\n"
                        f"{top_files_desc}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "top_large_files",
                        "total_size_bytes": total_size,
                        "total_size_formatted": _fmt_bytes(total_size),
                        "file_count": len(large_files),
                        "files": sorted_files,
                    },
                )
            )

        # Categorized files (INFO)
        if categorized:
            category_lines = []
            for cat_name, files in categorized.items():
                cat_size = sum(f["size"] for f in files)
                category_lines.append(
                    f"  {cat_name}: {len(files)} files, {_fmt_bytes(cat_size)}"
                )
            findings.append(
                Finding(
                    title="Large files by category",
                    description=(
                        "Breakdown of large files by type:\n"
                        + "\n".join(category_lines)
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "categorized_files",
                        "categories": categorized,
                    },
                )
            )

        # Desktop files (INFO if any)
        if desktop_files:
            desktop_size = sum(f["size"] for f in desktop_files)
            findings.append(
                Finding(
                    title=f"Big files on your Desktop: {_fmt_bytes(desktop_size)}",
                    description=(
                        f"Found {len(desktop_files)} large files on ~/Desktop using {_fmt_bytes(desktop_size)}. "
                        f"Consider organizing or moving these files."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "desktop_files",
                        "size_bytes": desktop_size,
                        "size_formatted": _fmt_bytes(desktop_size),
                        "file_count": len(desktop_files),
                        "files": desktop_files,
                    },
                )
            )

        # Old downloads >500MB (WARNING)
        if old_downloads:
            old_downloads_size = sum(f["size"] for f in old_downloads)
            findings.append(
                Finding(
                    title=(
                        f"Old files in Downloads are taking up space ({_fmt_bytes(old_downloads_size)})"
                    ),
                    description=(
                        f"We found {len(old_downloads)} files in your Downloads folder "
                        f"that are over 500MB and older than {OLD_FILES_DAYS} days. Together, "
                        f"they use {_fmt_bytes(old_downloads_size)} of storage.\n\n"
                        "This is a common source of clutter. These files are likely things "
                        "you downloaded a while ago and forgot about.\n\n"
                        "What to do: Open your Downloads folder, look for the large files "
                        "listed, and move any you no longer need to a separate folder "
                        "or the Trash."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "old_downloads",
                        "size_bytes": old_downloads_size,
                        "size_formatted": _fmt_bytes(old_downloads_size),
                        "file_count": len(old_downloads),
                        "files": old_downloads,
                    },
                )
            )

        if scan_note:
            findings.append(
                Finding(
                    title="The search for big files didn't cover everything",
                    description=(
                        scan_note + " The files listed here may not be all of the big "
                        "files on this Mac, and the total may be too low."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.large_files_finder.couldnt_check",
                    data={"type": "couldnt_check", "reason": scan_note},
                )
            )

        # Critical threshold warning (WARNING)
        if total_size >= CRITICAL_TOTAL_SIZE:
            findings.insert(
                0,
                Finding(
                    title=f"Large files are using a lot of space ({_fmt_bytes(total_size)})",
                    description=(
                        f"Files over 1GB on your computer are using {_fmt_bytes(total_size)} "
                        "of storage in total. This is higher than the usual limit of "
                        f"{_fmt_bytes(CRITICAL_TOTAL_SIZE)}.\n\n"
                        "This means your storage is getting full, which can slow down "
                        "your device.\n\n"
                        "What to do: Look at the other findings below to see which specific "
                        "files are the largest, and move the ones you don't need to an "
                        "external drive or the Trash."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "critical_large_files",
                        "size_bytes": total_size,
                        "size_formatted": _fmt_bytes(total_size),
                    },
                ),
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            finding_type = finding.data.get("type", "unknown")

            if finding_type == "critical_large_files":
                actions.append(
                    Action(
                        title="Critical storage warning",
                        description=(
                            f"Large files consuming {finding.data.get('size_formatted', 'unknown')} detected. "
                            f"Review the detailed findings below to identify which files to delete or move. "
                            f"Consider external drives or cloud storage for archival."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "top_large_files":
                file_count = finding.data.get("file_count", 0)
                total_size_str = finding.data.get("size_formatted", "unknown")
                actions.append(
                    Action(
                        title=f"Review {file_count} large files ({total_size_str})",
                        description=(
                            f"Inspect the top 10 largest files listed above. "
                            f"Determine which are needed and which can be safely deleted. "
                            f"Use Finder to inspect file types and delete unnecessary ones."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "categorized_files":
                actions.append(
                    Action(
                        title="Review categorized large files",
                        description=(
                            f"Large files are broken down by type. "
                            f"Disk images (.dmg, .iso) and installers are typically safe to delete after use. "
                            f"Videos and archives may be needed - review before deletion."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "desktop_files":
                size_str = finding.data.get("size_formatted", "unknown")
                file_count = finding.data.get("file_count", 0)
                actions.append(
                    Action(
                        title=f"Organize Desktop files ({file_count} files, {size_str})",
                        description=(
                            f"Large files on Desktop should typically be moved to appropriate folders. "
                            f"This keeps your Desktop clean and can improve performance. "
                            f"Consider moving media files to ~/Downloads or Documents folders."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "old_downloads":
                size_str = finding.data.get("size_formatted", "unknown")
                file_count = finding.data.get("file_count", 0)
                actions.append(
                    Action(
                        title=f"Purge old downloads ({file_count} files, {size_str})",
                        description=(
                            f"{file_count} files in ~/Downloads are older than {OLD_FILES_DAYS} days "
                            f"and larger than {_fmt_bytes(OLD_FILE_SIZE)} each. "
                            f"Review these files carefully before deletion - they are likely forgotten downloads."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    # Folders people actually keep big files in come first; ~/Library (huge, mostly app
    # data) comes last, so a time-limited search covers the likely places.
    _PRIORITY = ("Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures")

    def _find_large_files(self, home: Path, budget_seconds: float = SEARCH_BUDGET_SECONDS) -> list[dict]:
        """Walk the home folder for files over 1 GB, for at most budget_seconds.

        `find` was not used: it buffers its output, so killing it at the time limit
        loses every match. Results are kept as they are found, and the note says what
        was and wasn't covered.
        """
        files: list[dict] = []
        start = time.monotonic()
        skipped = 0

        try:
            top = list(os.scandir(home))
        except OSError:
            self.__dict__["_scan_note"] = "Your home folder couldn't be opened."
            self.__dict__["_scan_failed"] = True
            return files

        def order(entry):
            name = entry.name
            if name in self._PRIORITY:
                return (0, self._PRIORITY.index(name))
            return (2, 0, name) if name == "Library" else (1, 0, name)

        top.sort(key=order)
        finished: list[str] = []
        not_reached: list[str] = []
        timed_out = False

        for entry in top:
            if timed_out or time.monotonic() - start > budget_seconds:
                timed_out = True
                not_reached.append(entry.name)
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                skipped += 1
                continue
            if is_file:
                self._maybe_add(entry, files)
                finished.append(entry.name)
                continue
            if not is_dir:
                continue
            stack = [entry.path]
            cut_short = False
            while stack:
                if time.monotonic() - start > budget_seconds:
                    cut_short = True
                    break
                directory = stack.pop()
                try:
                    with os.scandir(directory) as it:
                        children = list(it)
                except OSError:
                    skipped += 1
                    continue
                for child in children:
                    try:
                        if child.is_dir(follow_symlinks=False):
                            stack.append(child.path)
                        elif child.is_file(follow_symlinks=False):
                            self._maybe_add(child, files)
                    except OSError:
                        continue
            if cut_short:
                timed_out = True
                not_reached.append(f"{entry.name} (partly)")
            else:
                finished.append(entry.name)

        notes = []
        if timed_out:
            notes.append(
                f"The search stopped after {int(budget_seconds)} seconds so the checkup "
                "wouldn't hang. It finished: "
                + (", ".join(finished[:8]) or "nothing")
                + ". It did not finish: "
                + ", ".join(not_reached[:8])
                + ("..." if len(not_reached) > 8 else "")
                + "."
            )
        if skipped:
            notes.append(
                f"{skipped} folder(s) couldn't be opened (macOS privacy protection), so "
                "they were skipped."
            )
        if notes:
            self.__dict__["_scan_note"] = " ".join(notes)
        return files

    @staticmethod
    def _maybe_add(entry, files: list[dict]) -> None:
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            return
        # Space actually used on disk (a sparse file's apparent size can be far larger).
        used = getattr(st, "st_blocks", 0) * 512 or st.st_size
        if used > LARGE_FILE_SIZE:
            files.append({"path": entry.path, "size": used})

    def _find_old_large_downloads(self, downloads_dir: Path) -> list[dict]:
        """Find old files >500MB in Downloads that are older than 90 days."""
        if not downloads_dir.exists():
            return []

        files = []
        cutoff = datetime.now() - timedelta(days=OLD_FILES_DAYS)

        try:
            for item in downloads_dir.iterdir():
                try:
                    if is_file_nofollow(item):
                        size = item.stat().st_size
                        mtime = datetime.fromtimestamp(item.stat().st_mtime)

                        if size > OLD_FILE_SIZE and mtime < cutoff:
                            files.append({
                                "path": str(item),
                                "size": size,
                            })
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            pass

        return sorted(files, key=lambda x: x["size"], reverse=True)

    def _find_large_desktop_files(self, desktop_dir: Path) -> list[dict]:
        """Find large files on Desktop (>1GB)."""
        if not desktop_dir.exists():
            return []

        files = []

        try:
            for item in desktop_dir.iterdir():
                try:
                    if is_file_nofollow(item):
                        size = item.stat().st_size
                        if size > LARGE_FILE_SIZE:
                            files.append({
                                "path": str(item),
                                "size": size,
                            })
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            pass

        return sorted(files, key=lambda x: x["size"], reverse=True)

    def _categorize_files(self, files: list[dict]) -> dict[str, list]:
        """Categorize large files by type."""
        categories = {
            "Videos": [],
            "Disk Images": [],
            "Archives": [],
            "VM Images": [],
            "Other": [],
        }

        for file_info in files:
            path = Path(file_info["path"])
            suffix = path.suffix.lower()

            if suffix in VIDEO_EXTENSIONS:
                categories["Videos"].append(file_info)
            elif suffix in DISK_IMAGE_EXTENSIONS:
                categories["Disk Images"].append(file_info)
            elif suffix in ARCHIVE_EXTENSIONS:
                categories["Archives"].append(file_info)
            elif suffix in VM_IMAGE_EXTENSIONS:
                categories["VM Images"].append(file_info)
            else:
                categories["Other"].append(file_info)

        # Remove empty categories
        return {k: v for k, v in categories.items() if v}


def _fmt_bytes(n: int) -> str:
    """Format bytes as human-readable string."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
