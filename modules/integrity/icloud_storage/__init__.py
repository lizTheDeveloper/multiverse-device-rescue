import json
import os
import plistlib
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
from rescue.fsbounds import is_file_nofollow


# A scan gives each check 60 s; walking big iCloud/Documents folders can take
# minutes, so all file walks share this budget and anything unfinished is
# reported as not measured.
TOTAL_BUDGET_SECONDS = 40


class Module(ModuleBase):
    name = "icloud_storage"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.icloud_storage.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        self._deadline = time.monotonic() + TOTAL_BUDGET_SECONDS
        self._not_measured: list[str] = []

        # The plan size and what is used are not stored on this Mac in any
        # place this check can read, so they are reported as not readable.
        findings.append(
            Finding(
                title="Could not check iCloud storage usage",
                description=(
                    "This Mac does not keep your iCloud plan size or how much "
                    "of it is used in a place this check can read, so that was "
                    "not checked. You can see it in System Settings > Apple "
                    "Account > iCloud."
                ),
                severity=Severity.INFO,
                category=self.category,
                code="integrity.icloud_storage.couldnt_check",
                data={"check": "icloud_storage", "available": False},
            )
        )


        # Check iCloud Drive enabled status and cache size
        services = self._read_icloud_services()
        if services is None:
            findings.append(
                Finding(
                    title="Could not read this Mac's iCloud settings",
                    description=(
                        "This Mac's iCloud settings file could not be read, so "
                        "whether iCloud Drive and Desktop & Documents sync are "
                        "on was not checked. This is not the same as them being "
                        "off. You can see both in System Settings > Apple "
                        "Account > iCloud."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.icloud_storage.couldnt_check",
                    data={"check": "icloud_settings_unreadable"},
                )
            )
            icloud_drive_enabled = False
            desktop_docs_sync_enabled = None
            cache_size_bytes = 0
        else:
            icloud_drive_enabled = self._is_icloud_drive_enabled(services)
            desktop_docs_sync_enabled = self._is_desktop_documents_sync_enabled(services)
            cache_size_bytes = self._get_icloud_cache_size() if icloud_drive_enabled else 0

        if services is None:
            pass
        elif icloud_drive_enabled:
            findings.append(
                Finding(
                    title="iCloud Drive is enabled",
                    description="iCloud Drive is currently enabled on this device.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "icloud_drive_enabled", "enabled": True},
                )
            )

            if cache_size_bytes > 0:
                cache_size_gb = cache_size_bytes / (1024**3)
                findings.append(
                    Finding(
                        title=f"iCloud files stored on this Mac: {cache_size_gb:.2f} GB",
                        description=(
                            f"Total size of ~/Library/Mobile Documents/ (iCloud local cache): {cache_size_gb:.2f} GB. "
                            "This is a local cache of your iCloud files."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "cache_size",
                            "size_bytes": cache_size_bytes,
                            "size_gb": cache_size_gb,
                        },
                    )
                )
        else:
            findings.append(
                Finding(
                    title="iCloud Drive is disabled",
                    description="iCloud Drive is not currently enabled on this device.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "icloud_drive_enabled", "enabled": False},
                )
            )

        # Check Desktop & Documents sync status
        if desktop_docs_sync_enabled is None:
            pass
        elif desktop_docs_sync_enabled:
            findings.append(
                Finding(
                    title="Desktop & Documents sync is enabled",
                    description="iCloud Desktop & Documents sync is currently enabled.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "desktop_docs_sync", "enabled": True},
                )
            )

            # Check local Desktop and Documents folder sizes
            desktop_docs_size = self._get_desktop_documents_size()
            if desktop_docs_size > 0:
                size_gb = desktop_docs_size / (1024**3)
                severity = Severity.WARNING if size_gb > 5 else Severity.INFO
                findings.append(
                    Finding(
                        title=f"Desktop & Documents folders take up {size_gb:.2f} GB",
                        description=(
                            f"Your local Desktop and Documents folders total {size_gb:.2f} "
                            "GB. Because iCloud sync is on, these files count against "
                            "your iCloud storage limit. Just make sure you have enough "
                            "iCloud space so your files keep syncing.\n\n"
                            "What to do: Nothing is required right now. If you run out "
                            "of iCloud space, you can turn off Desktop & Documents sync "
                            "in System Settings > Apple Account > iCloud."
                        ),
                        severity=severity,
                        category=self.category,
                        data={
                            "check": "desktop_docs_size",
                            "size_bytes": desktop_docs_size,
                            "size_gb": size_gb,
                        },
                    )
                )
        else:
            findings.append(
                Finding(
                    title="Desktop & Documents sync is disabled",
                    description="iCloud Desktop & Documents sync is not currently enabled.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "desktop_docs_sync", "enabled": False},
                )
            )

        # Check for large files in iCloud Drive
        large_files = self._find_large_files_in_icloud()
        if large_files:
            findings.append(
                Finding(
                    title=f"Found {len(large_files)} large file(s) in iCloud Drive",
                    description=(
                        f"Found {len(large_files)} files larger than 100 MB in iCloud Drive. "
                        "Large files consume significant quota. Consider reviewing and removing files you no longer need."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "large_files",
                        "count": len(large_files),
                        "files": large_files,
                    },
                )
            )

        if self._not_measured:
            findings.append(
                Finding(
                    title="Some folder sizes could not be measured",
                    description=(
                        "These were too big to measure in the time allowed, so they "
                        "are left out rather than guessed: "
                        + ", ".join(sorted(set(self._not_measured)))
                        + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.icloud_storage.couldnt_check",
                    data={"check": "not_measured", "folders": sorted(set(self._not_measured))},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "icloud_storage":
                actions.append(
                    Action(
                        title="iCloud plan size isn't readable here",
                        description=(
                            "This Mac doesn't keep your iCloud plan size or how much "
                            "is used where this check can read it. You can see both in "
                            "System Settings > Apple Account > iCloud."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "icloud_drive_enabled":
                if finding.data.get("enabled"):
                    actions.append(
                        Action(
                            title="iCloud Drive is enabled",
                            description=(
                                "iCloud Drive is enabled. Your documents are synced to iCloud. "
                                "To disable, go to System Settings > [Your Name] > iCloud > iCloud Drive and toggle off."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                else:
                    actions.append(
                        Action(
                            title="iCloud Drive is disabled",
                            description=(
                                "iCloud Drive is disabled. To enable, go to System Settings > [Your Name] > iCloud > "
                                "iCloud Drive and toggle on."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check == "cache_size":
                size_gb = finding.data.get("size_gb", 0)
                actions.append(
                    Action(
                        title="iCloud local cache status",
                        description=(
                            f"Your local iCloud cache is {size_gb:.2f} GB. "
                            "This is a local copy of your iCloud files. macOS manages this space automatically."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "desktop_docs_sync":
                if finding.data.get("enabled"):
                    actions.append(
                        Action(
                            title="Desktop & Documents sync is enabled",
                            description=(
                                "Desktop & Documents sync is enabled. Your Desktop and Documents folders are backed up to iCloud. "
                                "Ensure you have sufficient iCloud quota. To disable, go to System Settings > [Your Name] > iCloud > "
                                "iCloud Drive > Options and uncheck 'Desktop & Documents Folders'."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                else:
                    actions.append(
                        Action(
                            title="Desktop & Documents sync is disabled",
                            description=(
                                "Desktop & Documents sync is disabled. Your Desktop and Documents are not synced to iCloud. "
                                "To enable, go to System Settings > [Your Name] > iCloud > iCloud Drive > Options and check "
                                "'Desktop & Documents Folders'."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check == "desktop_docs_size":
                size_gb = finding.data.get("size_gb", 0)
                actions.append(
                    Action(
                        title="Desktop & Documents folder size",
                        description=(
                            f"Your Desktop and Documents folders total {size_gb:.2f} GB. "
                            "With Desktop & Documents sync enabled, this entire size consumes your iCloud quota. "
                            "Consider moving large files elsewhere or disabling sync if you don't need it."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "large_files":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"Large files detected in iCloud",
                        description=(
                            f"Found {count} files larger than 100 MB in iCloud Drive. "
                            "Large files consume significant storage quota. "
                            "Review and consider deleting files you no longer need. "
                            "Access iCloud.com or the Finder to manage your iCloud files."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _read_icloud_services(self) -> list[dict] | None:
        """The iCloud services of every signed-in account, from
        ~/Library/Preferences/MobileMeAccounts.plist (Accounts[].Services[],
        each with a Name such as MOBILE_DOCUMENTS or CLOUDDESKTOP).

        Returns [] when no account is signed in, and None when the file could
        not be read (which is not the same as "off").
        """
        path = Path.home() / "Library" / "Preferences" / "MobileMeAccounts.plist"
        try:
            with open(path, "rb") as f:
                data = plistlib.load(f)
        except (OSError, plistlib.InvalidFileException, ValueError):
            return None
        accounts = data.get("Accounts") if isinstance(data, dict) else None
        if not isinstance(accounts, list):
            return None
        services: list[dict] = []
        for account in accounts:
            if isinstance(account, dict):
                services.extend(
                    sv for sv in account.get("Services", []) if isinstance(sv, dict)
                )
        return services

    def _is_icloud_drive_enabled(self, services: list[dict]) -> bool:
        """iCloud Drive is the MOBILE_DOCUMENTS service with Enabled = true."""
        return any(
            sv.get("Name") == "MOBILE_DOCUMENTS" and sv.get("Enabled") is True
            for sv in services
        )

    def _is_desktop_documents_sync_enabled(self, services: list[dict]) -> bool:
        """Desktop & Documents sync is the CLOUDDESKTOP service, status 'active'."""
        return any(
            sv.get("Name") == "CLOUDDESKTOP" and sv.get("status") == "active"
            for sv in services
        )

    def _get_icloud_cache_size(self) -> int:
        """Get the size of ~/Library/Mobile Documents/ directory in bytes."""
        try:
            cache_path = Path.home() / "Library" / "Mobile Documents"
            if cache_path.exists() and cache_path.is_dir():
                return self._get_dir_size(cache_path, "iCloud Drive cache") or 0
        except Exception:
            pass

        return 0

    def _get_desktop_documents_size(self) -> int:
        """Get the combined size of Desktop and Documents folders in bytes
        (0, with the folders named as not measured, if the budget ran out)."""
        total = 0
        try:
            home = Path.home()
            for folder in ["Desktop", "Documents"]:
                folder_path = home / folder
                if folder_path.exists() and folder_path.is_dir():
                    size = self._get_dir_size(folder_path, folder)
                    if size is None:
                        return 0
                    total += size
        except Exception:
            pass

        return total

    def _find_large_files_in_icloud(self, size_threshold: int = 100 * 1024 * 1024) -> list[str]:
        """Files larger than size_threshold (default 100 MB) in iCloud Drive,
        within the time budget."""
        large_files = []
        icloud_path = Path.home() / "Library" / "Mobile Documents" / "com~apple~CloudDocs"
        try:
            if not (icloud_path.exists() and icloud_path.is_dir()):
                return large_files
            for root, dirs, files in os.walk(icloud_path):
                if time.monotonic() > self._deadline:
                    self._not_measured.append("iCloud Drive large-file search (partly searched)")
                    break
                for name in files:
                    full = os.path.join(root, name)
                    try:
                        if os.path.islink(full):
                            continue
                        if os.lstat(full).st_size > size_threshold:
                            large_files.append(os.path.relpath(full, icloud_path))
                    except OSError:
                        pass
        except Exception:
            pass

        return large_files

    def _get_dir_size(self, path: Path, label: str = "") -> int | None:
        """Recursive size in bytes, or None (and `label` noted as not
        measured) if the time budget ran out first."""
        total = 0
        try:
            for root, dirs, files in os.walk(path):
                if time.monotonic() > self._deadline:
                    self._not_measured.append(label or str(path))
                    return None
                for name in files:
                    full = os.path.join(root, name)
                    try:
                        if not os.path.islink(full):
                            total += os.lstat(full).st_size
                    except OSError:
                        pass
        except Exception:
            pass

        return total
