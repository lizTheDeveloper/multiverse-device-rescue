import os
import re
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


class Module(ModuleBase):
    name = "icloud_status"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 45
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check iCloud account status
        account_info = self._get_icloud_account_info()
        if account_info is None:
            findings.append(
                Finding(
                    title="iCloud is not signed in",
                    description="No iCloud account is currently signed in on this device.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "icloud_account", "signed_in": False},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # iCloud is signed in
        findings.append(
            Finding(
                title=f"iCloud account signed in: {account_info}",
                description=f"iCloud account '{account_info}' is currently signed in.",
                severity=Severity.INFO,
                category=self.category,
                data={"check": "icloud_account", "signed_in": True, "account": account_info},
            )
        )

        # Check Desktop & Documents sync status (Finder's own settings)
        desktop_on, documents_on = self._desktop_documents_sync()
        if desktop_on or documents_on:
            both = desktop_on and documents_on
            what = "Desktop & Documents" if both else ("Desktop" if desktop_on else "Documents")
            findings.append(
                Finding(
                    title=f"{what} sync is enabled",
                    description=f"iCloud sync is turned on for your {what} folder(s).",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "sync_enabled", "sync_enabled": True,
                          "desktop": desktop_on, "documents": documents_on},
                )
            )

            # Check for .icloud placeholder files (older macOS) which mean files
            # are still online-only
            icloud_files, complete = self._count_icloud_placeholder_files()
            if icloud_files > 0:
                at_least = "" if complete else "at least "
                findings.append(
                    Finding(
                        title=f"Found {at_least}{icloud_files} iCloud placeholder files",
                        description=(
                            f"Your Mac has {at_least}{icloud_files} files that are stored in iCloud "
                            "and not yet downloaded. These are placeholders, not errors. "
                            "Your Mac keeps them online until you open them."
                            + ("" if complete else " Counting stopped early, so there may be more.")
                            + "\n\nWhat to do: Nothing. If you need a specific file "
                            "immediately, open it and check your internet connection."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "icloud_files", "count": icloud_files,
                              "complete": complete},
                    )
                )
        elif desktop_on is None and documents_on is None:
            findings.append(
                Finding(
                    title="Couldn't tell whether Desktop & Documents sync is on",
                    description=(
                        "Finder's iCloud settings could not be read, so this was not "
                        "checked. That is not the same as sync being off."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "sync_unknown"},
                )
            )
        else:
            findings.append(
                Finding(
                    title="Desktop & Documents sync is disabled",
                    description="iCloud Desktop & Documents sync is not currently enabled.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "sync_enabled", "sync_enabled": False},
                )
            )

        # Check iCloud Drive cache size
        cache_size_bytes, cache_complete = self._get_icloud_cache_size()
        if cache_size_bytes > 0:
            cache_size_gb = cache_size_bytes / (1024**3)
            at_least = "" if cache_complete else "at least "
            findings.append(
                Finding(
                    title=f"Local iCloud cache: {at_least}{cache_size_gb:.2f} GB",
                    description=(
                        f"Size of ~/Library/Mobile Documents/ (iCloud local cache): {at_least}{cache_size_gb:.2f} GB."
                        + ("" if cache_complete else " Counting stopped early, so the real size is larger.")
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "cache_size", "size_bytes": cache_size_bytes, "size_gb": cache_size_gb},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "icloud_account":
                if finding.data.get("signed_in"):
                    account = finding.data.get("account", "unknown")
                    actions.append(
                        Action(
                            title="iCloud account status",
                            description=f"iCloud account '{account}' is signed in. Verify this is the correct account.",
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                else:
                    actions.append(
                        Action(
                            title="No iCloud account signed in",
                            description=(
                                "To sign in to iCloud, open System Settings > [Your Name] > iCloud "
                                "(or System Settings > Apple Account > iCloud on newer macOS versions). "
                                "Then sign in with your Apple ID."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check == "sync_enabled":
                if finding.data.get("sync_enabled"):
                    actions.append(
                        Action(
                            title="Desktop & Documents sync is enabled",
                            description=(
                                "Files from your Desktop and Documents folders are being synced to iCloud. "
                                "To disable this, open System Settings > [Your Name] > iCloud > iCloud Drive > "
                                "Options, and uncheck 'Desktop & Documents Folders'."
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
                                "Desktop & Documents sync is not enabled. To enable it, open System Settings > "
                                "[Your Name] > iCloud > iCloud Drive > Options, and check 'Desktop & Documents Folders'. "
                                "This will sync your Desktop and Documents folders to iCloud."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check == "icloud_files":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title="iCloud sync in progress",
                        description=(
                            f"Found {count} .icloud placeholder files. This indicates that files are still being synced "
                            "to your local drive. This is normal behavior during initial sync or when adding new files. "
                            "Allow some time for the sync to complete. If .icloud files persist for days, "
                            "check your internet connection and iCloud Drive status."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "cache_size":
                size_gb = finding.data.get("size_gb", 0)
                actions.append(
                    Action(
                        title="iCloud local cache size",
                        description=(
                            f"Your local iCloud cache (~~/Library/Mobile Documents/) is {size_gb:.2f} GB. "
                            "This is normal and expected. These files are cached copies of iCloud-synced documents. "
                            "They will be removed if iCloud cache space is needed for other data."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_icloud_account_info(self) -> str | None:
        """Get iCloud account information from defaults."""
        try:
            result = subprocess.run(
                # The accounts live in the MobileMeAccounts domain. The old
                # read of a "com.apple.iCloud.plist" domain, which doesn't
                # exist, said "iCloud is not signed in" on every Mac.
                ["defaults", "read", "MobileMeAccounts", "Accounts"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
            if result.returncode != 0:
                return None

            # AccountID (the Apple Account's email) or, on older macOS,
            # MobileMeAccountDisplay.
            for key in ("AccountID", "MobileMeAccountDisplay"):
                match = re.search(rf'\b{key}\s*=\s*"?([^";]+)"?;', result.stdout)
                if match:
                    return match.group(1).strip()
            return None
        except (OSError, subprocess.SubprocessError):
            return None

    def _desktop_documents_sync(self) -> tuple[bool, bool]:
        """(Desktop synced, Documents synced) from Finder's FXICloudDrive* settings."""
        def flag(key: str) -> bool | None:
            try:
                result = subprocess.run(
                    ["defaults", "read", "com.apple.finder", key],
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    timeout=15,
                )
            except (OSError, subprocess.SubprocessError):
                return None
            if result.returncode == 0:
                return result.stdout.strip() == "1"
            # An absent key really means the setting is off; any other failure is unknown
            return False if "does not exist" in (result.stderr or "") else None

        return flag("FXICloudDriveDesktop"), flag("FXICloudDriveDocuments")

    def _count_icloud_placeholder_files(self, budget_seconds: float = 8.0) -> tuple[int, bool]:
        """Count .icloud placeholder files in Desktop and Documents.

        Returns (count, complete); complete is False if the time budget ran out.
        """
        count = 0
        deadline = time.monotonic() + budget_seconds
        home = Path.home()
        for folder in ("Desktop", "Documents"):
            for _root, _dirs, files in os.walk(home / folder, followlinks=False):
                count += sum(1 for f in files if f.endswith(".icloud"))
                if time.monotonic() > deadline:
                    return count, False
        return count, True

    def _get_icloud_cache_size(self, budget_seconds: float = 10.0) -> tuple[int, bool]:
        """Size of ~/Library/Mobile Documents/ in bytes, and whether the count finished."""
        deadline = time.monotonic() + budget_seconds
        total = 0
        base = Path.home() / "Library" / "Mobile Documents"
        for root, _dirs, files in os.walk(base, followlinks=False):
            for name in files:
                entry = Path(root) / name
                if is_file_nofollow(entry):
                    try:
                        st = entry.stat()
                        total += st.st_blocks * 512  # allocated on disk, not online-only size
                    except (OSError, ValueError):
                        pass
            if time.monotonic() > deadline:
                return total, False
        return total, True
