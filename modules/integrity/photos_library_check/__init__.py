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


class Module(ModuleBase):
    name = "photos_library_check"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check if Photos library exists
        library_path = Path.home() / "Pictures" / "Photos Library.photoslibrary"
        library_exists = library_path.exists() and library_path.is_dir()

        if not library_exists:
            findings.append(
                Finding(
                    title="Your Photos library is missing from its usual spot",
                    description=(
                        "We looked for your Photos library at ~/Pictures/Photos Library.photoslibrary "
                        "but couldn't find it. This usually happens if you moved the folder, "
                        "renamed it, or deleted it. If you still have your photos, they "
                        "might be in a different folder or backed up in iCloud.\n\n"
                        "What to do: Check if the folder exists in a different location "
                        "(like your Desktop or a backup drive). If you are sure it is "
                        "gone, open the Photos app to see if your photos are still there "
                        "via iCloud."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "library_exists", "exists": False},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Library exists - get size
        library_size_bytes = self._get_dir_size(library_path)
        library_size_gb = library_size_bytes / (1024**3)

        findings.append(
            Finding(
                title=f"Photos library size: {library_size_gb:.2f} GB",
                description=f"Photos library at ~/Pictures/Photos Library.photoslibrary is {library_size_gb:.2f} GB.",
                severity=Severity.INFO,
                category=self.category,
                data={"check": "library_size", "size_bytes": library_size_bytes, "size_gb": library_size_gb},
            )
        )

        # Check iCloud Photos status (None = the setting could not be read)
        icloud_photos_enabled = self._is_icloud_photos_enabled()
        if icloud_photos_enabled is None:
            icloud_title = "iCloud Photos: couldn't tell"
            icloud_desc = (
                "This check could not read whether iCloud Photos is turned on. "
                "You can see it in Photos > Settings > iCloud."
            )
        else:
            word = "on" if icloud_photos_enabled else "off"
            icloud_title = f"iCloud Photos: {'Enabled' if icloud_photos_enabled else 'Disabled'}"
            icloud_desc = f"iCloud Photos is currently turned {word}."
        findings.append(
            Finding(
                title=icloud_title,
                description=icloud_desc,
                severity=Severity.INFO,
                category=self.category,
                data={"check": "icloud_photos", "enabled": icloud_photos_enabled},
            )
        )

        # Check storage optimization setting
        optimize_storage_enabled = self._is_optimize_storage_enabled()
        download_originals_enabled = self._is_download_originals_enabled()

        if optimize_storage_enabled:
            storage_setting = "Optimize Storage"
        elif download_originals_enabled:
            storage_setting = "Download Originals"
        elif optimize_storage_enabled is None and download_originals_enabled is None:
            storage_setting = None
        else:
            storage_setting = "Not set"

        if storage_setting is None:
            storage_title = "Photos storage optimization: couldn't tell"
            storage_desc = (
                "This check could not read the Photos storage setting. "
                "You can see it in Photos > Settings > iCloud."
            )
        else:
            storage_title = f"Photos storage optimization: {storage_setting}"
            storage_desc = f"Photos app storage setting is: {storage_setting}."
        findings.append(
            Finding(
                title=storage_title,
                description=storage_desc,
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "storage_optimization",
                    "optimize_storage": optimize_storage_enabled,
                    "download_originals": download_originals_enabled,
                    "setting": storage_setting,
                },
            )
        )

        # Flag warning if library is very large and optimize storage is NOT enabled
        if library_size_gb > 100 and optimize_storage_enabled is False and icloud_photos_enabled is True:
            findings.append(
                Finding(
                    title=(
                        f"Your Photos library is large ({library_size_gb:.2f} GB) and "
                        "using full storage"
                    ),
                    description=(
                        f"Your Photos library takes up {library_size_gb:.2f} GB of space, "
                        "and your Mac is set to keep full-resolution copies of every "
                        "photo on the disk, which can fill up your drive.\n\n"
                        "What to do: If you have space to spare, you can ignore this. "
                        "If you are low on storage, open Photos > Settings > iCloud and "
                        "choose 'Optimize Mac Storage'."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "large_library_no_optimization",
                        "size_gb": library_size_gb,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "library_exists":
                if not finding.data.get("exists"):
                    actions.append(
                        Action(
                            title="Photos library missing",
                            description=(
                                "The Photos library was not found at ~/Pictures/Photos Library.photoslibrary. "
                                "If you recently moved or deleted the library, you can restore it from Time Machine. "
                                "To check Time Machine, open System Preferences > Time Machine and click 'Browse Other Backup Disks'. "
                                "If the library is on an external drive, connect the drive and the Photos app may find it automatically."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check == "library_size":
                size_gb = finding.data.get("size_gb", 0)
                actions.append(
                    Action(
                        title="Photos library size information",
                        description=(
                            f"Your Photos library is {size_gb:.2f} GB. "
                            "Monitor this size periodically as it grows with new photos. "
                            "Ensure you have adequate free disk space (at least 10-20% free is recommended)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "icloud_photos":
                enabled = finding.data.get("enabled")
                if enabled is None:
                    actions.append(
                        Action(
                            title="Check iCloud Photos yourself",
                            description=(
                                "This check could not read the iCloud Photos setting. "
                                "Open Photos > Settings (cmd+,) > iCloud to see whether "
                                "'iCloud Photos' is ticked."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                elif enabled:
                    actions.append(
                        Action(
                            title="iCloud Photos is enabled",
                            description=(
                                "iCloud Photo Library is enabled. Photos are synced to iCloud and accessible on all your devices. "
                                "To disable iCloud Photos, open Photos app > Settings (cmd+,) > iCloud > uncheck 'iCloud Photos'."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                else:
                    actions.append(
                        Action(
                            title="iCloud Photos is disabled",
                            description=(
                                "iCloud Photo Library is not enabled. To enable it, open Photos app > Settings (cmd+,) > iCloud > "
                                "check 'iCloud Photos'. This will sync your photos to iCloud and make them accessible on all your devices."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check == "storage_optimization":
                setting = finding.data.get("setting", "Unknown")
                optimize = finding.data.get("optimize_storage", False)
                download = finding.data.get("download_originals", False)

                if optimize:
                    actions.append(
                        Action(
                            title="Optimize Storage is enabled",
                            description=(
                                "Optimize Storage is enabled. Full-resolution photos are stored in iCloud, "
                                "and your Mac stores optimized, lower-resolution versions locally to save disk space. "
                                "Original files are downloaded when needed."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                elif download:
                    actions.append(
                        Action(
                            title="Download Originals is enabled",
                            description=(
                                "Download Originals is enabled. Full-resolution photos are downloaded and stored on your Mac. "
                                "This provides the fastest access to photos but requires more disk space."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                else:
                    actions.append(
                        Action(
                            title="Photos storage setting unknown",
                            description=(
                                "Could not determine the Photos storage setting. "
                                "Open Photos app > Settings (cmd+,) > iCloud to verify your storage preference."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check == "large_library_no_optimization":
                size_gb = finding.data.get("size_gb", 0)
                actions.append(
                    Action(
                        title="Large Photos library without optimization",
                        description=(
                            f"Your Photos library is {size_gb:.2f} GB and Optimize Storage is disabled. "
                            "To enable Optimize Storage and save disk space: "
                            "1. Open Photos app > Settings (cmd+,) > iCloud "
                            "2. Select 'Optimize Mac Storage' instead of 'Download Originals' "
                            "3. Photos will replace full-resolution images with optimized versions, freeing up disk space. "
                            "Original files remain safely in iCloud."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _read_flag(self, key: str) -> "bool | None":
        """A com.apple.photolibraryd setting: True/False, or None if the key
        isn't there (macOS doesn't store these where `defaults` can see them on
        many Macs) or couldn't be read."""
        try:
            result = subprocess.run(
                ["defaults", "read", "com.apple.photolibraryd", key],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        return result.stdout.strip() == "1"

    def _is_icloud_photos_enabled(self) -> "bool | None":
        return self._read_flag("PQLCloudEnabled")

    def _is_optimize_storage_enabled(self) -> "bool | None":
        return self._read_flag("CloudPhotoLibraryOptimizeStorageEnabled")

    def _is_download_originals_enabled(self) -> "bool | None":
        return self._read_flag("CloudPhotoLibraryDownloadOriginalEnabled")

    def _get_dir_size(self, path: Path) -> int:
        """Recursively calculate directory size in bytes."""
        total = 0
        try:
            for entry in path.rglob("*"):
                if is_file_nofollow(entry):
                    try:
                        total += entry.stat().st_size
                    except (OSError, ValueError):
                        pass
        except Exception:
            pass

        return total
