import re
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


class Module(ModuleBase):
    name = "filesystem_health_check"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.filesystem_health_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get filesystem type and info
        fs_info = self._get_filesystem_info()
        if not fs_info:
            findings.append(
                Finding(
                    title="We couldn't check your disk's health",
                    description=(
                        "The check that looks for disk problems didn't finish, so we don't "
                        "know if your storage is healthy. "
                        "This is not the same as saying everything is fine; it just means "
                        "we couldn't see.\n\n"
                        "What to do: Try running the checkup again. If it fails again, "
                        "check that your Mac is updated and restart it, then try once "
                        "more."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "fs_info_retrieval"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Check filesystem type
        fs_type = fs_info.get("type", "Unknown")
        is_apfs = fs_type == "APFS"
        is_hfs_plus = fs_type == "HFS+"

        # Report filesystem type
        findings.append(
            Finding(
                title=f"Your storage type: {fs_type}",
                description=f"Root volume is formatted as {fs_type}.",
                severity=Severity.INFO,
                category=self.category,
                data={"check": "filesystem_type", "type": fs_type},
            )
        )

        # Check if HFS+ (warning - should upgrade)
        if is_hfs_plus:
            findings.append(
                Finding(
                    title="Your Mac is using an older file system",
                    description=(
                        "Your main drive uses HFS+, an older file system. Modern Macs "
                        "use APFS, which is faster and more secure. "
                        "This isn't dangerous, but upgrading gives you better performance.\n\n"
                        "What to do: Nothing urgent. If you want to upgrade, back up your "
                        "data first, then use Disk Utility to convert your drive to APFS."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "hfs_plus_detection"},
                )
            )

        # Check FileVault encryption
        # "/" is the sealed, read-only System volume: diskutil says
        # "Encrypted: No" for it even with FileVault on (the user's data lives
        # on the Data volume). fdesetup is the source of truth; if neither
        # answers, the status is "Unknown", which is not "off".
        encryption_status = (
            self._filevault_status() or fs_info.get("encryption") or "Unknown"
        )
        is_encrypted = encryption_status == "Yes"
        encryption_known = encryption_status in ("Yes", "No")

        findings.append(
            Finding(
                title=f"Disk encryption status: {encryption_status}",
                description=f"FileVault encryption status: {encryption_status}",
                severity=Severity.INFO,
                category=self.category,
                data={"check": "encryption_status", "encrypted": is_encrypted},
            )
        )

        # Check if laptop without FileVault (warning)
        if encryption_known and not is_encrypted and self._is_laptop(profile):
            findings.append(
                Finding(
                    title="Your laptop's data isn't encrypted",
                    description=(
                        "FileVault, which scrambles your files so they can't be read if "
                        "the Mac is lost or stolen, is turned off. "
                        "Since this is a laptop, it's a good idea to turn it on for protection.\n\n"
                        "What to do: Go to System Settings > Privacy & Security > FileVault "
                        "and turn it on. You'll be asked to save a recovery key; keep "
                        "it somewhere safe."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "unencrypted_laptop"},
                )
            )

        # Check APFS-specific health if APFS filesystem
        if is_apfs:
            apfs_health = self._check_apfs_health()
            findings.extend(apfs_health)

        # Check filesystem consistency
        verify_result = self._run_verify_volume()
        verify_findings = self._parse_verify_output(verify_result) if verify_result else []
        findings.extend(verify_findings)
        if not verify_findings:
            # Timed out, failed, or said something we don't recognise: not "clean".
            findings.append(
                Finding(
                    title="Couldn't finish the disk check",
                    description=(
                        "The check of your main drive's structure (diskutil verifyVolume) "
                        "did not finish or gave an answer this checkup does not "
                        "recognise, so the drive's structure was not verified. That is "
                        "not the same as a clean result. You can run First Aid in Disk "
                        "Utility yourself."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.filesystem_health_check.couldnt_check",
                    data={"check": "couldnt_check"},
                )
            )

        # Check inode usage
        inode_info = self._check_inode_usage()
        if inode_info:
            findings.append(inode_info)

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "fs_info_retrieval":
                actions.append(
                    Action(
                        title="Filesystem information retrieval failed",
                        description=(
                            "Unable to retrieve filesystem information. "
                            "Ensure diskutil is available and you have sufficient permissions."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "filesystem_type":
                actions.append(
                    Action(
                        title="Filesystem information",
                        description=(
                            f"Your Mac is using {finding.data.get('type')} filesystem. "
                            "No action required for basic filesystem type information."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "hfs_plus_detection":
                actions.append(
                    Action(
                        title="HFS+ upgrade guidance",
                        description=(
                            "To upgrade your filesystem from HFS+ to APFS: "
                            "(1) Backup all data to external drive; "
                            "(2) Open Disk Utility; "
                            "(3) Select your drive and click Erase; "
                            "(4) Choose APFS as the format; "
                            "(5) Restore data from backup. "
                            "This is a significant operation - consult Apple Support if unsure."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "encryption_status":
                actions.append(
                    Action(
                        title="FileVault encryption information",
                        description=(
                            f"FileVault status: {finding.data.get('encrypted')}. "
                            "You can enable or disable FileVault in System Settings > Privacy & Security > FileVault."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "unencrypted_laptop":
                actions.append(
                    Action(
                        title="Enable FileVault encryption",
                        description=(
                            "To enable FileVault on your laptop: "
                            "(1) Go to System Settings > Privacy & Security; "
                            "(2) Click the lock icon to authenticate; "
                            "(3) Click 'Turn On' next to FileVault; "
                            "(4) Save your recovery key in a safe place; "
                            "(5) Click 'Continue' and wait for encryption to complete (may take hours). "
                            "Your Mac will be protected if lost or stolen."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "apfs_snapshot_count":
                snapshot_count = finding.data.get("snapshot_count", 0)
                actions.append(
                    Action(
                        title="Too many APFS snapshots",
                        description=(
                            f"You have {snapshot_count} APFS snapshots consuming disk space. "
                            "Snapshots are created automatically during updates and Time Machine backups. "
                            "To manage snapshots: "
                            "(1) Open Terminal; "
                            "(2) Run 'diskutil apfs listSnapshots / | grep diskutil' to list snapshots; "
                            "(3) Consider removing old snapshots if disk space is critical. "
                            "Note: Snapshots may be needed for system recovery - only delete if you understand the risk."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "fs_verification_error":
                actions.append(
                    Action(
                        title="Filesystem verification error detected",
                        description=(
                            "Filesystem verification detected errors indicating potential data corruption. "
                            "To repair: "
                            "(1) Shut down your Mac; "
                            "(2) Hold Command + R while powering on (Recovery Mode); "
                            "(3) Wait for macOS Utilities to load; "
                            "(4) Click 'Disk Utility' and select your drive; "
                            "(5) Click 'First Aid' and follow prompts; "
                            "(6) If First Aid finds errors, back up data immediately and consider professional recovery. "
                            "Data corruption is serious - prioritize data backup."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "inode_low":
                inode_percent = finding.data.get("inode_percent", 0)
                actions.append(
                    Action(
                        title="Low inode availability",
                        description=(
                            f"Your filesystem has only {inode_percent:.1f}% inode availability remaining. "
                            "When inodes run out, you cannot create new files even if space is available. "
                            "To free inodes: "
                            "(1) Identify large directories with many files (especially .cache, .npm, node_modules); "
                            "(2) Use disk analysis tools to find and remove unnecessary files; "
                            "(3) Consider cleaning up development caches or temporary files; "
                            "(4) If critical, backup and reformat the drive to reset inode counts."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "apfs_fusion_drive":
                actions.append(
                    Action(
                        title="APFS Fusion Drive detected",
                        description=(
                            "Your Mac uses an APFS Fusion Drive (typical for iMacs). "
                            "Fusion Drives combine SSD and HDD storage for performance. "
                            "Maintenance tips: "
                            "(1) Keep at least 10% free space for tier management; "
                            "(2) Avoid removing the SSD or HDD separately - they're paired; "
                            "(3) Run First Aid regularly to check both tiers; "
                            "(4) Monitor thermal status as HDD may run warm during syncing."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _filevault_status(self) -> str | None:
        """'Yes' / 'No' from `fdesetup status`, or None if it couldn't tell."""
        try:
            result = subprocess.run(
                ["fdesetup", "status"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        out = result.stdout if result.returncode == 0 else ""
        if not isinstance(out, str):
            return None
        if "FileVault is On" in out:
            return "Yes"
        if "FileVault is Off" in out:
            return "No"
        return None

    def _get_filesystem_info(self) -> dict:
        """Get filesystem type and encryption status from diskutil info."""
        try:
            result = subprocess.run(
                ["diskutil", "info", "/"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
            )
            if result.returncode == 0:
                return self._parse_diskutil_info(result.stdout)
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass
        return {}

    def _parse_diskutil_info(self, output: str) -> dict:
        """Parse diskutil info output."""
        info = {}

        # Get filesystem type
        type_match = re.search(r"Type \(Bundle(?: Code)?\):\s+(\S+)", output)
        if type_match:
            fs_type = type_match.group(1).lower()
            if "apfs" in fs_type:
                info["type"] = "APFS"
            elif "hfs" in fs_type:
                info["type"] = "HFS+"
            else:
                info["type"] = fs_type

        # Get encryption status. "FileVault:" reflects the volume group (it is
        # "Yes" for "/" when FileVault is on); "Encrypted:" for the sealed
        # System volume is always "No".
        filevault_match = re.search(r"FileVault:\s+(Yes|No)", output)
        encryption_match = re.search(r"Encrypted:\s+(Yes|No)", output)
        if filevault_match:
            info["encryption"] = filevault_match.group(1)
        elif encryption_match:
            info["encryption"] = encryption_match.group(1)

        return info

    def _check_apfs_health(self) -> list[Finding]:
        """Check APFS-specific health metrics."""
        findings = []

        # Check APFS container
        container_info = self._run_apfs_list()
        if container_info:
            snapshot_findings = self._check_snapshots(container_info)
            findings.extend(snapshot_findings)

            if "Fusion Drive" in container_info:
                findings.append(
                    Finding(
                        title="You have a Fusion Drive",
                        description="Your Mac is using an APFS Fusion Drive with combined SSD/HDD storage.",
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "apfs_fusion_drive"},
                    )
                )

        return findings

    def _run_apfs_list(self) -> str:
        """Run diskutil apfs list and return output."""
        try:
            result = subprocess.run(
                ["diskutil", "apfs", "list"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
            )
            if result.returncode == 0:
                return result.stdout
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass
        return ""

    def _check_snapshots(self, apfs_output: str) -> list[Finding]:
        """Check for excessive APFS snapshots."""
        findings = []

        # Count snapshots. `diskutil apfs list` prints several lines per snapshot
        # ("Snapshot:", "Snapshot Disk:", "Snapshot Mount Point:", "Snapshot Sealed:"),
        # so count only the "Snapshot: <UUID>" line.
        snapshot_lines = [
            line for line in apfs_output.split("\n")
            if re.search(r"Snapshot:\s+[0-9A-Fa-f]{8}-[0-9A-Fa-f-]{27}\b", line)
        ]
        snapshot_count = len(snapshot_lines)

        if snapshot_count > 50:
            findings.append(
                Finding(
                    title=f"Many automatic backups are taking up space ({snapshot_count})",
                    description=(
                        f"Your Mac has {snapshot_count} automatic snapshots, which are "
                        "hidden copies of your files made during updates or backups. "
                        "This is higher than usual and may be using extra disk space.\n\n"
                        "What to do: Nothing urgent. macOS removes these by itself when it "
                        "needs the space, and Time Machine keeps some on purpose."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "apfs_snapshot_count", "snapshot_count": snapshot_count},
                )
            )

        return findings

    def _run_verify_volume(self) -> str:
        """Run diskutil verifyVolume / and return output."""
        try:
            result = subprocess.run(
                ["diskutil", "verifyVolume", "/"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=30,
            )
            return result.stdout + result.stderr
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass
        return ""

    def _parse_verify_output(self, output: str) -> list[Finding]:
        """Parse diskutil verifyVolume output for errors."""
        findings = []

        # Check for verification errors
        if "error" in output.lower() or "appears to be corrupt" in output.lower():
            findings.append(
                Finding(
                    title="Your disk might have errors",
                    description=(
                        "A check of your main drive found signs of possible damage. This "
                        "doesn't mean your files are gone, but it's a warning to act quickly.\n\n"
                        "What to do: Back up your important files right away. Then open "
                        "Disk Utility (Applications > Utilities), select your drive, and "
                        "click First Aid. If it can't repair the drive, ask Apple Support."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    data={"check": "fs_verification_error"},
                )
            )
        elif "appears to be OK" in output or "is OK" in output:
            findings.append(
                Finding(
                    title="Disk health check passed",
                    description="Filesystem verification completed successfully with no errors detected.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "fs_verification_ok"},
                )
            )

        return findings

    def _check_inode_usage(self) -> Finding | None:
        """Check inode usage on the filesystem."""
        try:
            result = subprocess.run(
                ["df", "-i", "/"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
            )
            if result.returncode == 0:
                lines = result.stdout.strip().split("\n")
                if len(lines) > 1:
                    parts = lines[1].split()
                    # df -i columns: Filesystem, inodes, iused, ifree, %iused, Mounted on
                    # parts: [0]=filesystem, [1]=total, [2]=used, [3]=avail, [4]=%used, [5]=iused, [6]=ifree, [7]=%iused, [8]=mount
                    if len(parts) >= 8:
                        try:
                            # Extract inode usage percentage from the %iused column
                            inode_percent_str = parts[7].rstrip("%")
                            inode_percent = float(inode_percent_str)
                            if inode_percent > 85:
                                return Finding(
                                    title=(
                                        f"Your disk is running out of file slots ({inode_percent:.1f}%)"
                                    ),
                                    description=(
                                        f"Your file system is {inode_percent:.1f}% full "
                                        "of file slots (inodes). When these run out, "
                                        "you can't create new files even if you have "
                                        "free space.\n\n"
                                        "What to do: Look for folders with thousands of "
                                        "small files, like hidden cache folders, and delete "
                                        "them. If this keeps happening, consider backing "
                                        "up and resetting your drive."
                                    ),
                                    severity=Severity.WARNING if inode_percent < 95 else Severity.CRITICAL,
                                    category=self.category,
                                    data={"check": "inode_low", "inode_percent": inode_percent},
                                )
                        except (ValueError, IndexError):
                            pass
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass
        return None

    def _is_laptop(self, profile: SystemProfile) -> bool:
        """Determine if this is a laptop based on system profile."""
        # Check if we have battery info in the profile (laptops have batteries)
        # For now, check if it's not an iMac, Mac mini, or Mac Studio
        model = getattr(profile, "cpu_model", "").lower()
        return "imac" not in model and "mac mini" not in model and "studio" not in model
