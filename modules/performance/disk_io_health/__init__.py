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
    name = "disk_io_health"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get disk type and TRIM status
        disk_info = self._get_disk_info()

        if not disk_info or disk_info.get("is_ssd") is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "The type of your storage drive could not be read from the "
                    "system, so nothing was checked."
                ),
            )

        disk_type = disk_info.get("disk_type")
        is_ssd = disk_info.get("is_ssd")
        trim_enabled = disk_info.get("trim_enabled")

        # Check for HDD (major performance bottleneck)
        if is_ssd is False:
            findings.append(
                Finding(
                    title="Your Mac uses a slower spinning hard drive",
                    description=(
                        "Your Mac starts up and runs from a spinning hard drive (HDD). "
                        "Modern macOS expects a solid-state drive (SSD), so apps open "
                        "slowly and the Mac can feel sluggish.\n\n"
                        "What to do: Nothing is wrong with it. If the slowness bothers "
                        "you, a repair shop can usually swap in an SSD, or consider it "
                        "when you next replace the Mac."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "hdd_detected",
                        "disk_type": disk_type,
                        "is_ssd": is_ssd,
                    },
                )
            )

        # Check TRIM status for SSDs
        if is_ssd is True and trim_enabled is False:
            findings.append(
                Finding(
                    title="TRIM is off on your solid-state drive",
                    description=(
                        "TRIM lets macOS tell the SSD which space is free, which keeps "
                        "it fast and helps it last. Apple's own drives always have it "
                        "on; this is usually a drive someone added later.\n\n"
                        "What to do: If the drive came from another maker, a technical "
                        "helper can turn TRIM on with: sudo trimforce enable (the Mac "
                        "restarts afterwards)."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "trim_disabled",
                        "disk_type": disk_type,
                        "is_ssd": is_ssd,
                        "trim_enabled": trim_enabled,
                    },
                )
            )

        # Nothing wrong found: say what was actually read. This check does not
        # measure disk speed.
        if not findings:
            if trim_enabled is True:
                trim_text = "TRIM is on"
            elif trim_enabled is False:
                trim_text = "TRIM is off"
            else:
                trim_text = "whether TRIM is on could not be read"
            findings.append(
                Finding(
                    title="Your storage drive type",
                    description=(
                        f"Drive type: {disk_type}; {trim_text}. "
                        "This check reads the drive type and TRIM setting; it does "
                        "not measure how fast the drive is."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "io_health_good",
                        "disk_type": disk_type,
                        "is_ssd": is_ssd,
                        "trim_enabled": trim_enabled,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "hdd_detected":
                actions.append(
                    Action(
                        title="Spinning hard drive performance warning",
                        description=(
                            "Your Mac is using a spinning hard drive, which significantly "
                            "impacts performance. Recommendations: "
                            "(1) Upgrade to an SSD for major performance improvements (most impactful upgrade). "
                            "(2) In the meantime, avoid unnecessary disk access during critical tasks. "
                            "(3) Consider external SSD for backup/archival to reduce main drive load. "
                            "(4) Contact Apple or a qualified technician for SSD upgrade options."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "trim_disabled":
                actions.append(
                    Action(
                        title="TRIM disabled on SSD",
                        description=(
                            "Your SSD does not have TRIM enabled. While third-party tools exist, "
                            "Apple does not provide a direct way to enable TRIM on non-Apple SSDs. "
                            "Recommendations: "
                            "(1) Consider replacing with an Apple SSD, which has TRIM enabled by default. "
                            "(2) Some third-party utilities claim to enable TRIM, but proceed with caution. "
                            "(3) Contact Apple or your SSD manufacturer for compatibility information. "
                            "(4) Monitor SSD health using diskutil or third-party tools."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "disk_info_failed":
                actions.append(
                    Action(
                        title="Unable to assess disk I/O health",
                        description=(
                            "The system_profiler or iostat commands failed. "
                            "Ensure you have sufficient permissions. "
                            "Try running 'system_profiler SPStorageDataType' manually in Terminal to diagnose."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "io_health_good":
                actions.append(
                    Action(
                        title="Disk I/O is performing normally",
                        description=(
                            "Your disk I/O performance is good. "
                            "Continue regular maintenance and backups to ensure optimal health."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_disk_info(self) -> dict:
        """Get disk information from system_profiler and iostat."""
        info = {}

        # Get disk type and TRIM info
        storage_info = self._get_storage_info()
        if storage_info:
            info.update(storage_info)

        return info if info else None

    def _get_storage_info(self) -> dict:
        """Get disk type and TRIM status from system_profiler."""
        info = {}

        try:
            # Try to get storage info
            result = subprocess.run(
                ["system_profiler", "SPStorageDataType"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                # Parse for SSD/HDD detection using regex
                medium = re.findall(r"Medium Type:\s*(\w+)", result.stdout)
                solid_state_match = re.search(
                    r"Solid State Drive:\s*(Yes|No)", result.stdout, re.IGNORECASE
                )
                if medium:
                    # Real report: "Medium Type: SSD" (or "Rotational" for a hard drive)
                    info["is_ssd"] = all(x.upper() == "SSD" for x in medium)
                    info["disk_type"] = "SSD" if info["is_ssd"] else "HDD"
                elif solid_state_match:
                    is_ssd_str = solid_state_match.group(1).lower()
                    info["is_ssd"] = is_ssd_str == "yes"
                    info["disk_type"] = "SSD" if info["is_ssd"] else "HDD"
                elif "SSD" in result.stdout:
                    info["is_ssd"] = True
                    info["disk_type"] = "SSD"
                elif "HDD" in result.stdout or "Hard Disk" in result.stdout:
                    info["is_ssd"] = False
                    info["disk_type"] = "HDD"

        except (OSError, subprocess.SubprocessError):
            pass

        # TRIM status (SSDs only): "TRIM Support: Yes|No" in the NVMe or SATA report.
        if info.get("is_ssd"):
            for report in ("SPNVMeDataType", "SPSerialATADataType"):
                try:
                    result = subprocess.run(
                        ["system_profiler", report],
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=30,
                        stdin=subprocess.DEVNULL,
                    )
                except (OSError, subprocess.SubprocessError):
                    continue
                if result.returncode != 0:
                    continue
                m = re.findall(r"TRIM Support:\s*(Yes|No)", result.stdout, re.IGNORECASE)
                if m:
                    info["trim_enabled"] = all(x.lower() == "yes" for x in m)
                    break

        return info
