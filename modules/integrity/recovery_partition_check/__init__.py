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
    name = "recovery_partition_check"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check if Apple Silicon (firmware recovery always available)
        is_apple_silicon = self._is_apple_silicon(profile)

        # Get diskutil list output to find recovery partition
        diskutil_list = self._run_diskutil_list()
        if not diskutil_list.strip():
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "Couldn't get the disk list from your Mac (diskutil failed or "
                    "timed out), so the Recovery partition was not checked."
                ),
            )
        recovery_info = _parse_diskutil_list(diskutil_list)

        # If no recovery partition found
        if not recovery_info.get("recovery_found"):
            if is_apple_silicon:
                # Apple Silicon always has firmware recovery
                findings.append(
                    Finding(
                        title="Recovery partition not listed on this Apple Silicon Mac",
                        description=(
                            "The disk list on this Mac (Apple Silicon) did not show a "
                            "Recovery volume. Apple Silicon Macs can still open recovery "
                            "by turning the Mac off, then pressing and holding the power "
                            "button until startup options appear, and choosing Options."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "apple_silicon_recovery",
                            "recovery_found": False,
                            "apple_silicon": True,
                        },
                    )
                )
            else:
                # Intel Mac without recovery partition is critical
                findings.append(
                    Finding(
                        title="Your Mac is missing its recovery partition",
                        description=(
                            "Your Mac does not have a Recovery partition. This is a special "
                            "area on your disk that lets you reinstall macOS or fix disk "
                            "problems if your computer won't start normally. Without it, "
                            "you cannot use the built-in recovery tools. You can still "
                            "use Internet Recovery, but that requires a strong internet "
                            "connection and takes longer.\n\n"
                            "What to do: Nothing urgent. Reinstalling macOS puts the recovery "
                            "tools back. Until then, Internet Recovery still works if your "
                            "Mac won't start."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "no_recovery_partition",
                            "recovery_found": False,
                            "apple_silicon": False,
                        },
                    )
                )
        else:
            # Recovery partition found - check its size
            recovery_size = recovery_info.get("recovery_size_mb", 0)

            if recovery_size < 500:
                findings.append(
                    Finding(
                        title=(
                            f"Your recovery partition is smaller than usual ({recovery_size}MB)"
                        ),
                        description=(
                            f"Your Mac's Recovery partition is only {recovery_size}MB. "
                            "This section is usually 500MB to 1GB. If it is too small, "
                            "the recovery tools might not work correctly when you need "
                            "them.\n\n"
                            "What to do: Nothing urgent. Reinstalling macOS puts the recovery "
                            "tools back in full. Until then, Internet Recovery still works "
                            "if your Mac won't start."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "small_recovery_partition",
                            "recovery_size_mb": recovery_size,
                        },
                    )
                )
            else:
                # Recovery partition is healthy
                findings.append(
                    Finding(
                        title=f"Recovery partition found ({recovery_size}MB)",
                        description=(
                            f"A Recovery partition is present and has a normal size of {recovery_size}MB. "
                            "You can use it to reinstall macOS or use Disk Utility."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "recovery_partition_healthy",
                            "recovery_size_mb": recovery_size,
                            "recovery_found": True,
                        },
                    )
                )

        # Always report Apple Silicon status if applicable
        if is_apple_silicon and recovery_info.get("recovery_found"):
            findings.append(
                Finding(
                    title="Apple Silicon Mac detected",
                    description=(
                        "This Mac has Apple Silicon. To open recovery, turn the Mac off, "
                        "then press and hold the power button until startup options "
                        "appear, and choose Options."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "apple_silicon_detected", "apple_silicon": True},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "no_recovery_partition":
                actions.append(
                    Action(
                        title="Recovery partition missing guidance",
                        description=(
                            "To recreate the Recovery partition, you need to:\n\n"
                            "1. Download macOS from the App Store\n"
                            "2. Create a bootable USB installer using the downloaded macOS\n"
                            "3. Boot from the USB and use Disk Utility to restore or partition the drive\n"
                            "4. Reinstall macOS, which will recreate the Recovery partition\n\n"
                            "Alternatively, you can use Internet Recovery (Command+Option+R on startup) "
                            "to reinstall macOS without a Recovery partition."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "small_recovery_partition":
                recovery_size = finding.data.get("recovery_size_mb")
                actions.append(
                    Action(
                        title="Recovery partition is undersized guidance",
                        description=(
                            f"Your Recovery partition is {recovery_size}MB, smaller than the typical 500MB-1GB. "
                            "To fix this, you can reinstall macOS to recreate it properly:\n\n"
                            "1. Boot into Recovery Mode (Command+R on startup)\n"
                            "2. Use Disk Utility to repair the drive (if possible)\n"
                            "3. Reinstall macOS from Recovery, which will recreate a proper Recovery partition\n\n"
                            "If Recovery Mode won't boot, use Internet Recovery (Command+Option+R) instead."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "recovery_partition_healthy":
                recovery_size = finding.data.get("recovery_size_mb")
                actions.append(
                    Action(
                        title="Recovery partition is healthy",
                        description=(
                            f"Your Recovery partition is healthy at {recovery_size}MB. "
                            "You can use it to boot into Recovery Mode (Command+R on startup) "
                            "to reinstall macOS or repair your drive with Disk Utility."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "apple_silicon_recovery":
                actions.append(
                    Action(
                        title="Firmware recovery available on Apple Silicon",
                        description=(
                            "This Mac has firmware-based recovery built in. You can always:\n\n"
                            "1. Press and hold the power button to force shutdown\n"
                            "2. Restart and hold Command+Option+R to enter Internet Recovery\n"
                            "3. Use Recovery to reinstall macOS or repair your drive\n\n"
                            "A traditional Recovery partition is not required on Apple Silicon Macs."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "apple_silicon_detected":
                actions.append(
                    Action(
                        title="Apple Silicon provides fallback recovery",
                        description=(
                            "Your Mac has Apple Silicon with firmware-based recovery. "
                            "Internet Recovery is always available, providing a reliable fallback "
                            "for reinstalling macOS and repairing your drive."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _is_apple_silicon(self, profile: SystemProfile) -> bool:
        """Check if system is Apple Silicon (M-series). Intel Macs with a T2 chip are not."""
        cpu = profile.cpu_model.lower() if profile.cpu_model else ""
        # Check for Apple Silicon indicators: M1, M2, M3, M4, etc., or T2
        return bool(re.search(r"\b(apple m|m\d)", cpu))

    def _run_diskutil_list(self) -> str:
        """Run diskutil list and return output."""
        try:
            result = subprocess.run(
                ["diskutil", "list"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            return result.stdout if result.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _run_diskutil_info(self, device: str) -> str:
        """Run diskutil info on a device and return output."""
        try:
            result = subprocess.run(
                ["diskutil", "info", device],
                capture_output=True,
                text=True,
                errors="replace",
            )
            return result.stdout
        except (OSError, subprocess.SubprocessError):
            return ""


_UNIT_MB = {"KB": 1 / 1024, "MB": 1, "GB": 1024, "TB": 1024 * 1024}


def _size_mb(value: str, unit: str) -> int:
    return int(float(value) * _UNIT_MB[unit.upper()])


def _parse_diskutil_list(output: str) -> dict:
    """Find a Recovery volume in `diskutil list`.

    Real lines (macOS 26, APFS):
        3:        Apple_APFS_Recovery Container disk2   5.4 GB   disk2
        4:                APFS Volume Recovery          2.6 GB   disk3s3
    Older Macs: "Apple_Boot Recovery HD   650.0 MB   disk0s3".
    The volume line is preferred for the size; the container line proves it exists.
    """
    info = {"recovery_found": False, "recovery_size_mb": 0}
    size = r"(\d+(?:\.\d+)?)\s*([KMGT]B)"
    for pattern in (
        rf"APFS Volume\s+Recovery\b.*?\s{size}",
        rf"Apple_Boot\s+Recovery.*?\s{size}",
        rf"Apple_APFS_Recovery\b.*?\s{size}",
        rf"APFS\s+Recovery\b.*?\s{size}",
    ):
        m = re.search(pattern, output)
        if m:
            info["recovery_found"] = True
            info["recovery_size_mb"] = _size_mb(m.group(1), m.group(2))
            break
    return info
