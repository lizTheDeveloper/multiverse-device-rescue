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
    name = "disk_health"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "10s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get disk info from diskutil info /
        disk_info = self._get_disk_info()
        if not disk_info:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "Couldn't read basic information about the startup disk "
                    "(diskutil failed or timed out), so disk health was not checked. "
                    "You can run First Aid in Disk Utility (Applications > Utilities)."
                ),
            )

        # Check SMART status
        smart_status = disk_info.get("smart_status")
        if smart_status in (None, "Not Supported"):
            # Macs report no S.M.A.R.T. status for many internal (Apple) and
            # external drives. That is "not reported", not "healthy" and not "failing".
            findings.append(
                Finding(
                    title="Your disk doesn't report a health status",
                    description=(
                        "macOS didn't give a S.M.A.R.T. health status for the startup "
                        "disk, so its health was not checked this way. That is not the "
                        "same as the disk being healthy.\n\n"
                        "What to do: Nothing urgent. Keep your backups up to date."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "smart_not_reported", "smart_status": smart_status},
                )
            )
        elif smart_status != "Verified":
            severity = (
                Severity.CRITICAL
                if smart_status in ("Failing", "About to Fail")
                else Severity.WARNING
            )
            findings.append(
                Finding(
                    title=f"Your disk is reporting a problem ({smart_status})",
                    description=(
                        f"Your computer's storage drive is reporting a status of '{smart_status}'. "
                        "This is a warning sign that the drive may be wearing out or "
                        "failing. It does not mean your data is lost right now, but it "
                        "is a good idea to protect your files.\n\n"
                        "What to do: Back up your important files to an external drive "
                        "or cloud storage as soon as possible. If the status says 'Failing', "
                        "treat this as urgent."
                    ),
                    severity=severity,
                    category=self.category,
                    data={"check": "smart_status", "smart_status": smart_status},
                )
            )

        # Check disk type
        disk_type = disk_info.get("disk_type") or "type not reported"
        is_ssd = disk_info.get("is_ssd")

        # Get free space percentage for context
        free_pct_str = disk_info.get("free_pct_str") or "not reported"

        # Add informational finding about disk type and health status
        if any(f.data.get("check") == "smart_status" for f in findings):
            findings[0].data["disk_type"] = disk_type
            findings[0].data["is_ssd"] = is_ssd
            findings[0].data["free_pct_str"] = free_pct_str
        elif smart_status == "Verified":
            findings.append(
                Finding(
                    title="Disk SMART status is healthy",
                    description=(
                        f"Disk type: {disk_type}. "
                        f"SMART status: {smart_status}. "
                        f"Free space: {free_pct_str}."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "disk_healthy",
                        "smart_status": smart_status,
                        "disk_type": disk_type,
                        "is_ssd": is_ssd,
                        "free_pct_str": free_pct_str,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "smart_status":
                smart_status = finding.data.get("smart_status")
                actions.append(
                    Action(
                        title="Disk SMART status warning",
                        description=(
                            f"Disk SMART status is '{smart_status}'. "
                            "This may indicate disk failure. "
                            "Recommendations: (1) Back up all data immediately to an external drive. "
                            "(2) Verify backups are readable and complete. "
                            "(3) If status is 'Failing', do not continue using the device for critical work. "
                            "(4) Contact an Apple Authorized Service Provider or qualified technician "
                            "for disk replacement."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "disk_info_failed":
                actions.append(
                    Action(
                        title="Unable to assess disk health",
                        description=(
                            "The diskutil info command failed. "
                            "Ensure you have sufficient permissions and the disk is accessible. "
                            "Try running 'diskutil info /' manually in Terminal to diagnose."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "disk_healthy":
                actions.append(
                    Action(
                        title="Disk health is normal",
                        description=(
                            "Your disk SMART status is verified and healthy. "
                            "Continue regular backups to protect your data."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_disk_info(self) -> dict:
        """Get disk information from diskutil info /."""
        try:
            result = subprocess.run(
                ["diskutil", "info", "/"],
                capture_output=True,
                text=True,
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=30,
            )
            if result.returncode != 0:
                return {}
            return _parse_diskutil_info(result.stdout)
        except (OSError, subprocess.SubprocessError):
            return {}


def _parse_diskutil_info(output: str) -> dict:
    """Parse diskutil info output to extract disk health and type information."""
    info = {}

    # Extract SMART status
    smart_match = re.search(r"SMART Status:\s*(.+?)(?:\n|$)", output)
    if smart_match:
        info["smart_status"] = smart_match.group(1).strip()

    # Extract disk type (SSD vs HDD)
    # Look for "Solid State: Yes/No" or similar
    ssd_match = re.search(r"Solid State:\s*(Yes|No)", output, re.IGNORECASE)
    if ssd_match:
        is_ssd = ssd_match.group(1).lower() == "yes"
        info["is_ssd"] = is_ssd
        info["disk_type"] = "SSD" if is_ssd else "HDD"
    else:
        info["is_ssd"] = None
        info["disk_type"] = "Unknown"

    # Free space. APFS prints "Container Free Space: 50.3 GB (50267877376 Bytes) ...";
    # older HFS+ Macs print "Free Space:" / "Total Size:".
    free_bytes = _bytes_after(output, ("Container Free Space", "Volume Free Space", "Free Space"))
    total_bytes = _bytes_after(output, ("Container Total Space", "Disk Size", "Total Size"))
    if free_bytes is not None and total_bytes:
        free_pct = free_bytes / total_bytes * 100
        info["free_pct_str"] = f"{free_pct:.1f}% ({_fmt_gb(free_bytes)} free)"
    elif free_bytes is not None:
        info["free_pct_str"] = f"{_fmt_gb(free_bytes)} free"

    return info


def _parse_size_string(size_str: str) -> int:
    """Convert size string like '100 GB' to bytes."""
    match = re.match(r"([\d.]+)\s*([KMGT])B", size_str, re.IGNORECASE)
    if not match:
        return 0

    value = float(match.group(1))
    unit = match.group(2).upper()

    units = {"K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}
    return int(value * units.get(unit, 1))


def _bytes_after(output: str, labels) -> int | None:
    """Byte count for the first label found: '(50267877376 Bytes)' or '256 GB'."""
    for label in labels:
        m = re.search(rf"^\s*{re.escape(label)}:\s*(.+)$", output, re.MULTILINE)
        if not m:
            continue
        line = m.group(1)
        exact = re.search(r"\((\d+) Bytes\)", line)
        if exact:
            return int(exact.group(1))
        approx = re.match(r"\s*([\d.]+\s*[KMGT]B)", line)
        if approx:
            return _parse_size_string(approx.group(1)) or None
    return None


def _fmt_gb(n: int) -> str:
    # decimal units, as Finder and diskutil show them
    return f"{n / 1000**3:.1f} GB" if n < 1000**4 else f"{n / 1000**4:.1f} TB"
