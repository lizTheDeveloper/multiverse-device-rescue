import os
import re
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


class Module(ModuleBase):
    name = "sudo_touchid"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "2s"

    emits_codes = [
        "security.sudo_touchid.touchid_status",
        "security.sudo_touchid.no_fingerprints",
        "security.sudo_touchid.sudo_not_enabled",
        "security.sudo_touchid.applepay_enabled",
        "security.sudo_touchid.no_hardware",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check if Touch ID hardware is available
        has_touchid_hardware = self._has_touchid_hardware()

        # Check enrolled fingerprints
        fingerprint_count = self._get_enrolled_fingerprints()

        # Check if Touch ID for sudo is enabled
        sudo_touchid_enabled = self._is_sudo_touchid_enabled()

        # Check if Touch ID for Apple Pay is enabled
        applepay_touchid_enabled = self._is_applepay_touchid_enabled()

        # Report Touch ID status
        if has_touchid_hardware:
            status = "Touch ID hardware detected"
            if fingerprint_count is None:
                status += "; macOS did not say how many fingerprints are enrolled"
            elif fingerprint_count > 0:
                status += f" with {fingerprint_count} fingerprint(s) enrolled"
            else:
                status += " but no fingerprints enrolled"

            findings.append(
                Finding(
                    title="Touch ID status",
                    description=status,
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.sudo_touchid.touchid_status",
                    data={
                        "check": "touchid_status",
                        "fingerprints": fingerprint_count,
                        "has_hardware": True,
                    },
                )
            )

            # Warn if no fingerprints are enrolled
            if fingerprint_count == 0:
                findings.append(
                    Finding(
                        title="No fingerprints are set up on your Mac",
                        description=(
                            "Your Mac has a Touch ID sensor, but no fingerprints are currently "
                            "saved. Without a fingerprint, you will need to type your "
                            "password to approve system changes.\n\n"
                            "What to do: If you want to use your finger instead of typing "
                            "a password, go to System Settings > Touch ID & Passwords "
                            "and follow the prompts to enroll your fingerprint."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.sudo_touchid.no_fingerprints",
                        data={"check": "no_fingerprints"},
                    )
                )

            # Suggest Touch ID for sudo if not enabled
            if not sudo_touchid_enabled:
                findings.append(
                    Finding(
                        title="Touch ID for sudo not enabled",
                        description=(
                            "Touch ID is not configured for sudo authentication. Enabling this "
                            "provides both convenience and enhanced security by requiring biometric "
                            "authentication for privileged operations."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.sudo_touchid.sudo_not_enabled",
                        data={"check": "sudo_not_enabled"},
                    )
                )

            # Report Apple Pay Touch ID status
            if applepay_touchid_enabled:
                findings.append(
                    Finding(
                        title="Touch ID for Apple Pay enabled",
                        description="Touch ID is configured for Apple Pay authentication.",
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.sudo_touchid.applepay_enabled",
                        data={"check": "applepay_enabled"},
                    )
                )
        else:
            findings.append(
                Finding(
                    title="No Touch ID hardware detected",
                    description=(
                        "This Mac does not have Touch ID hardware. "
                        "Touch ID is available on newer Mac models with M-series chips."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.sudo_touchid.no_hardware",
                    data={"check": "no_hardware", "has_hardware": False},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "touchid_status":
                label = "Touch ID status"
                description = (
                    (
                        f"Found {finding.data['fingerprints']} fingerprint(s) enrolled. "
                        if finding.data.get("fingerprints") is not None
                        else "macOS did not say how many fingerprints are enrolled. "
                    )
                    +
                    "Touch ID provides biometric authentication for your Mac."
                )
            elif check == "no_fingerprints":
                label = "Enroll fingerprints for Touch ID"
                description = (
                    "To enroll fingerprints: System Settings > Touch ID & Password > "
                    "Add Fingerprint (follow the on-screen prompts to scan your fingerprints)"
                )
            elif check == "sudo_not_enabled":
                label = "Enable Touch ID for sudo"
                description = (
                    "To enable (this is only for people who use sudo in Terminal): create "
                    "the file /etc/pam.d/sudo_local, which survives macOS updates, with the "
                    "single line 'auth       sufficient     pam_tid.so'. "
                    "This requires administrator access."
                )
            elif check == "applepay_enabled":
                label = "Touch ID for Apple Pay is enabled"
                description = (
                    "Your Touch ID is configured for Apple Pay. "
                    "This provides secure payment authentication."
                )
            elif check == "no_hardware":
                label = "No Touch ID hardware available"
                description = (
                    "This Mac does not have Touch ID hardware. "
                    "Consider upgrading to a newer Mac model with Touch ID support for enhanced security."
                )
            else:
                continue

            actions.append(
                Action(
                    title=label,
                    description=description,
                    risk_level=RiskLevel.SAFE,
                    success=True,
                    error=None,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    def _has_touchid_hardware(self) -> bool:
        """Check if the Mac has Touch ID hardware.

        Apple silicon Macs have no T2 ("iBridge") chip, so SPiBridgeDataType
        never mentions Touch ID there and a MacBook Pro with Touch ID was told
        "No Touch ID hardware detected". `bioutil -rs` (no admin needed)
        reports "Biometrics functionality: 1" on Macs with a sensor.
        """
        try:
            result = subprocess.run(
                ["bioutil", "-rs"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0 and isinstance(result.stdout, str):
                if "Biometrics functionality: 1" in result.stdout:
                    return True
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            result = subprocess.run(
                ["system_profiler", "SPiBridgeDataType"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return "Touch ID" in result.stdout
        except (OSError, subprocess.TimeoutExpired):
            return False

    def _get_enrolled_fingerprints(self) -> int | None:
        """Number of fingerprints enrolled for the current user, or None if it could not be read.

        `bioutil -c` prints e.g. "User 501:\t1 biometric template(s)".
        (`bioutil -rs` prints settings, one per line, not fingerprints.)
        """
        try:
            result = subprocess.run(
                ["bioutil", "-c"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not isinstance(result.stdout, str):
            return None
        rows = re.findall(r"User\s+(\d+):\s*(\d+)\s+biometric template", result.stdout)
        if not rows:
            return None
        for uid, count in rows:
            if int(uid) == os.getuid():
                return int(count)
        return int(rows[0][1]) if len(rows) == 1 else None

    def _is_sudo_touchid_enabled(self) -> bool:
        """Check if Touch ID for sudo is enabled by checking /etc/pam.d/sudo."""
        try:
            # macOS 14+ keeps local additions in /etc/pam.d/sudo_local (which
            # survives updates); older setups edited /etc/pam.d/sudo itself.
            for sudo_pam_path in (Path("/etc/pam.d/sudo_local"), Path("/etc/pam.d/sudo")):
                if sudo_pam_path.exists():
                    for line in sudo_pam_path.read_text().splitlines():
                        if "pam_tid.so" in line and not line.lstrip().startswith("#"):
                            return True
            return False
        except (OSError, PermissionError):
            return False

    def _is_applepay_touchid_enabled(self) -> bool:
        """Check if Touch ID for Apple Pay is enabled."""
        try:
            result = subprocess.run(
                ["defaults", "read", "com.apple.ApplePay", "ApplePayEnabled"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return result.stdout.strip() == "1"
        except (OSError, subprocess.TimeoutExpired):
            return False
