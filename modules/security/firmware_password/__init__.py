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
    name = "firmware_password"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "2s"

    emits_codes = [
        "security.firmware_password.chip_type_detection_failed",
        "security.firmware_password.chip_type",
        "security.firmware_password.firmware_password_set",
        "security.firmware_password.firmware_password_not_set",
        "security.firmware_password.firmware_password_unknown",
        "security.firmware_password.firmware_password_permission_denied",
        "security.firmware_password.firmware_password_unavailable",
        "security.firmware_password.startup_security_info",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Detect chip type
        chip_type = self._get_chip_type()

        if chip_type is None:
            findings.append(
                Finding(
                    title="We could not tell if your Mac uses Intel or Apple Silicon",
                    description=(
                        "We tried to check your Mac's startup security settings, but first "
                        "we need to know what kind of chip it has. We couldn't detect "
                        "that, so we couldn't finish this specific check. This does not "
                        "mean your Mac is unsafe; it just means we couldn't verify this "
                        "one detail.\n\n"
                        "What to do: Nothing right now. You can see your chip in the "
                        "Apple menu > About This Mac."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.firmware_password.chip_type_detection_failed",
                    data={"check": "chip_type_detection"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Add info about chip type
        findings.append(
            Finding(
                title=f"Your chip type: {chip_type}",
                description=f"This Mac uses {chip_type} processor.",
                severity=Severity.INFO,
                category=self.category,
                code="security.firmware_password.chip_type",
                data={"check": "chip_type", "chip_type": chip_type},
            )
        )

        if chip_type == "Intel":
            self._check_intel_firmware_password(findings)
        elif chip_type == "Apple Silicon":
            self._check_apple_silicon_startup_security(findings)

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """
        Provide informational guidance on firmware password and startup security.
        Does not modify the system.
        """
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "firmware_password_not_set":
                actions.append(
                    Action(
                        title="Enable Firmware Password on Intel Mac",
                        description=(
                            "Firmware password adds another layer of protection by "
                            "requiring a password before the Mac can be started up from an "
                            "external drive or into Recovery Mode. This is important for "
                            "protecting against physical device theft and unauthorized access.\n\n"
                            "To enable:\n"
                            "1. Reboot into Recovery Mode (Cmd+R during startup)\n"
                            "2. Go to Utilities > Firmware Password Utility\n"
                            "3. Click Set Password and create a secure password\n"
                            "4. Remember this password - it cannot be easily reset\n\n"
                            "Note: If you forget the firmware password, you will need to "
                            "contact Apple Support or visit an Apple Store for assistance."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "firmware_password_set":
                actions.append(
                    Action(
                        title="Firmware Password Status: Protected",
                        description=(
                            "This Mac has a firmware password set, which provides protection "
                            "against unauthorized startup from external media and access to "
                            "Recovery Mode. This is good security practice for asset protection."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "startup_security_info":
                actions.append(
                    Action(
                        title="Startup Security Utility Status",
                        description=(
                            "Apple Silicon Macs use the Startup Security Utility instead of "
                            "a firmware password. It can only be opened from Recovery, so "
                            "Reclaim City did not check it. To look at it yourself:\n"
                            "1. Shut down the Mac\n"
                            "2. Press and hold the power button until startup options appear\n"
                            "3. Choose Options, then Continue\n"
                            "4. Choose Utilities > Startup Security Utility and select your disk\n"
                            "The usual setting, Full Security, is the right one for most people."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "chip_type":
                # No action needed for chip type info
                pass

        return FixResult(module_name=self.name, actions=actions)

    def _get_chip_type(self) -> str | None:
        """
        Returns "Intel", "Apple Silicon", or None if it can't be told.

        hw.optional.arm64 is 1 on Apple Silicon even for a program running under
        Rosetta (where `uname -m` wrongly says x86_64); it doesn't exist on Intel.
        """
        try:
            result = subprocess.run(
                ["/usr/sbin/sysctl", "-n", "hw.optional.arm64"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
            if result.returncode == 0 and result.stdout.strip() == "1":
                return "Apple Silicon"
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            result = subprocess.run(
                ["/usr/bin/uname", "-m"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
            if result.returncode != 0:
                return None
            arch = result.stdout.strip().lower()
            if "arm" in arch:
                return "Apple Silicon"
            elif "x86" in arch:
                return "Intel"
            return None
        except (OSError, subprocess.SubprocessError):
            return None

    def _check_intel_firmware_password(self, findings: list) -> None:
        """
        Check firmware password status on Intel Macs using firmwarepasswd -check.
        Adds findings to the list.
        """
        try:
            result = subprocess.run(
                ["/usr/libexec/firmwarepasswd", "-check"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
            output = result.stdout.lower() + result.stderr.lower()
            # Documented output: "Password Enabled: Yes" or "Password Enabled: No"
            state = re.search(r"password enabled:\s*(yes|no)\b", output)
            state = state.group(1) if state else None

            if state == "yes":
                findings.append(
                    Finding(
                        title="Firmware password: Set",
                        description=(
                            "A firmware password is set on this Intel Mac. "
                            "This provides protection against unauthorized startup from "
                            "external drives and access to Recovery Mode, which is important "
                            "for stolen device protection and IT asset management."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.firmware_password.firmware_password_set",
                        data={"check": "firmware_password_set"},
                    )
                )
            elif state == "no":
                findings.append(
                    Finding(
                        title="Your Mac's startup security is not locked",
                        description=(
                            "Your Mac does not have a startup security password set. This "
                            "means that if someone has physical access to your Mac, they "
                            "could potentially restart it and access a special recovery "
                            "mode to reset your password or install software. It is a "
                            "precaution for if your device is lost or stolen.\n\n"
                            "What to do: On an Intel Mac, restart while holding Command-R, "
                            "then choose Utilities > Firmware Password Utility and set a "
                            "firmware password. Write it down somewhere safe: if it's lost, "
                            "only Apple can remove it."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.firmware_password.firmware_password_not_set",
                        data={"check": "firmware_password_not_set"},
                    )
                )
            else:
                # Unable to determine status
                findings.append(
                    Finding(
                        title="Firmware password: Status unknown",
                        description=(
                            "The firmware password status could not be determined. "
                            "This check may require administrator privileges to run properly."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.firmware_password.firmware_password_unknown",
                        data={"check": "firmware_password_unknown"},
                    )
                )

        except PermissionError:
            findings.append(
                Finding(
                    title="Firmware password: Needs admin access",
                    description=(
                        "The firmware password check requires administrator (sudo) privileges. "
                        "Run this check with elevated privileges to determine the status."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.firmware_password.firmware_password_permission_denied",
                    data={"check": "firmware_password_permission_denied"},
                )
            )
        except (OSError, subprocess.SubprocessError):  # includes timeouts
            findings.append(
                Finding(
                    title="Firmware password: Check not possible",
                    description=(
                        "Unable to check firmware password status. "
                        "The firmwarepasswd utility may not be available on this system."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.firmware_password.firmware_password_unavailable",
                    data={"check": "firmware_password_unavailable"},
                )
            )

    def _check_apple_silicon_startup_security(self, findings: list) -> None:
        """
        Check Startup Security Utility status on Apple Silicon Macs.
        Adds findings to the list.
        """
        # macOS doesn't let a normal program read the Startup Security setting
        # (it is only shown in Recovery), so nothing about it is checked here.
        findings.append(
            Finding(
                title="Startup security settings (Apple Silicon): not checked",
                description=(
                    "Apple Silicon Macs don't use a firmware password. Their startup "
                    "security is set in the Startup Security Utility in Recovery, which "
                    "this check can't read from inside macOS. So nothing about it was "
                    "checked; this is not the same as it being fine.\n\n"
                    "What to do: Nothing needed. To look at it yourself, shut down, then "
                    "press and hold the power button until startup options appear, choose "
                    "Options, and open Utilities > Startup Security Utility."
                ),
                severity=Severity.INFO,
                category=self.category,
                code="security.firmware_password.startup_security_info",
                data={"check": "startup_security_info"},
            )
        )
