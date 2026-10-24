import json
import subprocess
from typing import Optional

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
    name = "win_activation"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = ["integrity.win_activation.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get activation info from WMI
        activation_info = self._get_activation_info()

        if not activation_info:
            findings.append(
                Finding(
                    title="We could not check your Windows activation status",
                    description=(
                        "The check could not read your Windows license information, so "
                        "activation was not checked. That is not the same as Windows "
                        "being activated.\n\n"
                        "What to do: Look in Settings > System > Activation to see the "
                        "status yourself."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_activation.couldnt_check",
                    data={"check": "unable_to_check"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        license_status = activation_info.get("license_status")
        license_status_text = _get_license_status_text(license_status)
        product_name = activation_info.get("product_name", "Windows")

        # Check activation status
        if license_status == 1:
            # Licensed - all good
            findings.append(
                Finding(
                    title=f"{product_name} is activated",
                    description=(
                        f"Windows is properly activated with status: {license_status_text}. "
                        "Your system is properly licensed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "activated",
                        "license_status": license_status,
                        "status_text": license_status_text,
                        "product_name": product_name,
                    },
                )
            )
        elif license_status in (2, 3, 4, 6):
            # In grace period (OOBGrace, OOTGrace, NonGenuineGrace)
            findings.append(
                Finding(
                    title=f"{product_name} is in a temporary grace period",
                    description=(
                        f"Your copy of {product_name} is currently in a grace period ({license_status_text}). "
                        "This means the software is working, but it is not fully activated "
                        "yet. \n\n"
                        "What to do: Activate it before the grace period ends. Go to "
                        "Settings > System > Activation to enter your product key or "
                        "link your account."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "grace_period",
                        "license_status": license_status,
                        "status_text": license_status_text,
                        "product_name": product_name,
                    },
                )
            )
        elif license_status == 0:
            # Unlicensed
            findings.append(
                Finding(
                    title=f"{product_name} is not activated",
                    description=(
                        f"Your copy of {product_name} is not activated. Some features, such as "
                        "personalization, are limited until you activate it. It does not "
                        "make the computer less safe by itself.\n\n"
                        "What to do: Go to Settings > System > Activation to enter "
                        "your product key or purchase a license."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "not_activated",
                        "license_status": license_status,
                        "status_text": license_status_text,
                        "product_name": product_name,
                    },
                )
            )
        elif license_status == 5:
            # Notification
            findings.append(
                Finding(
                    title=f"{product_name} activation notification",
                    description=(
                        f"Windows is showing activation notification: {license_status_text}. "
                        "Activation may be pending."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "notification",
                        "license_status": license_status,
                        "status_text": license_status_text,
                        "product_name": product_name,
                    },
                )
            )
        else:
            # Unknown status
            findings.append(
                Finding(
                    title=f"{product_name} has an unrecognized activation status",
                    description=(
                        f"We found an unusual activation code ({license_status}) for {product_name}. "
                        "Your computer is probably fine, but we cannot be 100% sure of "
                        "your license status.\n\n"
                        "What to do: Go to Settings > System > Activation to double-check "
                        "your status manually. If it shows as activated there, you can "
                        "ignore this finding."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "unknown_status",
                        "license_status": license_status,
                        "product_name": product_name,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")
            product_name = finding.data.get("product_name", "Windows")
            status_text = finding.data.get("status_text", "Unknown")

            if check == "activated":
                actions.append(
                    Action(
                        title=f"{product_name} is properly activated",
                        description=(
                            "Your Windows system is properly activated and licensed. "
                            "No action required."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "grace_period":
                actions.append(
                    Action(
                        title=f"Activate {product_name}",
                        description=(
                            f"Windows is in grace period ({status_text}). "
                            "You have approximately 30 days to activate. "
                            "Go to Settings > System > Activation and activate using your product key or Microsoft account."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "not_activated":
                actions.append(
                    Action(
                        title=f"Activate {product_name} immediately",
                        description=(
                            "Windows is not activated. "
                            "Go to Settings > System > Activation and activate using a valid product key or your Microsoft account. "
                            "Contact your system administrator or Microsoft support if you need assistance."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "notification":
                actions.append(
                    Action(
                        title=f"{product_name} activation in progress",
                        description=(
                            f"Windows is showing activation notification ({status_text}). "
                            "Your activation may be processing. "
                            "If activation does not complete within 24 hours, "
                            "go to Settings > System > Activation to complete the process."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "unable_to_check":
                actions.append(
                    Action(
                        title="Unable to verify activation status",
                        description=(
                            "This check requires administrator privileges. "
                            "Run this diagnostic as Administrator to check Windows activation status, "
                            "or manually check Settings > System > Activation."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            else:  # unknown_status
                actions.append(
                    Action(
                        title=f"Verify {product_name} activation manually",
                        description=(
                            "The activation status could not be determined. "
                            "Please go to Settings > System > Activation to verify your activation status manually."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_activation_info(self) -> Optional[dict]:
        """Windows activation information from WMI (the Windows product only).

        ``SoftwareLicensingProduct`` also lists Office and other Microsoft products,
        so the query is limited to the Windows application ID. No administrator
        rights are needed.
        """
        ps_cmd = (
            "Get-CimInstance SoftwareLicensingProduct "
            "-Filter \"ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' "
            "AND PartialProductKey IS NOT NULL\" | "
            "Select-Object Name, LicenseStatus | "
            "ConvertTo-Json"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        return _parse_activation_info(result.stdout)


def _parse_activation_info(json_output: str) -> Optional[dict]:
    """Parse PowerShell JSON output from Get-CimInstance SoftwareLicensingProduct."""
    if not json_output.strip():
        return None

    try:
        data = json.loads(json_output)
        # Handle both single object and array
        if isinstance(data, dict):
            data = [data]
        rows = [r for r in data if isinstance(r, dict) and r.get("LicenseStatus") is not None]
        if not rows:
            return None
        # If Windows has several keys, the licensed one is the one in effect.
        data = next((r for r in rows if r.get("LicenseStatus") == 1), rows[0])

        return {
            "product_name": data.get("Name") or "Windows",
            "license_status": data.get("LicenseStatus"),
        }
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return None


def _get_license_status_text(status_code: int) -> str:
    """Convert license status code to human-readable text."""
    status_map = {
        0: "Unlicensed",
        1: "Licensed",
        2: "Out of Box Grace Period",
        3: "Out of Tolerance Grace Period",
        4: "Non-Genuine Grace Period",
        5: "Notification",
        6: "Extended Grace Period",
    }
    return status_map.get(status_code, f"status code {status_code}")
