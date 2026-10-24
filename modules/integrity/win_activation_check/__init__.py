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
    name = "win_activation_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_activation_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get activation status
        activation_info = self._get_activation_status()
        if not activation_info:
            findings.append(
                Finding(
                    title="We couldn't check whether Windows is activated",
                    description=(
                        "The check could not read Windows' license information, so "
                        "activation was not checked. That isn't the same as everything "
                        "being fine.\n\n"
                        "What to do: Look in Settings > System > Activation to see the "
                        "status yourself."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_activation_check.couldnt_check",
                    data={"check": "activation_check_failed"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        is_activated = activation_info.get("is_activated", False)
        in_grace_period = activation_info.get("in_grace_period", False)
        license_type = activation_info.get("license_type") or "not reported"
        license_status = activation_info.get("license_status") or "not reported"

        # Grace period (Windows works, activation is due)
        if in_grace_period:
            findings.append(
                Finding(
                    title="Windows is in its activation grace period",
                    description=(
                        "Windows works fully for now, but it needs to be activated before "
                        f"the grace period ends. Windows reports: {license_status}.\n\n"
                        "What to do: Open Settings > System > Activation and enter your "
                        "product key or sign in with the Microsoft account the license "
                        "belongs to."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "grace_period",
                        "license_type": license_type,
                    },
                )
            )
        elif not is_activated:
            findings.append(
                Finding(
                    title="Windows is not activated",
                    description=(
                        f"Windows reports its activation status as {license_status}. You "
                        "may see a watermark, and some personalization settings are locked. "
                        "It doesn't make the computer less safe on its own, but an unlicensed "
                        "copy may not be genuine.\n\n"
                        "What to do: Open Settings > System > Activation and enter your "
                        "product key or sign in with the Microsoft account the license "
                        "belongs to."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "not_activated",
                        "license_status": license_status,
                        "license_type": license_type,
                    },
                )
            )
        else:
            findings.append(
                Finding(
                    title="Windows is activated",
                    description=(
                        f"Windows reports its license as {license_status}. "
                        f"License type: {license_type}."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "activated",
                        "license_type": license_type,
                        "license_status": license_status,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "not_activated":
                license_type = finding.data.get("license_type", "Unknown")
                actions.append(
                    Action(
                        title="Windows is not activated",
                        description=(
                            f"Your Windows installation is not activated. License type: {license_type}. "
                            "To activate Windows: "
                            "(1) Open Settings > System > Activation. "
                            "(2) Click 'Activate' to activate Windows using a product key "
                            "or your Microsoft account. "
                            "(3) If you have a digital license linked to your account, sign in with that account. "
                            "(4) If you have a new product key, enter it in the Settings interface. "
                            "(5) If you need help, visit https://support.microsoft.com/en-us/windows/activation"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "grace_period":
                license_type = finding.data.get("license_type", "Unknown")
                actions.append(
                    Action(
                        title="Windows is in grace period",
                        description=(
                            f"Your Windows is in the grace period and needs to be activated soon. "
                            f"License type: {license_type}. "
                            "To activate Windows before the grace period expires: "
                            "(1) Open Settings > System > Activation. "
                            "(2) Click 'Activate' to activate Windows using a product key "
                            "or your Microsoft account. "
                            "(3) Complete the activation process. "
                            "Activating during the grace period ensures uninterrupted access to all features."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "activation_check_failed":
                actions.append(
                    Action(
                        title="Unable to check Windows activation status",
                        description=(
                            "Windows' license information could not be read. "
                            "Check Settings > System > Activation yourself."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "activated":
                actions.append(
                    Action(
                        title="Windows is properly activated",
                        description=(
                            "Your Windows installation is properly activated and licensed. "
                            "Continue to maintain your activation by keeping your system up to date "
                            "and protecting your digital license or product key."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_activation_status(self) -> Optional[dict]:
        """Windows activation from WMI ``SoftwareLicensingProduct``.

        ``LicenseStatus`` is a number, so this works on every Windows language
        and for volume (KMS) licensing, which ``slmgr``'s English text did not:
        0 unlicensed, 1 licensed, 2 out-of-box grace, 3 out-of-tolerance grace,
        4 non-genuine grace, 5 notification, 6 extended grace.
        """
        ps_cmd = (
            "Get-CimInstance SoftwareLicensingProduct "
            "-Filter \"ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' "
            "AND PartialProductKey IS NOT NULL\" | "
            "Select-Object Name, Description, LicenseStatus | ConvertTo-Json"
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


_STATUS_TEXT = {
    0: "unlicensed",
    1: "licensed",
    2: "in the out-of-box grace period",
    3: "in the out-of-tolerance grace period",
    4: "in the non-genuine grace period",
    5: "in notification mode",
    6: "in an extended grace period",
}


def _license_channel(description: str) -> str:
    """OEM / Volume / Retail from the product description, e.g. '... OEM_DM channel'."""
    d = (description or "").upper()
    for key, label in (("OEM", "OEM"), ("VOLUME", "Volume"), ("RETAIL", "Retail")):
        if key in d:
            return label
    return ""


def _parse_activation_info(json_output: str) -> Optional[dict]:
    """Parse the JSON from ``Get-CimInstance SoftwareLicensingProduct``; None if unusable."""
    if not (json_output or "").strip():
        return None
    try:
        data = json.loads(json_output)
    except json.JSONDecodeError:
        return None
    if isinstance(data, dict):
        data = [data]
    rows = [r for r in data if isinstance(r, dict) and isinstance(r.get("LicenseStatus"), int)]
    if not rows:
        return None
    # With several Windows keys, the licensed one is in effect.
    row = next((r for r in rows if r["LicenseStatus"] == 1), rows[0])
    status = row["LicenseStatus"]
    return {
        "is_activated": status == 1,
        "in_grace_period": status in (2, 3, 4, 6),
        "license_status": _STATUS_TEXT.get(status, f"status code {status}"),
        "license_type": _license_channel(row.get("Description") or ""),
    }
