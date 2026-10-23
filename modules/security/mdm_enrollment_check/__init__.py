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
    name = "mdm_enrollment_check"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.mdm_enrollment_check.mdm_enrollment",
        "security.mdm_enrollment_check.restrictions_profiles",
        "security.mdm_enrollment_check.all_profiles",
        "security.mdm_enrollment_check.dep_status",
        "security.mdm_enrollment_check.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        enrollment_info = self._check_enrollment_status()
        profiles_info = self._get_profiles_list()

        not_checked = []
        if not enrollment_info["read"]:
            not_checked.append(
                "The enrollment status (whether this computer is managed by an organization) "
                "couldn't be read."
            )
        if not profiles_info["read"]:
            not_checked.append("The list of configuration profiles couldn't be read.")
        elif not profiles_info["computer_wide_checked"]:
            not_checked.append(
                "Computer-wide configuration profiles can only be listed by an administrator, "
                "and this check doesn't ask for a password, so only profiles for your own "
                "account were checked. To see every profile, open System Settings > General > "
                "Device Management (Privacy & Security > Profiles on older macOS)."
            )

        if not enrollment_info["read"] and not profiles_info["read"]:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "The macOS profiles tool didn't give an answer, so device management "
                    "couldn't be checked."
                ),
            )

        # Check for MDM enrollment
        if enrollment_info["enrolled"]:
            mdm_server = enrollment_info.get("mdm_server")
            server_text = mdm_server or "(server name wasn't shown)"
            if profiles_info["read"]:
                profile_line = (
                    f"Installed configuration profiles found: {profiles_info['profile_count']}\n"
                )
            else:
                profile_line = "Installed configuration profiles: couldn't be read.\n"

            findings.append(
                Finding(
                    title=(
                        f"Managed by: {mdm_server}"
                        if mdm_server
                        else "This computer is managed by an organization"
                    ),
                    description=(
                        f"Device is enrolled in Mobile Device Management (MDM). "
                        f"MDM Server: {server_text}\n"
                        f"{profile_line}"
                        "This is typical for corporate or managed devices. "
                        "Contact your IT administrator for enrollment details."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.mdm_enrollment_check.mdm_enrollment",
                    data={
                        "check": "mdm_enrollment",
                        "mdm_server": mdm_server,
                        "profile_count": profiles_info["profile_count"] if profiles_info["read"] else None,
                    },
                )
            )

        # Check for restrictions profiles
        restrictions = profiles_info.get("restrictions_profiles", [])
        if restrictions:
            findings.append(
                Finding(
                    title=(
                        f"Restrictions are limiting your device: {len(restrictions)} profile(s)"
                    ),
                    description=(
                        f"Your device has {len(restrictions)} restriction profile(s) installed: "
                        f"{', '.join(restrictions)}. These profiles can block you from "
                        "installing apps, changing settings, or using certain features. "
                        "If you work for a company, this is likely normal. However, if "
                        "you do not work for a company or did not expect these restrictions, "
                        "it is important to check if someone else installed them to control "
                        "your device.\n\n"
                        "If you think someone close to you set this up to monitor you, "
                        "removing it can alert them. Talk to an advocate first (US National "
                        "Domestic Violence Hotline: 1-800-799-7233, or text START to "
                        "88788).\n\n"
                        "What to do: If you have a job, ask your IT department if these "
                        "profiles are expected. If you do not have a job, or if you did "
                        "not expect these restrictions, look in "
                        "System Settings > General > Device Management (Privacy & Security > Profiles on older macOS)."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.mdm_enrollment_check.restrictions_profiles",
                    data={
                        "check": "restrictions_profiles",
                        "profiles": restrictions,
                    },
                )
            )

        # List all installed profiles if any exist
        all_profiles = profiles_info.get("all_profiles", [])
        if all_profiles:
            findings.append(
                Finding(
                    title=f"Configuration profiles: {len(all_profiles)} installed",
                    description=(
                        f"Installed configuration profiles:\n"
                        + "\n".join(f"  - {p}" for p in sorted(all_profiles))
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.mdm_enrollment_check.all_profiles",
                    data={
                        "check": "all_profiles",
                        "profiles": all_profiles,
                    },
                )
            )

        if enrollment_info.get("dep_enabled"):
            findings.append(
                Finding(
                    title="Device Enrollment Program (DEP) enabled",
                    description=(
                        "Device has Device Enrollment Program (DEP) enabled. "
                        "This allows automated device enrollment and management. "
                        "This is typical for enterprise-managed devices."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.mdm_enrollment_check.dep_status",
                    data={"check": "dep_status"},
                )
            )

        if not_checked:
            findings.append(self._couldnt_check_finding(not_checked))

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "mdm_enrollment":
                mdm_server = finding.data.get("mdm_server") or "your organization's MDM"
                actions.append(
                    Action(
                        title="Review MDM enrollment",
                        description=(
                            f"Your device is enrolled in MDM with server: {mdm_server}.\n"
                            "This is managed by your IT department. "
                            "If you have questions about the enrollment, "
                            "contact your IT support or administrator.\n\n"
                            "To view enrollment details, run:\n"
                            "  sudo profiles show -verbose"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "restrictions_profiles":
                profiles = finding.data.get("profiles", [])
                profile_list = ", ".join(profiles)
                actions.append(
                    Action(
                        title="Review configuration restrictions",
                        description=(
                            f"Configuration profiles with restrictions: {profile_list}.\n"
                            "These profiles may limit system functionality. "
                            "If restrictions are unexpected or problematic, "
                            "contact your IT administrator for assistance.\n"
                            "Do not attempt to remove MDM profiles yourself."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "all_profiles":
                actions.append(
                    Action(
                        title="Review installed configuration profiles",
                        description=(
                            "To manage configuration profiles, open System Settings > "
                            "General > Profiles & Device Management.\n"
                            "To view detailed profile information, run:\n"
                            "  sudo profiles list -verbose"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "dep_status":
                actions.append(
                    Action(
                        title="Review DEP status",
                        description=(
                            "Device Enrollment Program (DEP) is enabled on this device. "
                            "This is typical for corporate devices. "
                            "Contact your IT administrator if you have questions."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _check_enrollment_status(self) -> dict:
        """Check if device is enrolled in MDM / enrolled through DEP.

        Real output (macOS 26, normal user):
            Enrolled via DEP: No
            MDM enrollment: No

        Returns dict with 'read' (False if the command failed), 'enrolled',
        'dep_enabled' and 'mdm_server' (None if it wasn't shown).
        """
        try:
            result = subprocess.run(
                ["profiles", "status", "-type", "enrollment"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
        except Exception:
            return {"read": False, "enrolled": False, "dep_enabled": False}

        if result.returncode != 0 or not result.stdout.strip():
            return {"read": False, "enrolled": False, "dep_enabled": False}

        enrolled = False
        dep_enabled = False
        mdm_server = None
        for line in result.stdout.split("\n"):
            key, sep, value = line.partition(":")
            if not sep:
                continue
            key = key.strip().lower()
            value = value.strip()
            if key == "mdm enrollment":
                enrolled = value.lower().startswith("yes")
            elif key == "enrolled via dep":
                dep_enabled = value.lower().startswith("yes")
            elif key in ("mdm server", "mdm enrollment server") and value:
                mdm_server = value
        return {
            "read": True,
            "enrolled": enrolled,
            "dep_enabled": dep_enabled,
            "mdm_server": mdm_server,
        }

    def _get_profiles_list(self) -> dict:
        """Get list of installed configuration profiles.

        Computer-wide profiles can only be listed by an administrator (root).
        Without that, `profiles list` shows only the signed-in user's own
        profiles, so the result is flagged 'computer_wide_checked': False.

        Returns dict with:
        - 'read': False if no profile list could be read at all
        - 'computer_wide_checked': bool
        - 'profile_count': int
        - 'all_profiles': list of profile names
        - 'restrictions_profiles': list of restriction profile names
        """
        empty = {
            "read": False,
            "computer_wide_checked": False,
            "profile_count": 0,
            "all_profiles": [],
            "restrictions_profiles": [],
        }
        computer_wide = True
        result = None
        try:
            result = subprocess.run(
                ["sudo", "-n", "profiles", "list", "-verbose"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
        except Exception:
            result = None

        if result is None or result.returncode != 0:
            # No admin rights without a password prompt: read the user's own profiles.
            computer_wide = False
            try:
                result = subprocess.run(
                    ["profiles", "list", "-verbose"],
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    timeout=15,
                )
            except Exception:
                return empty
            if result.returncode != 0:
                return empty

        all_profiles = []
        restrictions_profiles = []

        # Parse profile list output
        # Format: attribute: name / value: <name>
        lines = result.stdout.split("\n")
        prev_is_name_attr = False
        for line in lines:
            line = line.strip()
            if not line:
                prev_is_name_attr = False
                continue

            if line.lower().startswith("attribute: name"):
                prev_is_name_attr = True
                continue

            if prev_is_name_attr and line.lower().startswith("value:"):
                parts = line.split(":", 1)
                if len(parts) > 1:
                    profile_name = parts[1].strip()
                    if profile_name and profile_name not in all_profiles:
                        all_profiles.append(profile_name)
                        if any(
                            term in profile_name.lower()
                            for term in ["restrict", "parental", "managed", "content filter"]
                        ):
                            restrictions_profiles.append(profile_name)

            prev_is_name_attr = False

        return {
            "read": True,
            "computer_wide_checked": computer_wide,
            "profile_count": len(all_profiles),
            "all_profiles": all_profiles,
            "restrictions_profiles": restrictions_profiles,
        }

    def _couldnt_check_finding(self, missing: list[str]) -> Finding:
        return Finding(
            title="Couldn't fully check for device management",
            description=(
                "This check hasn't looked at everything, so no profiles found is not the "
                "same as none installed. "
                + " ".join(missing)
            ),
            severity=Severity.INFO,
            category=self.category,
            code="security.mdm_enrollment_check.couldnt_check",
            data={"check": "couldnt_check", "not_checked": missing},
        )
