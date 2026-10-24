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
    name = "screen_time_password"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = ["integrity.screen_time_password.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        """Check Screen Time passcode and parental controls configuration.

        Checks:
        - Screen Time is enabled
        - Screen Time passcode is set (critical for enforcing controls)
        - Content restrictions configuration
        - Parental controls on child accounts
        """
        findings = []

        # Check if Screen Time is enabled
        screen_time_enabled = self._read_defaults(
            "com.apple.ScreenTimeAgent", "ScreenTimeEnabled"
        )

        if screen_time_enabled is None:
            findings.append(self._couldnt_check_finding())
        elif screen_time_enabled == "1":
            findings.append(
                Finding(
                    title="Screen Time is enabled",
                    description=(
                        "Screen Time is enabled on this device. Verify that a passcode is set "
                        "to prevent unauthorized changes to parental controls."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "screen_time_enabled"},
                )
            )

            # Check if Screen Time passcode is set (critical for enforcing limits)
            passcode_set = self._check_screen_time_passcode()
            if passcode_set is None:
                findings.append(self._couldnt_check_finding())
            elif not passcode_set:
                findings.append(
                    Finding(
                        title="Screen Time is on, but there is no passcode to protect it",
                        description=(
                            "Your device has Screen Time turned on, but it is not locked "
                            "with a passcode. This means anyone with physical access to "
                            "the device can easily turn off the controls or change the "
                            "rules.\n\n"
                            "What to do: Open System Settings > Screen Time and turn on "
                            "'Lock Screen Time Settings', then choose a passcode only you "
                            "know."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"check": "screen_time_no_passcode"},
                    )
                )
        else:
            findings.append(
                Finding(
                    title="Screen Time is not enabled",
                    description=(
                        "Screen Time is not enabled. For devices with children or where "
                        "parental controls are needed, enable Screen Time and set a "
                        "passcode to protect the configuration."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "screen_time_disabled"},
                )
            )

        # Check content restrictions configuration
        content_restrictions = self._get_content_restrictions()
        if content_restrictions:
            findings.append(
                Finding(
                    title="Content restrictions are configured",
                    description=(
                        f"Content restrictions are active. Current settings: {content_restrictions}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "content_restrictions_configured"},
                )
            )

        # Check for child accounts with parental controls
        child_accounts = self._check_child_accounts()
        if child_accounts:
            for account, has_controls in child_accounts:
                if not has_controls:
                    findings.append(
                        Finding(
                            title=f"Account '{account}' has no parental controls set",
                            description=(
                                f"The account '{account}' is on this device, but it does "
                                "not have any limits or restrictions applied. If this "
                                "is a child's account, they can currently access anything "
                                "without barriers.\n\n"
                                "What to do: Open System Settings, go to Screen Time, "
                                "and add this account to your family list so you can "
                                "set age-appropriate limits."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            data={"check": "child_account_no_controls"},
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            title=f"Child account '{account}' has parental controls",
                            description=(
                                f"Child account '{account}' has parental controls configured. "
                                "Verify that Screen Time passcode is set and restrictions "
                                "are appropriately configured."
                            ),
                            severity=Severity.INFO,
                            category=self.category,
                            data={"check": "child_account_has_controls"},
                        )
                    )

        return CheckResult(module_name=self.name, findings=findings)

    def _couldnt_check_finding(self) -> Finding:
        return Finding(
            title="Couldn't check whether Screen Time is on",
            description=(
                "This Mac does not keep the Screen Time on/off setting or the "
                "passcode status in a place this check can read, so neither "
                "was checked. That is not the same as Screen Time being off or "
                "unprotected.\n\n"
                "What to do: Open System Settings > Screen Time to see whether "
                "it is on and whether 'Lock Screen Time Settings' is set."
            ),
            severity=Severity.INFO,
            category=self.category,
            code="integrity.screen_time_password.couldnt_check",
            data={"check": "couldnt_check"},
        )

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Provide informational guidance on Screen Time passcode and parental controls.

        This module is informational only - it explains how to set/reset the Screen Time
        passcode and configure parental controls, but does not modify settings as these
        require user intent and setup through System Settings.
        """
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            # Map check types to their informational messages
            guidance_map = {
                "screen_time_enabled": (
                    "Screen Time is Active",
                    (
                        "Screen Time is enabled on this device. Ensure that:\n"
                        "1. A strong Screen Time passcode is set\n"
                        "2. Only you know the passcode\n"
                        "3. Parental controls are configured appropriately\n\n"
                        "Without a passcode, anyone can disable Screen Time and bypass controls."
                    ),
                ),
                "screen_time_no_passcode": (
                    "Set Screen Time Passcode",
                    (
                        "To set a Screen Time passcode:\n"
                        "1. System Settings > Screen Time\n"
                        "2. Click 'Use Screen Time Passcode' or 'Change Screen Time Passcode'\n"
                        "3. Enter a secure 4-digit or custom passcode\n"
                        "4. Re-enter to confirm\n\n"
                        "Without a passcode, anyone can disable Screen Time and bypass all "
                        "parental controls. This is critical for protecting children from "
                        "disabling controls themselves."
                    ),
                ),
                "screen_time_disabled": (
                    "Enable Screen Time for Parental Controls",
                    (
                        "To enable Screen Time and set up parental controls:\n"
                        "1. System Settings > Screen Time\n"
                        "2. Click 'Enable Screen Time'\n"
                        "3. Select 'This is My Child's iPad/Mac' if setting up for a child\n"
                        "4. Set a secure Screen Time passcode (4+ digits)\n"
                        "5. Configure App Limits, Downtime, and Content Restrictions\n\n"
                        "Screen Time passcode is essential to prevent users from bypassing controls."
                    ),
                ),
                "content_restrictions_configured": (
                    "Review Content Restrictions",
                    (
                        "Content restrictions are active. Review settings to ensure they are "
                        "appropriate:\n"
                        "1. System Settings > Screen Time > Content & Privacy\n"
                        "2. Verify Allowed Apps and Ratings are correct\n"
                        "3. Check Web Content restrictions\n"
                        "4. Review Privacy settings\n\n"
                        "Make sure these restrictions align with your family's needs."
                    ),
                ),
                "child_account_no_controls": (
                    "Set Up Parental Controls for Child Account",
                    (
                        "To set up parental controls for a child account:\n"
                        "1. System Settings > Screen Time\n"
                        "2. Click 'Family' or select the child's account\n"
                        "3. Click 'Enable Screen Time'\n"
                        "4. Set a secure Screen Time passcode\n"
                        "5. Configure App Limits, Downtime, and Content Restrictions\n\n"
                        "Parental controls help protect children by limiting access to apps "
                        "and content, and restricting screen time."
                    ),
                ),
                "child_account_has_controls": (
                    "Parental Controls Active for Child Account",
                    (
                        "Parental controls are configured for this child account. Regularly:\n"
                        "1. Verify the Screen Time passcode is still secure\n"
                        "2. Review App Limits to ensure they're appropriate\n"
                        "3. Check Content & Privacy restrictions\n"
                        "4. Review Downtime schedule\n\n"
                        "Update controls as the child grows and your family's needs change."
                    ),
                ),
            }

            if check in guidance_map:
                title, description = guidance_map[check]
                actions.append(
                    Action(
                        title=title,
                        description=description,
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _read_defaults(self, domain: str, key: str) -> str | None:
        """Read a macOS defaults value.

        Args:
            domain: The defaults domain (e.g., 'com.apple.ScreenTimeAgent')
            key: The preference key to read

        Returns:
            The value as a string, or None if it could not be read
        """
        try:
            result = subprocess.run(
                ["defaults", "read", domain, key],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                return result.stdout.strip()
            return None
        except (OSError, subprocess.SubprocessError):
            return None

    def _check_screen_time_passcode(self) -> bool | None:
        """Check if Screen Time passcode is set.

        Returns:
            True if passcode is set, False if it says not set, None if unreadable
        """
        value = self._read_defaults("com.apple.ScreenTimeAgent", "ScreenTimePasscodeSet")
        if value is None:
            return None
        return value == "1"

    def _get_content_restrictions(self) -> str:
        """Get content restrictions summary.

        Returns:
            A string describing the content restrictions, or empty string if none found
        """
        try:
            result = subprocess.run(
                ["defaults", "read", "com.apple.applicationaccess"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0 and result.stdout.strip():
                # Just return that restrictions are configured
                return "Content restrictions are active"
            return ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _admin_members(self) -> set[str]:
        """Return the set of users in the local admin group."""
        try:
            result = subprocess.run(
                ["dscl", ".", "-read", "/Groups/admin", "GroupMembership"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return set()
        if result.returncode != 0:
            return set()
        _, _, members = result.stdout.partition(":")
        return set(members.split())

    def _is_standard_human_account(self, user: str, admins: set[str]) -> bool:
        """True for a real, visible, non-admin login account (not a service account).

        Fails closed: if the account details cannot be read, it is not considered.
        """
        if user in admins:
            return False
        try:
            result = subprocess.run(
                ["dscl", ".", "-read", f"/Users/{user}", "UniqueID", "UserShell",
                 "IsHidden", "NFSHomeDirectory"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        if result.returncode != 0:
            return False
        attrs = {}
        for line in result.stdout.splitlines():
            key, sep, value = line.partition(":")
            if sep:
                attrs[key.strip()] = value.strip()
        try:
            uid = int(attrs.get("UniqueID", ""))
        except ValueError:
            return False
        if uid < 500:
            return False
        if attrs.get("IsHidden", "0") in ("1", "true", "YES"):
            return False
        shell = attrs.get("UserShell", "")
        if not shell or shell.endswith(("/false", "/nologin", "/true")):
            return False
        # Real people have a home under /Users; service accounts (postgres,
        # macports helpers, etc.) live elsewhere or have no home.
        return attrs.get("NFSHomeDirectory", "").startswith("/Users/")

    def _check_child_accounts(self) -> list[tuple[str, bool]]:
        """Find child (managed) accounts and whether they have parental controls.

        Only real, standard (non-admin), visible human accounts are considered, and
        only those that are actually configured as managed (have a ParentalControls
        record). Admin, system and service accounts are never reported, and an
        ordinary standard account without controls is not a "child account".

        Returns:
            A list of tuples (username, has_parental_controls)
        """
        child_accounts = []

        try:
            result = subprocess.run(
                ["dscl", ".", "-list", "/Users"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return []

            users = result.stdout.strip().split("\n")
        except (OSError, subprocess.SubprocessError):
            return []

        admins = self._admin_members()

        for user in users:
            user = user.strip()
            if not user or user.startswith("_") or user in ("root", "nobody", "daemon"):
                continue
            if not self._is_standard_human_account(user, admins):
                continue

            try:
                result = subprocess.run(
                    ["dscl", ".", "-read", f"/Users/{user}", "ParentalControls"],
                    capture_output=True,
                    text=True,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            managed = result.returncode == 0 and bool(result.stdout.strip())
            if managed:
                child_accounts.append((user, True))

        return child_accounts
