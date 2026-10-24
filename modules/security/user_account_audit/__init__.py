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
    name = "user_account_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.user_account_audit.guest_enabled",
        "security.user_account_audit.auto_login",
        "security.user_account_audit.admin_accounts",
        "security.user_account_audit.hidden_admin",
        "security.user_account_audit.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get list of all user accounts
        try:
            users = self._get_user_list()
        except Exception as e:
            users = []

        # Get admin group members
        try:
            admin_users = self._get_admin_users()
        except Exception:
            admin_users = None
        if admin_users is None:
            findings.append(
                Finding(
                    title="Couldn't list the admin accounts",
                    description=(
                        "macOS didn't answer when asked which accounts are administrators, "
                        "so that wasn't checked. See System Settings > Users & Groups."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.user_account_audit.couldnt_check",
                    data={"check": "couldnt_check"},
                )
            )
            admin_users = []

        # Check if Guest account is enabled
        try:
            guest_enabled = self._is_guest_enabled()
            if guest_enabled:
                findings.append(
                    Finding(
                        title="Your Mac allows anyone to log in without a password",
                        description=(
                            "The 'Guest' account is turned on. This lets anyone who picks "
                            "up your Mac log in and use it without needing a password. "
                            "\n\n"
                            "What to do: Open System Settings > Users & Groups, click the "
                            "info button next to Guest User, and turn off 'Allow guests to "
                            "log in to this computer'."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.user_account_audit.guest_enabled",
                        data={"check": "guest_enabled"},
                    )
                )
        except Exception as e:
            pass

        # Check if automatic login is enabled
        try:
            auto_login_user = self._get_auto_login_user()
            if auto_login_user:
                findings.append(
                    Finding(
                        title=f"Your Mac skips the password screen for {auto_login_user}",
                        description=(
                            f"When your Mac starts up, it automatically logs in as '{auto_login_user}' "
                            "without asking for a password. This means anyone who has "
                            "physical access to your computer can open it and see your "
                            "screen immediately.\n\n"
                            "What to do: Open System Settings > Users & Groups and set "
                            "'Automatically log in as' to Off."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.user_account_audit.auto_login",
                        data={"check": "auto_login"},
                    )
                )
        except Exception as e:
            pass

        # An admin account named like a system account ("_something") that Apple
        # doesn't ship is a known way to keep hidden access.
        hidden = [u for u in admin_users if u.startswith("_")]
        if hidden:
            findings.append(
                Finding(
                    title="A hidden administrator account is on this Mac",
                    description=(
                        f"These accounts can administer this Mac and have names that "
                        f"look like macOS system accounts: {', '.join(hidden)}. macOS "
                        "does not ship administrator accounts with names like that, and "
                        "such accounts do not show in System Settings. Someone may have "
                        "created it to keep access. It could also come from software "
                        "you installed on purpose, such as an IT management tool.\n\n"
                        "What to do: If you did not set this up, or your IT department "
                        "does not manage this Mac, do not delete anything yourself. Get "
                        "help from someone you trust, and if you think someone is "
                        "monitoring you, read the safety note first."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.user_account_audit.hidden_admin",
                    data={"check": "hidden_admin", "users": hidden},
                )
            )

        # Report admin users (informational)
        if admin_users and len(admin_users) > 1:
            admin_list = ", ".join(admin_users)
            findings.append(
                Finding(
                    title="Multiple admin accounts found",
                    description=(
                        f"The following accounts can administer this Mac: {admin_list}. "
                        "(macOS's own built-in accounts, like root, are not counted.) "
                        "Check that you recognise each one and that it needs that access."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.user_account_audit.admin_accounts",
                    data={"check": "admin_accounts", "users": admin_users},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "guest_enabled":
                actions.append(
                    Action(
                        title="Disable Guest account",
                        description=(
                            "To disable the Guest account, run:\n"
                            "sudo defaults write /Library/Preferences/com.apple.loginwindow "
                            "GuestEnabled -bool false"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "auto_login":
                actions.append(
                    Action(
                        title="Disable automatic login",
                        description=(
                            "To disable automatic login, run:\n"
                            "sudo defaults delete /Library/Preferences/com.apple.loginwindow "
                            "autoLoginUser"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "hidden_admin":
                actions.append(
                    Action(
                        title="Check the hidden administrator account",
                        description=(
                            f"{', '.join(finding.data.get('users', []))} can administer "
                            "this Mac but does not show in System Settings. Don't remove "
                            "it yourself. Ask whoever manages this Mac whether it is theirs; "
                            "if nobody should have it, get help from someone you trust first."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "admin_accounts":
                users = finding.data.get("users", [])
                user_list = ", ".join(users)
                actions.append(
                    Action(
                        title="Review admin accounts",
                        description=(
                            f"The following accounts have admin privileges: {user_list}. "
                            "To remove admin access from one you don't recognise or don't "
                            "need to be an admin: open System Settings > Users & Groups, "
                            "click the info button next to the account and turn off "
                            "'Allow this user to administer this computer'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_user_list(self) -> list[str]:
        """Get list of non-system user accounts."""
        result = subprocess.run(
            ["dscl", ".", "-list", "/Users"],
            capture_output=True,
            text=True,
        )
        users = [u.strip() for u in result.stdout.split("\n") if u.strip()]
        # Filter out system accounts (starting with _)
        return [u for u in users if not u.startswith("_")]

    # Members Apple itself puts in the admin group: root, and the Setup Assistant
    # account. Any other member, including one that starts with "_", is reported.
    _APPLE_ADMIN_MEMBERS = frozenset({"root", "_mbsetupuser"})

    def _get_admin_users(self) -> list[str] | None:
        """People who are administrators; None if macOS didn't answer.

        The admin group also lists built-in accounts (root, and _mbsetupuser, the
        setup-assistant account), which every Mac has and which aren't people.
        """
        try:
            result = subprocess.run(
                ["dscl", ".", "-read", "/Groups/admin", "GroupMembership"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        # Parse "GroupMembership: user1 user2 user3"
        line = result.stdout.strip()
        if not line.startswith("GroupMembership:"):
            return None
        members = line.replace("GroupMembership:", "").strip().split()
        return [m for m in members if m not in self._APPLE_ADMIN_MEMBERS]

    def _is_guest_enabled(self) -> bool:
        """Check if the Guest account is enabled."""
        try:
            result = subprocess.run(
                [
                    "defaults",
                    "read",
                    "/Library/Preferences/com.apple.loginwindow",
                    "GuestEnabled",
                ],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                return False
            value = result.stdout.strip()
            return value == "1"
        except Exception as e:
            return False

    def _get_auto_login_user(self) -> str | None:
        """Check if automatic login is enabled and return the username."""
        try:
            result = subprocess.run(
                [
                    "defaults",
                    "read",
                    "/Library/Preferences/com.apple.loginwindow",
                    "autoLoginUser",
                ],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                return None
            username = result.stdout.strip()
            return username if username else None
        except Exception as e:
            return None
