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
    name = "win_user_accounts"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.win_user_accounts.guest_account_enabled",
        "security.win_user_accounts.auto_login_enabled",
        "security.win_user_accounts.no_min_password_length",
        "security.win_user_accounts.multiple_admin_accounts",
        "security.win_user_accounts.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked: list[str] = []

        # Get admin group members (None = could not be read)
        admin_users = self._get_admin_users()
        if admin_users is None:
            not_checked.append("who has administrator rights")

        # Check if Guest account is enabled
        try:
            guest_enabled = self._is_guest_enabled()
            if guest_enabled is None:
                not_checked.append("the Guest account")
            elif guest_enabled:
                findings.append(
                    Finding(
                        title="Your computer's Guest account is turned on",
                        description=(
                            "Your computer has a built-in 'Guest' account that is currently "
                            "active. This account does not require a password. If someone "
                            "has physical access to your device, they could use this account "
                            "to log in and see what is on your screen.\n\n"
                            "What to do: Open Command Prompt as administrator and run: "
                            "net user Guest /active:no"
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_user_accounts.guest_account_enabled",
                        data={"check": "guest_enabled"},
                    )
                )
        except Exception:
            not_checked.append("the Guest account")

        # Check if auto-login is configured
        try:
            auto_login_user = self._get_auto_login_user()
            if auto_login_user is None:
                not_checked.append("automatic sign-in")
            elif auto_login_user:
                findings.append(
                    Finding(
                        title=f"Your computer logs in automatically as {auto_login_user}",
                        description=(
                            "Your computer is set to skip the password screen and log "
                            f"in directly as '{auto_login_user}' every time it starts "
                            "up. This means anyone who picks up your unlocked computer "
                            "can access your files and apps without entering a password.\n\n"
                            "What to do: Press Windows+R, type netplwiz, press Enter, and "
                            "tick 'Users must enter a user name and password to use this "
                            "computer'. If that box isn't there, ask a technical helper."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_user_accounts.auto_login_enabled",
                        data={"check": "auto_login"},
                    )
                )
        except Exception:
            not_checked.append("automatic sign-in")

        # Check password policy
        try:
            password_policy = self._get_password_policy()
            if password_policy is None:
                not_checked.append("the minimum password length rule")
            elif password_policy.get("min_length") == 0:
                findings.append(
                    Finding(
                        title="Your computer allows passwords of any length",
                        description=(
                            "Windows is not requiring a minimum length for passwords. "
                            "That is how Windows is set up by default on home computers, "
                            "so this is not a sign of a problem. It does mean a very short, "
                            "easy-to-guess password would be accepted.\n\n"
                            "What to do: This is a system-wide setting. If you are the "
                            "only user, ensure your own password is long and complex. "
                            "If you manage multiple users, ask an IT professional to enforce "
                            "a minimum password length policy."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.win_user_accounts.no_min_password_length",
                        data={"check": "password_policy"},
                    )
                )
        except Exception:
            not_checked.append("the minimum password length rule")

        # Report admin users (informational)
        if admin_users and len(admin_users) > 1:
            admin_list = ", ".join(admin_users)
            findings.append(
                Finding(
                    title=f"Admin accounts on this computer: {admin_list}",
                    description=(
                        f"The following accounts have admin privileges: {admin_list}. "
                        "Review to ensure only necessary users have elevated access."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_user_accounts.multiple_admin_accounts",
                    data={"check": "admin_accounts", "users": admin_users},
                )
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Some account checks could not run",
                    description=(
                        "These could not be read, so they were not checked: "
                        + ", ".join(not_checked)
                        + ". That is not the same as a clean result."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_user_accounts.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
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
                            "net user Guest /active:no"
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
                            "To disable automatic login:\n"
                            "1. Press Win + R\n"
                            "2. Type 'netplwiz' and press Enter\n"
                            "3. Uncheck 'Users must enter a user name and password to use this computer'\n"
                            "4. Click OK"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "password_policy":
                actions.append(
                    Action(
                        title="Set minimum password length policy",
                        description=(
                            "To enforce a minimum password length:\n"
                            "1. Press Win + R\n"
                            "2. Type 'gpedit.msc' and press Enter\n"
                            "3. Navigate to: Computer Configuration > Windows Settings > Security Settings > "
                            "Account Policies > Password Policy\n"
                            "4. Set 'Minimum password length' to at least 8 characters"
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
                            "To remove admin access from a user:\n"
                            "1. Press Win + R\n"
                            "2. Type 'compmgmt.msc' and press Enter\n"
                            "3. Navigate to Local Users and Groups > Groups\n"
                            "4. Double-click 'Administrators'\n"
                            "5. Select the user to remove and click Remove"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    @staticmethod
    def _run(cmd: list[str]):
        """Run a command with a timeout and no stdin; None if it can't be started."""
        try:
            return subprocess.run(
                cmd, capture_output=True, text=True, timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None

    def _get_admin_users(self) -> list[str] | None:
        """Members of the Administrators group from ``net localgroup Administrators``.

        Real output::

            Alias name     Administrators
            Comment        Administrators have complete and unrestricted access ...

            Members

            -------------------------------------------------------------------------------
            Administrator
            me
            The command completed successfully.

        Names start after the dashed line. None if it can't be read (for example a
        non-English Windows, where the group is not called "Administrators").
        """
        result = self._run(["net", "localgroup", "Administrators"])
        if result is None or result.returncode != 0:
            return None
        users: list[str] = []
        after_dashes = False
        for raw in result.stdout.splitlines():
            line = raw.strip()
            if line.startswith("---"):
                after_dashes = True
                continue
            if not after_dashes or not line:
                continue
            if line.startswith("The command completed"):
                break
            users.append(line)
        return users if after_dashes else None

    def _is_guest_enabled(self) -> bool | None:
        """True/False from the ``Account active`` line of ``net user Guest``; None if unreadable."""
        result = self._run(["net", "user", "Guest"])
        if result is None or result.returncode != 0:
            return None
        for line in result.stdout.splitlines():
            if line.strip().lower().startswith("account active"):
                value = line.strip().split()[-1].lower()
                if value == "yes":
                    return True
                if value == "no":
                    return False
        return None

    def _get_auto_login_user(self) -> str | None:
        """The account Windows signs in automatically, "" if none, None if unreadable.

        ``reg query`` prints ``AutoAdminLogon    REG_SZ    1`` (a string value, not
        a 0x1 number).
        """
        key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        result = self._run(["reg", "query", key, "/v", "AutoAdminLogon"])
        if result is None:
            return None
        if result.returncode != 0:
            err = (result.stdout + result.stderr).lower()
            return "" if "unable to find" in err else None
        m = re.search(r"AutoAdminLogon\s+REG_\w+\s+(\S+)", result.stdout)
        if not m:
            return None
        if m.group(1) not in ("1", "0x1"):
            return ""
        name = self._run(["reg", "query", key, "/v", "DefaultUserName"])
        if name is not None and name.returncode == 0:
            m = re.search(r"DefaultUserName\s+REG_\w+\s+(.+)", name.stdout)
            if m and m.group(1).strip():
                return m.group(1).strip()
        return "an account"

    def _get_password_policy(self) -> dict | None:
        """Minimum password length from ``net accounts``; None if it can't be read."""
        result = self._run(["net", "accounts"])
        if result is None or result.returncode != 0:
            return None
        for line in result.stdout.splitlines():
            if "Minimum password length" in line:
                last = line.split()[-1]
                if last.isdigit():
                    return {"min_length": int(last)}
        return None
