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
    name = "win_credential_guard"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.win_credential_guard.credential_guard_disabled",
        "security.win_credential_guard.password_min_length_below_threshold",
        "security.win_credential_guard.passwords_never_expire",
        "security.win_credential_guard.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked = []

        # Is Credential Guard running? (None = could not be read)
        credential_guard_enabled = self._is_credential_guard_enabled()
        if credential_guard_enabled is None:
            not_checked.append("whether Credential Guard is running")
        elif not credential_guard_enabled:
            findings.append(
                Finding(
                    title="Credential Guard is not turned on",
                    description=(
                        "Credential Guard provides hardware-based isolation for sensitive "
                        "credentials, protecting against pass-the-hash attacks. It is "
                        "off on most home computers. Consider enabling it "
                        "on supported systems (Windows 10/11 Pro, Enterprise, Education)."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_credential_guard.credential_guard_disabled",
                    data={"check": "credential_guard"},
                )
            )

        # Check password policy minimum length
        password_policy = self._get_password_policy()
        if password_policy is None:
            not_checked.append("the minimum password length")
        elif password_policy.get("min_length", 0) < 8:
            length = password_policy.get("min_length", 0)
            findings.append(
                Finding(
                    title=(
                        f"Your password rules allow very short passwords ({length} chars)"
                        if length
                        else "Your password rules do not require a minimum length"
                    ),
                    description=(
                        (
                            "Your computer is currently set to accept passwords that "
                            f"are only {length} characters long. "
                            if length
                            else "Windows is not requiring a minimum password length, "
                            "which is how it is set up by default on home computers. "
                        )
                        + "Short passwords are much easier for attackers to guess "
                        "or crack.\n\n"
                        "What to do: Choose a long password for your own account. To make "
                        "Windows require one, open Command Prompt as administrator and "
                        "run: net accounts /minpwlen:12"
                    ),
                    severity=Severity.WARNING if length else Severity.INFO,
                    category=self.category,
                    code="security.win_credential_guard.password_min_length_below_threshold",
                    data={"check": "password_min_length", "current_length": length},
                )
            )

        # Accounts whose password is set never to expire
        password_never_expires = self._get_passwords_never_expire()
        if password_never_expires is None:
            not_checked.append("which accounts have passwords that never expire")
        elif password_never_expires:
            user_list = ", ".join(password_never_expires)
            findings.append(
                Finding(
                    title=(
                        "Some accounts on your computer are set to never change their "
                        f"password ({user_list})"
                    ),
                    description=(
                        "The following enabled accounts are set to keep the same password "
                        f"forever: {user_list}. Current security advice (NIST) is that a "
                        "long, unique password matters more than changing it often, so "
                        "this is not a problem by itself.\n\n"
                        "What to do: Make sure these accounts have long, unique "
                        "passwords. If your workplace requires expiry, a technical "
                        "helper can turn it on in Local Users and Groups (Windows Pro)."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_credential_guard.passwords_never_expire",
                    data={"check": "password_never_expires", "users": password_never_expires},
                )
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Some credential checks could not run",
                    description=(
                        "These could not be read, so they were not checked: "
                        + ", ".join(not_checked)
                        + ". That is not the same as a clean result."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_credential_guard.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "credential_guard":
                actions.append(
                    Action(
                        title="Enable Credential Guard",
                        description=(
                            "To enable Credential Guard on Windows 10/11:\n"
                            "1. Press Win + R\n"
                            "2. Type 'gpedit.msc' and press Enter\n"
                            "3. Navigate to: Computer Configuration > Administrative Templates > "
                            "System > Device Guard\n"
                            "4. Set 'Turn On Virtualization Based Security' to Enabled\n"
                            "5. Restart the system for changes to take effect\n\n"
                            "Note: Your system must support virtualization extensions (Intel VT-x or AMD-V) "
                            "and have UEFI firmware with Secure Boot enabled."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "password_min_length":
                current_length = finding.data.get("current_length", 0)
                actions.append(
                    Action(
                        title=f"Increase minimum password length (currently {current_length})",
                        description=(
                            "To enforce a minimum password length of 8+ characters:\n"
                            "1. Press Win + R\n"
                            "2. Type 'gpedit.msc' and press Enter\n"
                            "3. Navigate to: Computer Configuration > Windows Settings > Security Settings > "
                            "Account Policies > Password Policy\n"
                            "4. Set 'Minimum password length' to at least 8 characters\n"
                            "5. Click Apply and OK"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "password_never_expires":
                users = finding.data.get("users", [])
                user_list = ", ".join(users)
                actions.append(
                    Action(
                        title=f"Configure password expiration for accounts: {user_list}",
                        description=(
                            "To enable password expiration for user accounts:\n"
                            "1. Press Win + R\n"
                            "2. Type 'gpedit.msc' and press Enter\n"
                            "3. Navigate to: Computer Configuration > Windows Settings > Security Settings > "
                            "Account Policies > Password Policy\n"
                            "4. Set 'Maximum password age' to a value between 30 and 90 days\n"
                            "5. Click Apply and OK\n\n"
                            "Alternatively, for specific accounts, use:\n"
                            "net user USERNAME /expires:YYYY-MM-DD"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    @staticmethod
    def _run(cmd: list[str]):
        try:
            return subprocess.run(
                cmd, capture_output=True, text=True, timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None

    def _is_credential_guard_enabled(self) -> bool | None:
        """True if Credential Guard is running now, None if that can't be read.

        ``Win32_DeviceGuard.SecurityServicesRunning`` lists the running services:
        1 is Credential Guard, 2 is memory-integrity (HVCI). The older registry
        value EnableVirtualizationBasedSecurity only says VBS is configured.
        """
        ps = (
            "$d = Get-CimInstance -ClassName Win32_DeviceGuard "
            "-Namespace root\\Microsoft\\Windows\\DeviceGuard -ErrorAction Stop; "
            "@($d.SecurityServicesRunning) -join ','"
        )
        result = self._run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
        if result is None or result.returncode != 0:
            return None
        text = result.stdout.strip()
        if text == "":
            return False  # property empty: nothing is running
        try:
            return 1 in [int(x) for x in text.split(",") if x.strip()]
        except ValueError:
            return None

    def _get_password_policy(self) -> dict | None:
        """Minimum password length from ``net accounts`` (English label); None if unreadable."""
        result = self._run(["net", "accounts"])
        if result is None or result.returncode != 0:
            return None
        for line in result.stdout.splitlines():
            if "Minimum password length" in line:
                last = line.split()[-1]
                if last.isdigit():
                    return {"min_length": int(last)}
        return None

    def _get_passwords_never_expire(self) -> list[str] | None:
        """Enabled local accounts whose password never expires; None if unreadable."""
        result = self._run([
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "Get-LocalUser | Where-Object {$_.Enabled -and $_.PasswordNeverExpires -eq $true} "
            "| Select-Object -ExpandProperty Name",
        ])
        if result is None or result.returncode != 0:
            return None
        return [u.strip() for u in result.stdout.splitlines() if u.strip()]
