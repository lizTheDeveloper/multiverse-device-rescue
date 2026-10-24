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
    name = "filevault_recovery"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 85
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.filevault_recovery.fv_disabled",
        "security.filevault_recovery.recovery_key_unknown",
        "security.filevault_recovery.no_recovery_key",
        "security.filevault_recovery.users_not_all_enabled",
        "security.filevault_recovery.fv_status",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check if FileVault is enabled
        fv_status = self._run_fdesetup_status()
        is_fv_enabled = "on" in fv_status.lower()

        # If FileVault is off, just report INFO status (encryption_check handles the CRITICAL)
        if not is_fv_enabled:
            findings.append(
                Finding(
                    title="FileVault is disabled",
                    description=(
                        "FileVault encryption is not enabled. Recovery key checks "
                        "are not applicable until FileVault is enabled."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.filevault_recovery.fv_disabled",
                    data={"check": "fv_disabled", "fdesetup_output": fv_status.strip()},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # FileVault is ON - check recovery key status
        has_personal_key = self._run_fdesetup_haspersonalrecoverykey()
        has_institutional_key = self._run_fdesetup_hasinstitutionalrecoverykey()

        # Check recovery key status
        if has_personal_key == "unknown" or has_institutional_key == "unknown":
            # Unknown state - could be error or unparseable
            findings.append(
                Finding(
                    title="We could not check your FileVault recovery key",
                    description=(
                        "Your Mac has full-disk encryption (FileVault) turned on, but "
                        "we could not tell if a recovery key is saved. A recovery key "
                        "is a backup code that lets you unlock your Mac if you forget "
                        "your password. It does not mean everything is fine, but it does "
                        "not mean you are in danger.\n\n"
                        "What to do: Make sure your recovery key is written down or saved "
                        "somewhere safe. If you can't find it, the steps below show how "
                        "to make a new one."
                    ),
                    severity=Severity.INFO,  # couldn't check is not a problem
                    category=self.category,
                    code="security.filevault_recovery.recovery_key_unknown",
                    data={
                        "check": "recovery_key_unknown",
                        "personal": has_personal_key,
                        "institutional": has_institutional_key,
                    },
                )
            )
        elif not has_personal_key and not has_institutional_key:
            # No recovery key at all - CRITICAL data loss risk
            findings.append(
                Finding(
                    title="Your Mac is encrypted, but there's no recovery key",
                    description=(
                        "FileVault is protecting your files, but there's no recovery key. "
                        "If the Mac's login password is ever forgotten, nobody, not even "
                        "Apple, can get the files back.\n\n"
                        "What to do: Follow the steps below to make a recovery key, then "
                        "write it down or save it in a password manager."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    code="security.filevault_recovery.no_recovery_key",
                    data={
                        "check": "no_recovery_key",
                        "personal": has_personal_key,
                        "institutional": has_institutional_key,
                    },
                )
            )

        # Check which users are FileVault-enabled
        enabled_users = self._run_fdesetup_list()
        all_users = self._get_all_system_users()
        enabled_set = set(enabled_users or [])

        if enabled_users and all_users:
            # Filter to real accounts (remove system accounts and root)
            real_all_users = {
                u for u in all_users
                if u not in ("root", "_api", "_guest") and not u.startswith("_")
            }
            enabled_set = set(enabled_users) if enabled_users else set()

            if real_all_users and enabled_set != real_all_users:
                disabled_users = real_all_users - enabled_set
                findings.append(
                    Finding(
                        title=(
                            f"Some user accounts are not encrypted: {', '.join(sorted(disabled_users))}"
                        ),
                        description=(
                            "Your Mac has full-disk encryption (FileVault) turned on, "
                            f"but the account(s) {', '.join(sorted(disabled_users))} are "
                            "not protected by it. This means files in those specific "
                            "accounts are not encrypted when the Mac is off. It usually "
                            "happens if an account was created before encryption was "
                            "turned on.\n\n"
                            "What to do: Go to System Settings > Privacy & Security > "
                            "FileVault. Ensure FileVault is turned on. Then, log in to "
                            "the account(s) listed above and check if they appear in "
                            "the list of protected users. If they do not, you may need "
                            "to restart the Mac and log in to that account to trigger "
                            "protection."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.filevault_recovery.users_not_all_enabled",
                        data={
                            "check": "users_not_all_enabled",
                            "enabled_users": sorted(enabled_set),
                            "disabled_users": sorted(disabled_users),
                        },
                    )
                )

        # Always add INFO status summary
        findings.append(
            Finding(
                title="FileVault recovery status",
                description=(
                    f"FileVault is enabled. "
                    f"Personal recovery key: {_key_word(has_personal_key)}. "
                    f"Institutional recovery key: {_key_word(has_institutional_key)}. "
                    + (
                        f"Users who can unlock the disk: {', '.join(sorted(enabled_set))}."
                        if enabled_users
                        else "Which users can unlock the disk could not be listed "
                        "(macOS only shows that to an administrator, and this checkup "
                        "does not ask for your password)."
                    )
                ),
                severity=Severity.INFO,
                category=self.category,
                code="security.filevault_recovery.fv_status",
                data={
                    "check": "fv_status",
                    "fv_enabled": True,
                    "personal_recovery_key": has_personal_key,
                    "institutional_recovery_key": has_institutional_key,
                    "enabled_users": sorted(enabled_set) if enabled_users else None,
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if finding.data.get("check") == "no_recovery_key":
                actions.append(
                    Action(
                        title="Generate and store FileVault recovery key",
                        description=(
                            "The FileVault recovery key must be generated and stored securely. "
                            "1. Run `sudo fdesetup changerecovery -personal` in Terminal. "
                            "2. A recovery key will be generated. "
                            "3. Store this key in a secure location (password manager, safe, etc.) "
                            "separate from the device. "
                            "4. Never share this key; anyone with it can decrypt the drive. "
                            "On family devices, consider using an institutional recovery key "
                            "managed by your organization instead."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.data.get("check") == "recovery_key_unknown":
                actions.append(
                    Action(
                        title="Verify FileVault recovery key status",
                        description=(
                            "Unable to automatically determine recovery key status. "
                            "Run these commands in Terminal to check: "
                            "`fdesetup hasinstitutionalrecoverykey` and "
                            "`fdesetup haspersonalrecoverykey`. "
                            "If both return 'No', generate a personal recovery key with "
                            "`sudo fdesetup changerecovery -personal` and store it securely."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.data.get("check") == "users_not_all_enabled":
                disabled = finding.data.get("disabled_users", [])
                actions.append(
                    Action(
                        title="Enable FileVault for all user accounts",
                        description=(
                            f"The following user(s) need FileVault enabled: {', '.join(disabled)}. "
                            f"Have each user log in and run `fdesetup add -usertoadd username` "
                            f"in Terminal (as an admin). This ensures all accounts are protected "
                            f"by the same encryption."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_fdesetup_status(self) -> str:
        """Check if FileVault is enabled."""
        try:
            result = subprocess.run(
                ["fdesetup", "status"],
                capture_output=True,
                text=True,
            )
            return result.stdout
        except Exception:
            return "unknown"

    def _run_fdesetup_haspersonalrecoverykey(self) -> bool:
        """Check if a personal recovery key exists."""
        try:
            result = subprocess.run(
                ["fdesetup", "haspersonalrecoverykey"],
                capture_output=True,
                text=True,
            )
            output = result.stdout.strip().lower()
            if output.startswith("yes"):
                return True
            elif output.startswith("no"):
                return False
            else:
                return "unknown"
        except Exception:
            return "unknown"

    def _run_fdesetup_hasinstitutionalrecoverykey(self) -> bool:
        """Check if an institutional recovery key exists."""
        try:
            result = subprocess.run(
                ["fdesetup", "hasinstitutionalrecoverykey"],
                capture_output=True,
                text=True,
            )
            output = result.stdout.strip().lower()
            if output.startswith("yes"):
                return True
            elif output.startswith("no"):
                return False
            else:
                return "unknown"
        except Exception:
            return "unknown"

    def _run_fdesetup_list(self) -> list[str]:
        """Get list of FileVault-enabled users."""
        try:
            result = subprocess.run(
                ["fdesetup", "list"],
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                # fdesetup list returns "username,uuid" pairs, one per line
                users = []
                for line in result.stdout.strip().split("\n"):
                    if line:
                        # Extract username (before comma)
                        username = line.split(",")[0].strip()
                        if username:
                            users.append(username)
                return users
            return []
        except Exception:
            return []

    def _get_all_system_users(self) -> list[str]:
        """Get all user accounts on the system."""
        try:
            result = subprocess.run(
                ["dscl", ".", "-list", "/Users"],
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                users = [u.strip() for u in result.stdout.strip().split("\n") if u.strip()]
                return users
            return []
        except Exception:
            return []


def _key_word(state) -> str:
    """True / False / "unknown" -> words. "unknown" (e.g. fdesetup needs root)
    used to be truthy and read as "present"."""
    if state is True:
        return "present"
    if state is False:
        return "not found"
    return "couldn't check"
