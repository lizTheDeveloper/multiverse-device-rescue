import re
import socket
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
    name = "login_password_policy"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.login_password_policy.auto_login",
        "security.login_password_policy.ask_password",
        "security.login_password_policy.password_delay",
        "security.login_password_policy.guest_account_enabled",
        "security.login_password_policy.login_window_display",
        "security.login_password_policy.screensaver_timeout",
        "security.login_password_policy.remote_login_enabled",
        "security.login_password_policy.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked = []

        # Check 1: Auto-login
        auto_login_user = self._get_defaults_read(
            "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"
        )
        if auto_login_user and auto_login_user.strip():
            findings.append(
                Finding(
                    title=f"Your Mac logs in automatically as {auto_login_user}",
                    description=(
                        f"Your Mac is set to automatically log in as '{auto_login_user}' "
                        "when it wakes up. This means anyone who opens the lid can immediately "
                        "use your computer without a password. This is a major security "
                        "risk if your Mac is ever left unattended.\n\n"
                        "What to do: Open System Settings > Users & Groups and set "
                        "'Automatically log in as' to Off."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    code="security.login_password_policy.auto_login",
                    data={"check": "auto_login", "user": auto_login_user},
                )
            )

        # Checks 2 and 3: password required after sleep/screensaver.
        # Modern macOS keeps this setting where `sysadminctl -screenLock status`
        # reports it; the old com.apple.screensaver keys are only a fallback.
        ask_password = None
        delay_value = None
        screen_lock = self._get_screen_lock_status()
        if screen_lock is not None:
            if screen_lock == "off":
                ask_password = "0"
            elif screen_lock == "immediate":
                ask_password, delay_value = "1", 0
            else:
                ask_password, delay_value = "1", screen_lock
        else:
            ask_password = self._get_defaults_read("com.apple.screensaver", "askForPassword")
            password_delay = self._get_defaults_read(
                "com.apple.screensaver", "askForPasswordDelay"
            )
            if password_delay:
                try:
                    delay_value = int(password_delay.strip())
                except (ValueError, TypeError):
                    delay_value = None
            if ask_password is None and delay_value is None:
                not_checked.append("whether a password is needed after the screen locks")

        if ask_password == "0":
            findings.append(
                Finding(
                    title="No password needed after screensaver",
                    description=(
                        "Your Mac does not ask for a password when the screensaver starts. "
                        "This means anyone who walks by can click the screen and use your "
                        "computer without logging in.\n\n"
                        "What to do: Open System Settings > Lock Screen and set 'Require "
                        "password after screen saver begins or display is turned off' to "
                        "Immediately."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.login_password_policy.ask_password",
                    data={"check": "ask_password", "value": ask_password},
                )
            )

        if ask_password != "0" and delay_value is not None and delay_value > 5:
            findings.append(
                Finding(
                    title=f"Password wait is {delay_value} seconds after lock",
                    description=(
                        f"Your Mac waits {delay_value} seconds before asking for "
                        "a password after the screen locks. This creates a short "
                        "window where someone could use your Mac without a password.\n\n"
                        "What to do: Open System Settings > Lock Screen and set 'Require "
                        "password after screen saver begins or display is turned "
                        "off' to Immediately."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.login_password_policy.password_delay",
                    data={"check": "password_delay", "seconds": delay_value},
                )
            )

        # Check 4: Guest account enabled
        guest_auth = self._get_dscl_value("/Users/Guest", "AuthenticationAuthority")
        guest_enabled = self._get_defaults_read(
            "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"
        )
        if (guest_auth and "No such key" not in guest_auth) or guest_enabled == "1":
            findings.append(
                Finding(
                    title="Guest account is enabled",
                    description=(
                        "The built-in 'Guest' account is turned on. This allows anyone "
                        "to use your Mac without a password, which can be a security risk "
                        "if your computer is shared or left in public.\n\n"
                        "What to do: Open System Settings > Users & Groups, click the "
                        "info button next to Guest User, and turn off 'Allow guests to "
                        "log in to this computer'."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.login_password_policy.guest_account_enabled",
                    data={"check": "guest_account_enabled"},
                )
            )

        # Check 5: Login window shows list of users vs name+password.
        # SHOWFULLNAME = 1 means "Name and password"; when the key is absent
        # macOS uses its default (a list of users), so only a readable key is reported.
        show_full_name = self._get_defaults_read(
            "/Library/Preferences/com.apple.loginwindow", "SHOWFULLNAME"
        )
        if show_full_name is not None:
            login_message = (
                "Name and password" if show_full_name.lower() in ("1", "true", "yes")
                else "List of users"
            )
            findings.append(
                Finding(
                    title=f"Login window shows: {login_message}",
                    description=(
                        f"The Mac's login window is set to show: {login_message.lower()}. "
                        "'Name and password' hides which accounts exist on the Mac from "
                        "anyone standing at the screen. You can change it in System "
                        "Settings > Lock Screen > 'Login window shows'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.login_password_policy.login_window_display",
                    data={"check": "login_window_display", "display": login_message},
                )
            )

        # Check 6: Screensaver timeout
        screensaver_timeout = self._get_defaults_read_current_host(
            "com.apple.screensaver", "idleTime"
        )
        if screensaver_timeout:
            try:
                timeout_value = int(screensaver_timeout.strip())
                timeout_minutes = timeout_value // 60 if timeout_value > 0 else 0
                if timeout_value == 0:
                    findings.append(
                        Finding(
                            title="Screensaver is disabled",
                            description=(
                                "Your Mac's screensaver is turned off, so the screen stays "
                                "on indefinitely when you are not using it. This makes "
                                "it easier for someone nearby to see your screen and interact "
                                "with it.\n\n"
                                "What to do: Open System Settings > Lock Screen and set 'Start "
                                "Screen Saver when inactive' to 5 or 10 minutes."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            code="security.login_password_policy.screensaver_timeout",
                            data={"check": "screensaver_timeout", "seconds": timeout_value},
                        )
                    )
                elif timeout_minutes > 10:
                    findings.append(
                        Finding(
                            title=f"Screensaver waits {timeout_minutes} minutes",
                            description=(
                                f"Your Mac waits {timeout_minutes} minutes before the "
                                "screensaver starts. This is a long time to leave your "
                                "screen visible and potentially accessible to others.\n\n"
                                "What to do: Open System Settings > Lock Screen and set 'Start "
                                "Screen Saver when inactive' to 5 or 10 minutes."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            code="security.login_password_policy.screensaver_timeout",
                            data={"check": "screensaver_timeout", "seconds": timeout_value, "minutes": timeout_minutes},
                        )
                    )
            except (ValueError, TypeError):
                pass

        # Check 7: Remote login (SSH). `systemsetup -getremotelogin` needs admin
        # rights, so ask the Mac's own SSH port instead: it only answers when
        # Remote Login is on.
        remote_login = self._remote_login_state()
        if remote_login is True:
            findings.append(
                Finding(
                    title="Remote login is on",
                    description=(
                        "SSH remote login is enabled, allowing remote command execution. "
                        "Disable this in System Settings > General > Sharing > Remote Login if not needed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.login_password_policy.remote_login_enabled",
                    data={"check": "remote_login_enabled"},
                )
            )
        elif remote_login is None:
            not_checked.append("whether Remote Login (SSH) is on")

        if not_checked:
            findings.append(
                Finding(
                    title="Couldn't check some login settings",
                    description=(
                        "This check could not read: " + "; ".join(not_checked)
                        + ". That is not the same as those settings being fine; "
                        "the other findings cover only what could be read."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.login_password_policy.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "auto_login":
                user = finding.data.get("user", "unknown")
                actions.append(
                    Action(
                        title="Disable auto-login",
                        description=(
                            f"Auto-login is enabled for user '{user}'. "
                            "To disable it:\n"
                            "1. Open System Settings > General > Login Items & Extensions\n"
                            "2. Go to Login Options (may require unlocking)\n"
                            "3. Uncheck 'Automatically log in as'\n"
                            "4. Restart the Mac to apply changes"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "ask_password":
                actions.append(
                    Action(
                        title="Enable password requirement after screensaver",
                        description=(
                            "To require password after screensaver:\n"
                            "1. Open System Settings > Lock Screen\n"
                            "2. Enable 'Require password after screensaver or screen saver begins'\n"
                            "3. Set to require password immediately (0 seconds delay)"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "password_delay":
                delay = finding.data.get("seconds", 0)
                actions.append(
                    Action(
                        title=f"Reduce password delay from {delay} seconds",
                        description=(
                            f"Currently password is delayed {delay} seconds after lock. "
                            "To reduce this:\n"
                            "1. Open System Settings > Lock Screen\n"
                            "2. Adjust the password delay to 0-5 seconds"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "guest_account_enabled":
                actions.append(
                    Action(
                        title="Disable guest account",
                        description=(
                            "To disable the guest account:\n"
                            "1. Open System Settings > General > Login Items & Extensions\n"
                            "2. Go to Login Options (may require unlocking)\n"
                            "3. Uncheck 'Allow guests to log in'"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "screensaver_timeout":
                timeout_value = finding.data.get("seconds", 0)
                timeout_minutes = finding.data.get("minutes", 0)
                if timeout_value == 0:
                    desc = "Screensaver is currently disabled"
                else:
                    desc = f"Screensaver currently activates after {timeout_minutes} minutes"

                actions.append(
                    Action(
                        title="Set screensaver timeout to 10 minutes or less",
                        description=(
                            f"{desc}. "
                            "To change this:\n"
                            "1. Open System Settings > Lock Screen\n"
                            "2. Set 'Start after' to 10 minutes or less"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "remote_login_enabled":
                actions.append(
                    Action(
                        title="Review and consider disabling SSH",
                        description=(
                            "SSH remote login is enabled. "
                            "To disable it:\n"
                            "1. Open System Settings > General > Sharing\n"
                            "2. Uncheck 'Remote Login'"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_defaults_read(self, domain: str, key: str) -> str | None:
        """Read a value from defaults. Returns None on failure."""
        try:
            result = subprocess.run(
                ["defaults", "read", domain, key],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
            if result.returncode == 0:
                return result.stdout.strip()
            return None
        except Exception:
            return None

    def _get_defaults_read_current_host(self, domain: str, key: str) -> str | None:
        """Read a value from defaults -currentHost. Returns None on failure."""
        try:
            result = subprocess.run(
                ["defaults", "-currentHost", "read", domain, key],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
            if result.returncode == 0:
                return result.stdout.strip()
            return None
        except Exception:
            return None

    def _get_dscl_value(self, record: str, key: str) -> str | None:
        """Query dscl for a user record value. Returns None on failure."""
        try:
            result = subprocess.run(
                ["dscl", ".", "-read", record, key],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
            if result.returncode == 0:
                return result.stdout.strip()
            return None
        except Exception:
            return None

    def _get_screen_lock_status(self):
        """`sysadminctl -screenLock status` -> "off", "immediate", seconds (int) or None.

        Real output (printed on stderr): "screenLock delay is immediate".
        """
        try:
            result = subprocess.run(
                ["sysadminctl", "-screenLock", "status"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        text = (result.stdout or "") + (result.stderr or "")
        if "screenlock" not in text.lower():
            return None
        low = text.lower()
        if "immediate" in low:
            return "immediate"
        m = re.search(r"delay is (\d+)\s*(second|minute|hour)", low)
        if m:
            return int(m.group(1)) * {"second": 1, "minute": 60, "hour": 3600}[m.group(2)]
        if re.search(r"\b(off|disabled|not enabled)\b", low):
            return "off"
        return None

    def _remote_login_state(self):
        """True if the Mac accepts SSH connections, False if it refuses, None if unclear."""
        try:
            with socket.create_connection(("127.0.0.1", 22), timeout=2):
                return True
        except ConnectionRefusedError:
            return False
        except OSError:
            return None
