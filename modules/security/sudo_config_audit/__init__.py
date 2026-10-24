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
    name = "sudo_config_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "3s"

    emits_codes = [
        "security.sudo_config_audit.nopasswd_all",
        "security.sudo_config_audit.nopasswd_partial",
        "security.sudo_config_audit.timestamp_long",
        "security.sudo_config_audit.timestamp_ok",
        "security.sudo_config_audit.touchid_enabled",
        "security.sudo_config_audit.touchid_disabled",
        "security.sudo_config_audit.root_enabled",
        "security.sudo_config_audit.root_disabled",
        "security.sudo_config_audit.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        self._not_checked: list[str] = []
        self._list_state = None
        self._list_text = ""

        # Check for NOPASSWD entries
        nopasswd_findings = self._check_nopasswd()
        findings.extend(nopasswd_findings)

        # Check sudo timestamp timeout
        timestamp_finding = self._check_timestamp_timeout()
        if timestamp_finding:
            findings.append(timestamp_finding)
        elif self._list_state != "ok":
            self._not_checked.append(
                "how long your admin password stays valid (macOS only shows that to an administrator)"
            )

        # Check TouchID configuration
        touchid_finding = self._check_touchid()
        if touchid_finding:
            findings.append(touchid_finding)

        # Check root account status
        root_finding = self._check_root_account()
        if root_finding:
            findings.append(root_finding)

        if self._not_checked:
            findings.append(self._couldnt_check_finding(self._not_checked))

        return CheckResult(module_name=self.name, findings=findings)

    def _couldnt_check_finding(self, parts: list[str]) -> Finding:
        what = " and ".join(parts)
        return Finding(
            title="Couldn't check parts of your admin settings",
            description=(
                f"This check could not read {what}. macOS only shows "
                "them to an administrator, and Reclaim City never asks for a password. "
                "That is not the same as a clean result: those settings were "
                "not looked at, and the other findings cover only the rest."
            ),
            severity=Severity.INFO,
            category=self.category,
            code="security.sudo_config_audit.couldnt_check",
            data={"check_type": "couldnt_check", "not_checked": parts},
        )

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check_type = finding.data.get("check_type")

            if check_type == "nopasswd_all":
                actions.append(
                    Action(
                        title="Remove NOPASSWD ALL from sudoers",
                        description=(
                            "NOPASSWD ALL allows any user to run any command as root without "
                            "a password. This is a critical security risk.\n"
                            f"Found in: {finding.data.get('location', 'unknown')}\n"
                            "To fix:\n"
                            "1. Run: sudo visudo\n"
                            "2. Find and remove lines with NOPASSWD ALL\n"
                            "3. Save and exit\n\n"
                            "Alternatively, edit the specific sudoers file directly with sudo."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check_type == "nopasswd_partial":
                actions.append(
                    Action(
                        title="Review NOPASSWD entries in sudoers",
                        description=(
                            f"Found NOPASSWD entries that allow certain commands without a password:\n"
                            f"{finding.data.get('entries', '')}\n\n"
                            "Review these entries and consider removing NOPASSWD if the commands "
                            "don't require frequent use without password."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check_type == "timestamp_long":
                timeout = finding.data.get("timeout_minutes", 0)
                actions.append(
                    Action(
                        title="Consider reducing sudo timestamp timeout",
                        description=(
                            f"Current sudo timestamp timeout is {timeout} minutes.\n"
                            "A long timeout increases the window for unauthorized sudo access "
                            "if your session is compromised.\n\n"
                            "To reduce timeout:\n"
                            "1. Run: sudo visudo\n"
                            "2. Add a line like: Defaults timestamp_timeout=5\n"
                            "3. Save and exit"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check_type == "timestamp_ok":
                # Informational, no action needed but include one
                actions.append(
                    Action(
                        title="Sudo timestamp timeout is reasonable",
                        description=(
                            f"Your sudo timestamp is set to a reasonable value. "
                            "No changes needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check_type == "touchid_enabled":
                actions.append(
                    Action(
                        title="Touch ID is enabled for sudo",
                        description=(
                            "Touch ID authentication for sudo is already configured. "
                            "No action needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check_type == "touchid_disabled":
                actions.append(
                    Action(
                        title="Enable Touch ID for sudo (optional security improvement)",
                        description=(
                            "Touch ID can be used for sudo authentication on compatible Macs.\n\n"
                            "To enable:\n"
                            "1. Run: sudo cp /etc/pam.d/sudo /etc/pam.d/sudo.bak\n"
                            "2. Run: sudo nano /etc/pam.d/sudo\n"
                            "3. Add this line at the TOP (before the first 'auth' line):\n"
                            "   auth       sufficient     pam_tid.so\n"
                            "4. Save (Ctrl+O, Enter, Ctrl+X)\n\n"
                            "After enabling, you'll be prompted to use Touch ID for sudo instead of typing your password."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check_type == "root_enabled":
                actions.append(
                    Action(
                        title="Consider disabling the root account",
                        description=(
                            "The root account is enabled on this system. On macOS, the root account "
                            "is generally not needed for system administration—use sudo instead.\n\n"
                            "To disable root:\n"
                            "1. Open Directory Utility (/System/Library/CoreServices/Applications/Directory Utility.app)\n"
                            "2. Click the lock icon and authenticate\n"
                            "3. Go to Edit > Disable Root User\n\n"
                            "This reduces the attack surface by eliminating an alternative privileged account."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check_type == "root_disabled":
                actions.append(
                    Action(
                        title="Root account is disabled",
                        description=(
                            "The root account is disabled on this system. "
                            "This is the recommended security configuration on macOS. No action needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _check_nopasswd(self) -> list[Finding]:
        """Check for NOPASSWD entries in sudoers files."""
        findings = []

        try:
            # Read sudoers file
            sudoers_content = self._sudo_rules_text()
            if self._list_state == "password":
                # "a password is required" only means this account's rules can't be
                # listed without one; it does not show what /etc/sudoers contains.
                self._not_checked.append(
                    "the sudo rules in /etc/sudoers and /etc/sudoers.d (macOS only "
                    "lists them to an administrator, so any password-free rules could "
                    "not be ruled in or out)"
                )
                return findings
            if sudoers_content is None:
                self._not_checked.append(
                    "the list of commands that run without a password (sudo's answer was unclear)"
                )
                return findings
            if not sudoers_content:
                return findings

            # Check for NOPASSWD ALL (critical)
            # Match "NOPASSWD: ALL" or "NOPASSWD:ALL" but not "NOPASSWD: /path/to/command"
            nopasswd_all_lines = [
                line
                for line in sudoers_content.split("\n")
                if "NOPASSWD:" in line
                and not line.strip().startswith("#")
                and any(
                    part.strip() == "ALL"
                    for part in line.split("NOPASSWD:")[-1].split()
                    if part.strip()
                )
                and not any(
                    part.startswith("/") for part in line.split("NOPASSWD:")[-1].split()
                )
            ]

            if nopasswd_all_lines:
                findings.append(
                    Finding(
                        title="Your computer allows running any command without a password",
                        description=(
                            "We found a setting that lets anyone using your account run "
                            "powerful system commands without typing your password. This "
                            "is a serious security gap. If a malicious program or a person "
                            "with access to your account tries to change your system, "
                            "they can do so without you knowing.\n\n"
                            "If you think someone close to you set this up to monitor "
                            "you, removing it can alert them. Talk to an advocate first "
                            "(US National Domestic Violence Hotline: 1-800-799-7233, or "
                            "text START to 88788).\n\n"
                            "What to do: Don't edit this file by hand; a mistake can lock "
                            "you out of admin access. Ask a technical helper to remove the "
                            "NOPASSWD rule using visudo, following the steps below."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.sudo_config_audit.nopasswd_all",
                        data={
                            "check_type": "nopasswd_all",
                            "location": "/etc/sudoers",
                            "lines": nopasswd_all_lines,
                        },
                    )
                )
            else:
                # Check for partial NOPASSWD (info)
                nopasswd_lines = [
                    line
                    for line in sudoers_content.split("\n")
                    if "NOPASSWD" in line and not line.strip().startswith("#")
                ]

                if nopasswd_lines:
                    findings.append(
                        Finding(
                            title="Password-free admin commands",
                            description=(
                                "Your sudoers configuration has NOPASSWD entries that allow certain commands "
                                "to run without a password. Review these to ensure they're necessary."
                            ),
                            severity=Severity.INFO,
                            category=self.category,
                            code="security.sudo_config_audit.nopasswd_partial",
                            data={
                                "check_type": "nopasswd_partial",
                                "entries": "\n".join(nopasswd_lines[:5]),
                            },
                        )
                    )

        except Exception:
            self._not_checked.append(
                "the list of commands that run without a password (the sudoers file)"
            )

        return findings

    def _check_timestamp_timeout(self) -> Finding | None:
        """Read `timestamp_timeout` from `sudo -n -l`'s "Matching Defaults" lines.

        It is only printed when someone set it; the default (5 minutes) prints nothing.
        """
        try:
            if self._list_state is None:
                self._sudo_rules_text()
            if self._list_state != "ok":
                return None
            for line in self._list_text.split("\n"):
                m = re.search(r"timestamp_timeout=(-?[\d.]+)", line)
                if m:
                    timeout_value = float(m.group(1))
                    return self._timeout_finding(int(timeout_value) if timeout_value >= 0 else -1)
            return None
        except Exception:
            return None

    def _timeout_finding(self, timeout: int) -> Finding:
        if timeout < 0:
            return Finding(
                title="Your admin password never expires once entered",
                description=(
                    "Your sudo settings say a negative timeout, which means that after "
                    "you enter your admin password once, your Mac never asks for it "
                    "again in that Terminal session until you log out. Anyone or "
                    "anything using that session can then run admin commands without "
                    "a password.\n\n"
                    "What to do: If you didn't set this yourself, ask a trusted "
                    "tech-savvy person to look at the 'timestamp_timeout' line in "
                    "your sudo settings (sudo visudo)."
                ),
                severity=Severity.WARNING,
                category=self.category,
                code="security.sudo_config_audit.timestamp_long",
                data={"check_type": "timestamp_long", "timeout_minutes": timeout},
            )
        if timeout > 30:
            return Finding(
                title=(
                    f"Your admin password stays valid for {timeout} minutes"
                ),
                description=(
                    "When you use your admin password to install "
                    "updates or change settings, your Mac remembers "
                    f"that you are an admin for {timeout} minutes. "
                    "This is longer than the recommended 5-15 minutes. "
                    "If you step away from your computer during this "
                    "window, anyone who sits down can run admin commands "
                    "without needing your password.\n\n"
                    "What to do: You can leave this as is if you "
                    "are careful, but it is safer to reduce it. This "
                    "setting is hidden in the system files and cannot "
                    "be changed in the standard Settings menu. If "
                    "you are comfortable with advanced settings, "
                    "you can ask a tech-savvy friend to help you "
                    "adjust it."
                ),
                severity=Severity.WARNING,
                category=self.category,
                code="security.sudo_config_audit.timestamp_long",
                data={
                    "check_type": "timestamp_long",
                    "timeout_minutes": timeout,
                },
            )
        else:
            # Record INFO if it's reasonable
            return Finding(
                title=f"Sudo timestamp timeout: {timeout} minutes",
                description=(
                    f"Your sudo authentication remains valid for {timeout} minutes "
                    "after the last sudo use. This is a reasonable security setting."
                ),
                severity=Severity.INFO,
                category=self.category,
                code="security.sudo_config_audit.timestamp_ok",
                data={
                    "check_type": "timestamp_ok",
                    "timeout_minutes": timeout,
                },
            )


    def _check_touchid(self) -> Finding | None:
        """Check if Touch ID is configured for sudo."""
        try:
            # Check /etc/pam.d/sudo_local first (if it exists)
            pam_sudo_local_path = "/etc/pam.d/sudo_local"
            pam_sudo_path = "/etc/pam.d/sudo"

            has_touchid = False
            location = None

            # Check sudo_local first
            try:
                result = subprocess.run(
                    ["cat", pam_sudo_local_path],
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    timeout=15,
                )
                if result.returncode == 0 and "pam_tid" in result.stdout:
                    has_touchid = True
                    location = pam_sudo_local_path
            except Exception:
                pass

            # Check regular sudo file if not already found
            if not has_touchid:
                try:
                    result = subprocess.run(
                        ["cat", pam_sudo_path],
                        capture_output=True,
                        text=True,
                        stdin=subprocess.DEVNULL,
                        timeout=15,
                    )
                    if result.returncode == 0 and "pam_tid" in result.stdout:
                        has_touchid = True
                        location = pam_sudo_path
                except Exception:
                    pass

            if has_touchid:
                return Finding(
                    title="Touch ID enabled for sudo",
                    description=(
                        f"Touch ID is configured for sudo authentication in {location}. "
                        "This allows you to use Touch ID instead of typing your password for sudo commands."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.sudo_config_audit.touchid_enabled",
                    data={
                        "check_type": "touchid_enabled",
                        "location": location,
                    },
                )
            else:
                return Finding(
                    title="Touch ID not enabled for sudo",
                    description=(
                        "Touch ID is not currently configured for sudo on this Mac. "
                        "You can optionally enable it to use biometric authentication for sudo commands."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.sudo_config_audit.touchid_disabled",
                    data={
                        "check_type": "touchid_disabled",
                    },
                )

        except Exception:
            pass

        return None

    def _check_root_account(self) -> Finding | None:
        """Check if the root account is enabled."""
        try:
            result = subprocess.run(
                ["dscl", ".", "-read", "/Users/root", "AuthenticationAuthority"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )

            # dscl exits 0 even when the attribute is absent, printing
            # "No such key: AuthenticationAuthority". A disabled root account
            # (the macOS default) has no AuthenticationAuthority record, so the
            # attribute must actually be present in the output.
            output = result.stdout.strip()
            if (
                result.returncode == 0
                and "No such key" not in output
                and output.startswith("AuthenticationAuthority")
            ):
                return Finding(
                    title="Your Mac's main administrator account is turned on",
                    description=(
                        "Your Mac has a special, hidden administrator account called 'root' "
                        "that is currently active. On Macs, this account is usually turned "
                        "off by default. Leaving it on is a security risk because it can "
                        "be used to bypass normal login protections.\n\n"
                        "What to do: Open Directory Utility (search for it in Spotlight), "
                        "click the lock and enter your password, then choose Edit > "
                        "Disable Root User."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.sudo_config_audit.root_enabled",
                    data={
                        "check_type": "root_enabled",
                    },
                )
            else:
                # Root account is disabled
                return Finding(
                    title="Root account is disabled",
                    description=(
                        "The root account is disabled on this macOS system. "
                        "This is the recommended security configuration on macOS."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.sudo_config_audit.root_disabled",
                    data={
                        "check_type": "root_disabled",
                    },
                )

        except Exception:
            pass

        return None

    def _sudo_rules_text(self) -> str | None:
        """What `sudo -n -l` says about this account (it covers /etc/sudoers.d too).

        With macOS's default settings it lists the rules without a password when any
        of them is NOPASSWD, and otherwise answers "sudo: a password is required",
        which is itself the evidence that no NOPASSWD rule applies. Returns the
        listing, "" for that normal answer, or None when the answer was unclear.
        """
        try:
            result = subprocess.run(
                ["sudo", "-n", "-l"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            self._list_state = "failed"
            return None
        if result.returncode == 0:
            self._list_state = "ok"
            self._list_text = result.stdout
            return result.stdout
        if "password is required" in (result.stderr or "").lower():
            self._list_state = "password"
            return ""
        self._list_state = "failed"
        return None
