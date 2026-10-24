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
    name = "win_autorun"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.win_autorun.autorun_enabled",
        "security.win_autorun.autorun_disabled_full",
        "security.win_autorun.autoplay_enabled",
        "security.win_autorun.autoplay_disabled",
        "security.win_autorun.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked = []

        # Check AutoRun policy for removable drives
        autorun_state, autorun_policy = self._query_registry(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
            "NoDriveTypeAutoRun"
        )

        # Check AutoPlay settings
        autoplay_state, autoplay_disabled = self._query_registry(
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers",
            "DisableAutoplay"
        )
        if autorun_state == "error":
            not_checked.append("the AutoRun setting")
        if autoplay_state == "error":
            not_checked.append("the AutoPlay setting")
        if len(not_checked) == 2:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows would not report the AutoRun and AutoPlay settings, so they "
                    "were not checked. That is not the same as them being safe."
                ),
            )
        if not_checked:
            findings.append(
                Finding(
                    title="Some AutoRun settings could not be read",
                    description=(
                        "These could not be read, so they were not checked: "
                        + ", ".join(not_checked)
                        + ". That is not the same as a clean result."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_autorun.couldnt_check",
                    data={"not_checked": not_checked},
                )
            )

        # NoDriveTypeAutoRun is a bit mask of drive types AutoRun is switched OFF
        # for: 0x01 unknown, 0x04 removable (USB), 0x08 fixed, 0x10 network,
        # 0x20 CD/DVD, 0x80 other. When the value is absent Windows uses its
        # own default (0x95), which already covers removable drives, so absent
        # is the safe default and not a finding. 0x91 does NOT include 0x04.
        policy_int = _to_int(autorun_policy)
        # 0x91 (the commonly recommended value) and 0xFF switch AutoRun off for the
        # drive types that matter and are always treated as protective.
        protective = policy_int in (0x91, 0xFF) or bool(policy_int is not None and policy_int & 0x04)
        if autorun_state == "value" and policy_int is not None and not protective:
            findings.append(
                Finding(
                    title="AutoRun is not switched off for discs and similar drives",
                    description=(
                        "A Windows setting called AutoRun has been set so that it is "
                        "not switched off for CD/DVD discs and similar drives. A disc "
                        "that has malicious software on it could start that software "
                        "when it is inserted, without asking you first. (Since a 2009 "
                        "Windows update, USB sticks can no longer start programs this "
                        "way.)\n\n"
                        "It is safer to turn it off.\n\n"
                        "What to do: Open the Start menu, type 'Local Group Policy Editor' "
                        "and press Enter. Go to Computer Configuration > Administrative "
                        "Templates > Windows Components > AutoPlay Policies, open 'Set "
                        "the default behavior for AutoRun', choose Enabled and 'Do not "
                        "execute any autorun commands'. "
                        "If you don't have that tool, you can usually change this in the "
                        "Registry, but it is safer to ask a tech-savvy friend for help."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_autorun.autorun_enabled",
                    data={"policy_value": autorun_policy},
                )
            )
        elif autorun_state == "value" and policy_int is not None:
            findings.append(
                Finding(
                    title="AutoRun is turned off",
                    description=(
                        "Windows AutoRun is switched off "
                        f"(setting {autorun_policy}), so discs and drives cannot start "
                        "programs by themselves."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_autorun.autorun_disabled_full",
                    data={"policy_value": autorun_policy},
                )
            )

        # Analyze AutoPlay settings. AutoPlay in its normal state only offers a
        # choice of what to do; it is information, not a warning.
        if autoplay_state != "error" and _to_int(autoplay_disabled) != 1:
            findings.append(
                Finding(
                    title="AutoPlay is on for removable drives",
                    description=(
                        "Windows AutoPlay is on, which is its normal setting. When you "
                        "plug in a USB drive or memory card, Windows offers to open it "
                        "or start an app. Turning it off means you choose what to open "
                        "each time.\n\n"
                        "What to do: Nothing is required. To turn it off, open the Start "
                        "menu, type 'AutoPlay', and turn off 'Use AutoPlay for all "
                        "media and devices'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_autorun.autoplay_enabled",
                    data={"autoplay_disabled": autoplay_disabled},
                )
            )
        elif autoplay_state == "value":
            findings.append(
                Finding(
                    title="AutoPlay is turned off",
                    description=(
                        "Windows AutoPlay for removable media is turned off, so nothing "
                        "opens by itself when a drive is connected."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_autorun.autoplay_disabled",
                    data={"autoplay_disabled": autoplay_disabled},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        # This fix is INFORMATIONAL - we provide guidance but don't modify the system
        has_autorun_warning = any(
            f.code == "security.win_autorun.autorun_enabled" for f in findings.findings
        )
        has_autoplay_warning = any(
            f.code == "security.win_autorun.autoplay_enabled" for f in findings.findings
        )

        if has_autorun_warning:
            actions.append(
                Action(
                    title="Disable AutoRun for removable drives",
                    description=(
                        "To disable AutoRun for removable and fixed drives, set the "
                        "NoDriveTypeAutoRun registry value to 0xFF:\n\n"
                        "Method 1 (Group Policy Editor):\n"
                        "1. Open gpedit.msc\n"
                        "2. Navigate to: Computer Configuration > Administrative Templates > "
                        "Windows Components > AutoPlay Policies\n"
                        "3. Set 'Turn off AutoPlay' to Enabled\n"
                        "4. Set 'NoDriveTypeAutoRun' to '0xFF' (All drives)\n\n"
                        "Method 2 (Registry Editor):\n"
                        "1. Open regedit.exe\n"
                        "2. Navigate to: HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\"
                        "CurrentVersion\\Policies\\Explorer\n"
                        "3. Create or modify DWORD 'NoDriveTypeAutoRun' with value 0xFF\n\n"
                        "Note: This requires Administrator privileges and a system restart "
                        "may be required for the change to take effect."
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                    error=None,
                )
            )

        if has_autoplay_warning:
            actions.append(
                Action(
                    title="Disable AutoPlay for removable media",
                    description=(
                        "To disable AutoPlay for removable media:\n\n"
                        "Method 1 (Settings):\n"
                        "1. Open Settings\n"
                        "2. Go to Devices > AutoPlay\n"
                        "3. Toggle 'Use AutoPlay for all media and devices' to Off\n\n"
                        "Method 2 (Registry Editor):\n"
                        "1. Open regedit.exe\n"
                        "2. Navigate to: HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\"
                        "CurrentVersion\\Explorer\\AutoplayHandlers\n"
                        "3. Create or modify DWORD 'DisableAutoplay' with value 1\n\n"
                        "This prevents automatic handlers from running when removable "
                        "media is connected."
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                    error=None,
                )
            )

        return FixResult(module_name=self.name, actions=actions)

    def _query_registry(self, hive: str, path: str, value: str) -> tuple[str, str | None]:
        """Read one registry value with ``reg query``.

        Returns (state, data): "value" with the data, "absent" if the value or
        key does not exist, or "error" if it could not be read.
        ``reg query`` prints ``    NoDriveTypeAutoRun    REG_DWORD    0x95``.
        """
        try:
            result = subprocess.run(
                ["reg", "query", f"{hive}\\{path}", "/v", value],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return "error", None
        if result.returncode != 0:
            text = (result.stdout + result.stderr).lower()
            return ("absent", None) if "unable to find" in text else ("error", None)
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == value:
                return "value", parts[-1]
        return "error", None


def _to_int(raw) -> int | None:
    """Registry DWORD text such as '0x95' or '1' as an integer."""
    try:
        return int(raw, 16) if str(raw).lower().startswith("0x") else int(raw)
    except (TypeError, ValueError):
        return None
