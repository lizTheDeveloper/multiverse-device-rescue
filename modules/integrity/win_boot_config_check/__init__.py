import re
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
    name = "win_boot_config_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_boot_config_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        not_checked = []

        # Check boot entries
        boot_entries = self._get_boot_entries()
        if not boot_entries:
            not_checked.append(
                "the boot menu entries, boot type and boot timeout (bcdedit needs administrator rights)"
            )

        # Check boot type
        boot_type_info = self._check_boot_type() if boot_entries else None
        if boot_type_info:
            findings.append(
                Finding(
                    title=f"Boot type: {boot_type_info['type']}",
                    description=(
                        f"System is using {boot_type_info['type']} boot. "
                        f"Loader: {boot_type_info['loader']}. "
                        "This is a standard boot configuration."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "boot_type_info", "boot_type": boot_type_info["type"]},
                )
            )

        # Check Secure Boot
        secure_boot_info = self._check_secure_boot()
        if secure_boot_info is None:
            not_checked.append(
                "Secure Boot (this PC does not report it, which is normal for older BIOS-mode PCs)"
            )
        else:
            if not secure_boot_info["enabled"]:
                findings.append(
                    Finding(
                        title="Secure Boot is turned off",
                        description=(
                            "Secure Boot is a security feature that helps ensure only "
                            "trusted software starts your computer. It is currently off. "
                            "This is common on older computers or if you've changed settings, "
                            "but it does make it slightly easier for malicious software "
                            "to hide at startup.\n\n"
                            "What to do: Go to Settings > System > Recovery > Advanced "
                            "startup > Restart now, then Troubleshoot > Advanced options > "
                            "UEFI Firmware Settings, and turn Secure Boot on. If that feels "
                            "like too much, it's safe to leave it for now."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"check": "secure_boot_disabled"},
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="Secure Boot is enabled",
                        description=(
                            "Secure Boot is enabled, protecting against malicious boot code."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "secure_boot_enabled"},
                    )
                )

        # Check boot timeout
        timeout_info = self._get_boot_timeout() if boot_entries else None
        if timeout_info is not None:
            if timeout_info["timeout"] == 0:
                findings.append(
                    Finding(
                        title="Your boot menu is skipped at startup",
                        description=(
                            "Windows is set to start without showing the boot menu. This "
                            "is common on single-operating-system PCs. It only matters if "
                            "you need to pick a recovery option or a different operating "
                            "system at startup.\n\n"
                            "What to do: Nothing is needed. If you ever want the menu, an "
                            "administrator can run 'bcdedit /timeout 5' in Command Prompt."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "boot_timeout_zero"},
                    )
                )
            else:
                findings.append(
                    Finding(
                        title=f"Boot timeout: {timeout_info['timeout']} seconds",
                        description=(
                            f"Boot timeout is set to {timeout_info['timeout']} seconds. "
                            "This allows time to select boot options at startup."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "boot_timeout_info",
                            "timeout": timeout_info["timeout"],
                        },
                    )
                )

        # Check for multiple boot entries
        if boot_entries and boot_entries.get("entry_count", 0) > 1:
            entries_info = ", ".join(boot_entries.get("entries", [])[:5])
            findings.append(
                Finding(
                    title=f"Boot options: {boot_entries['entry_count']} found",
                    description=(
                        f"Found {boot_entries['entry_count']} boot entries. "
                        f"Entries: {entries_info}. "
                        "This may indicate dual-boot or multiple OS installation."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "multiple_boot_entries",
                        "entry_count": boot_entries["entry_count"],
                        "entries": boot_entries.get("entries", []),
                    },
                )
            )

        # Check Windows Boot Manager
        if boot_entries and boot_entries.get("default_boot_entry"):
            findings.append(
                Finding(
                    title=f"Default boot option: {boot_entries['default_boot_entry']}",
                    description=(
                        f"Default boot entry is set to: {boot_entries['default_boot_entry']}. "
                        "This is the entry that will boot on next restart."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "default_boot_entry",
                        "entry": boot_entries["default_boot_entry"],
                    },
                )
            )

        # Check Windows Recovery Environment
        recovery_info = self._check_recovery()
        if recovery_info is None:
            not_checked.append("Windows Recovery Environment (reagentc gave no readable answer)")
        else:
            if not recovery_info["enabled"]:
                findings.append(
                    Finding(
                        title="Windows Recovery Mode is turned off",
                        description=(
                            "Windows has a built-in repair mode that helps fix problems "
                            "if your computer won't start. It is currently disabled.\n\n"
                            "What to do: Open Command Prompt as administrator and run: "
                            "reagentc /enable"
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"check": "windows_re_disabled"},
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="Windows recovery tools are enabled",
                        description=(
                            "Windows RE is enabled and can be used for troubleshooting boot issues."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "windows_re_enabled"},
                    )
                )

        # Check Fast Startup
        fast_startup_info = self._check_fast_startup()
        if fast_startup_info is None:
            not_checked.append(
                "Fast Startup (the setting is not present, for example when hibernation is off)"
            )
        else:
            if fast_startup_info["enabled"]:
                findings.append(
                    Finding(
                        title="Fast Startup is turned on",
                        description=(
                            "Fast Startup makes your computer boot up faster by saving "
                            "a snapshot of your system. It is on by default in Windows. "
                            "It can sometimes cause "
                            "issues with external drives or if you have multiple operating "
                            "systems.\n\n"
                            "What to do: Nothing, unless you are having trouble with "
                            "external drives or booting. Then you can turn it off by "
                            "searching for 'Power Options' in the Start menu, then clicking "
                            "'Choose what the power buttons do' and 'Change settings that "
                            "are currently unavailable'."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "fast_startup_enabled"},
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="Fast Startup is disabled",
                        description=(
                            "Fast Startup is disabled. Boot will be slightly slower but more compatible."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "fast_startup_disabled"},
                    )
                )

        # When Windows last started (Kernel-General event 12 is logged at every start)
        clean_boot_info = self._check_clean_boot()
        if clean_boot_info:
            findings.append(
                Finding(
                    title=f"Windows last started: {clean_boot_info['time']}",
                    description=(
                        f"The event log records Windows starting at {clean_boot_info['time']}. "
                        "That is logged at every start, so it says nothing about whether "
                        "the previous shutdown was clean."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "clean_boot_info",
                        "time": clean_boot_info["time"],
                    },
                )
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Some boot settings couldn't be checked",
                    description=(
                        "These were not checked, so they are not cleared: "
                        + "; ".join(not_checked) + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_boot_config_check.couldnt_check",
                    data={"check": "bcdedit_failed", "not_checked": not_checked},
                )
            )
            if len(not_checked) >= 4 and not any(
                f.data.get("check") not in ("bcdedit_failed", "clean_boot_info") for f in findings
            ):
                return CheckResult(
                    module_name=self.name,
                    supported=False,
                    unsupported_reason="None of the boot settings could be read, so nothing was checked.",
                )

        if not any(f.severity != Severity.INFO for f in findings) and not not_checked:
            findings.append(
                Finding(
                    title="Boot configuration appears normal",
                    description=(
                        "The boot settings this check reads (boot menu, Secure Boot, "
                        "recovery environment, Fast Startup) look ordinary."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "boot_config_normal"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "secure_boot_disabled":
                actions.append(
                    Action(
                        title="Secure Boot is disabled",
                        description=(
                            "Secure Boot is disabled. To enable it: "
                            "(1) Restart your computer and enter BIOS/UEFI settings "
                            "(usually F2, Del, F10, or F12 depending on manufacturer). "
                            "(2) Look for 'Secure Boot' or 'Security' settings. "
                            "(3) Enable Secure Boot. "
                            "(4) Save and exit. "
                            "Note: You may need to disable Fast Startup in Windows first to avoid issues."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "boot_timeout_zero":
                actions.append(
                    Action(
                        title="Boot timeout is 0 seconds",
                        description=(
                            "Boot timeout is set to 0 seconds. To fix this and enable boot menu access: "
                            "Run 'bcdedit /timeout 5' in PowerShell (as Administrator) "
                            "to set a 5-second timeout. "
                            "Or use 'bcdedit /timeout 30' for a longer timeout."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "windows_re_disabled":
                actions.append(
                    Action(
                        title="Windows Recovery Environment is disabled",
                        description=(
                            "Windows RE is disabled. To enable it: "
                            "Run 'reagentc /enable' in PowerShell (as Administrator). "
                            "If this fails, you may need to ensure a recovery partition exists "
                            "or contact Microsoft support."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "fast_startup_enabled":
                actions.append(
                    Action(
                        title="Fast Startup is enabled",
                        description=(
                            "Fast Startup is enabled, which may cause boot issues with dual-boot or external drives. "
                            "To disable it: "
                            "(1) Open Settings > System > Power & battery > Power settings. "
                            "(2) Click 'Choose what the power buttons do'. "
                            "(3) Check if 'Turn on fast startup' is checked. "
                            "(4) Uncheck it and save. "
                            "Alternatively, disable Hibernation: 'powercfg /h off' (as Administrator)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "bcdedit_failed":
                actions.append(
                    Action(
                        title="Cannot assess boot configuration",
                        description=(
                            "The bcdedit command failed. Ensure you have Administrator privileges. "
                            "Try running: 'bcdedit /enum' in PowerShell (as Administrator). "
                            "If this still fails, the boot configuration may be corrupted. "
                            "You may need to use 'bootrec /scanos' and 'bootrec /rebuildbcd' "
                            "from Windows Recovery Environment."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check in [
                "boot_type_info",
                "secure_boot_enabled",
                "boot_timeout_info",
                "multiple_boot_entries",
                "default_boot_entry",
                "windows_re_enabled",
                "fast_startup_disabled",
                "clean_boot_info",
                "boot_config_normal",
            ]:
                actions.append(
                    Action(
                        title=finding.title,
                        description=finding.description,
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run(self, cmd: list[str], timeout: int = 60):
        try:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_boot_entries(self) -> Optional[dict]:
        """Get boot entries from bcdedit /enum (needs administrator rights)."""
        result = self._run(["bcdedit", "/enum"], 30)
        if result is None or result.returncode != 0 or not result.stdout.strip():
            return None
        return _parse_bcdedit_enum(result.stdout)

    def _check_boot_type(self) -> Optional[dict]:
        """Check boot type (UEFI vs Legacy BIOS)."""
        result = self._run(["bcdedit", "/enum", "{current}"], 30)
        if result is None or result.returncode != 0:
            return None
        return _parse_boot_type(result.stdout)

    def _check_secure_boot(self) -> Optional[dict]:
        """Secure Boot from UEFISecureBootEnabled (0x1 / 0x0); None when not reported.

        The key is absent on BIOS-mode PCs. Confirm-SecureBootUEFI throws there
        (and when not elevated), which must not read as "off".
        """
        result = self._run(
            [
                "reg", "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                "/v", "UEFISecureBootEnabled",
            ],
            30,
        )
        if result is None or result.returncode != 0:
            return None
        m = re.search(r"UEFISecureBootEnabled\s+REG_DWORD\s+0x([0-9a-fA-F]+)", result.stdout)
        if not m:
            return None
        return {"enabled": int(m.group(1), 16) == 1}

    def _get_boot_timeout(self) -> Optional[dict]:
        """Get boot timeout from bcdedit /enum {bootmgr}."""
        result = self._run(["bcdedit", "/enum", "{bootmgr}"], 30)
        if result is None or result.returncode != 0:
            return None
        return _parse_boot_timeout(result.stdout)

    def _check_recovery(self) -> Optional[dict]:
        """Windows Recovery Environment status from `reagentc /info` ("Windows RE status:  Enabled")."""
        result = self._run(["reagentc", "/info"], 60)
        if result is None or result.returncode != 0:
            return None
        m = re.search(r"Windows RE status\s*:\s*(\w+)", result.stdout, re.IGNORECASE)
        if not m:
            return None
        return {"enabled": m.group(1).lower() == "enabled"}

    def _check_fast_startup(self) -> Optional[dict]:
        """Fast Startup from HiberbootEnabled; None when the value is not present."""
        result = self._run(
            [
                "reg",
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
                "/v",
                "HiberbootEnabled",
            ],
            30,
        )
        if result is None or result.returncode != 0:
            return None
        m = re.search(r"HiberbootEnabled\s+REG_DWORD\s+0x([0-9a-fA-F]+)", result.stdout)
        if not m:
            return None
        return {"enabled": int(m.group(1), 16) == 1}

    def _check_clean_boot(self) -> Optional[dict]:
        """When Windows last started: Kernel-General event 12, printed as 'yyyy-MM-dd HH:mm'."""
        ps_cmd = (
            "$e = Get-WinEvent -FilterHashtable @{LogName='System'; "
            "ProviderName='Microsoft-Windows-Kernel-General'; Id=12} "
            "-MaxEvents 1 -ErrorAction SilentlyContinue; "
            "if ($e) { $e.TimeCreated.ToString('yyyy-MM-dd HH:mm') }"
        )
        result = self._run(["powershell", "-NoProfile", "-Command", ps_cmd], 60)
        if result is not None and result.returncode == 0 and result.stdout.strip():
            return {"time": result.stdout.strip().splitlines()[0]}
        return None


_SECTION_TITLES = (
    "windows boot manager", "windows boot loader", "firmware boot manager",
    "windows legacy os loader", "resume from hibernate", "windows memory tester",
    "real-mode boot sector", "ems settings", "debugger settings",
)


def _parse_bcdedit_enum(output: str) -> dict:
    """Parse `bcdedit /enum` into its sections.

    Each section starts with a title ("Windows Boot Loader") over a dashed line,
    followed by "key<spaces>value" lines. Only "Windows Boot Loader" /
    "Windows Legacy OS Loader" sections are operating systems you can boot.
    """
    sections = []
    current = None
    for raw in output.splitlines():
        line = raw.strip()
        if not line or set(line) == {"-"}:
            continue
        if line.lower() in _SECTION_TITLES:
            current = {"title": line, "props": {}}
            sections.append(current)
            continue
        if current is None:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            current["props"][parts[0].lower()] = parts[1].strip()

    entries = [
        sec["props"].get("description", sec["title"])
        for sec in sections
        if sec["title"].lower() in ("windows boot loader", "windows legacy os loader")
    ]
    manager = next((s for s in sections if s["title"].lower() == "windows boot manager"), None)
    default_entry = entries[0] if entries else None
    if manager and manager["props"].get("default") and not entries:
        default_entry = manager["props"]["default"]
    return {
        "entries": entries,
        "entry_count": len(entries),
        "default_boot_entry": default_entry,
    }


def _parse_boot_type(output: str) -> Optional[dict]:
    """Parse boot type from bcdedit /enum {current}."""
    for line in output.split("\n"):
        line_lower = line.lower()

        if "winload.efi" in line_lower:
            return {"type": "UEFI", "loader": "winload.efi"}
        elif "winload.exe" in line_lower:
            return {"type": "Legacy BIOS", "loader": "winload.exe"}
    return None


def _parse_boot_timeout(output: str) -> Optional[dict]:
    """Parse the "timeout  30" line from bcdedit /enum {bootmgr}."""
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].lower() == "timeout" and parts[1].isdigit():
            return {"timeout": int(parts[1])}
    return None
