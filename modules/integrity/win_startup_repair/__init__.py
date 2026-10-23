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
    name = "win_startup_repair"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "20s"

    emits_codes = ["integrity.win_startup_repair.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check boot configuration
        boot_config = self._get_boot_config()
        if not boot_config:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows' boot settings could not be read (bcdedit needs "
                    "administrator rights), so nothing was checked."
                ),
            )

        # Check if recovery sequence is available
        recovery_status = boot_config.get("recovery_enabled")
        if recovery_status is False:
            findings.append(
                Finding(
                    title="Windows recovery mode is turned off",
                    description=(
                        "Your computer's built-in repair mode (Windows Recovery) is currently "
                        "disabled. This is a safety net that helps fix your computer if "
                        "it fails to start. If it is off, you might have a harder time "
                        "fixing a serious startup problem later.\n\n"
                        "What to do: Open Command Prompt as administrator and run: "
                        "reagentc /enable"
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "recovery_missing"},
                )
            )

        # Check for unusual boot entries
        unusual_entries = boot_config.get("unusual_entries", [])
        if unusual_entries:
            findings.append(
                Finding(
                    title=(
                        f"Risky switches are on in your startup settings ({len(unusual_entries)})"
                    ),
                    description=(
                        f"Your startup settings have {len(unusual_entries)} switch(es) that "
                        f"loosen Windows' protections: {'; '.join(unusual_entries[:3])}{'...' if len(unusual_entries) > 3 else ''}. "
                        "Developers and repair tools sometimes turn these on, and they "
                        "can also be signs that someone changed your settings. This "
                        "is not a confirmed hack, but it is worth a closer look.\n\n"
                        "What to do: Check if you recently installed new software. If "
                        "you don't recognize these items, take a screenshot for a tech "
                        "support professional to review."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "unusual_entries",
                        "entries": unusual_entries,
                    },
                )
            )

        # Check boot performance diagnostics
        boot_degradation = self._get_boot_degradation()
        if boot_degradation is None:
            findings.append(
                Finding(
                    title="Couldn't read the start-up performance log",
                    description=(
                        "The Windows start-up performance log could not be read, so slow "
                        "starts were not checked. That is not the same as none."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_startup_repair.couldnt_check",
                    data={"check": "boot_degradation_unreadable"},
                )
            )
        elif boot_degradation["event_count"] > 0:
            findings.append(
                Finding(
                    title=(
                        f"Windows logged {boot_degradation['event_count']} slow-start "
                        "entries in the last 30 days"
                    ),
                    description=(
                        f"Windows' own start-up log recorded {boot_degradation['event_count']} "
                        "entries in the last 30 days where an app, service or driver made "
                        "start-up slower than usual. A few are normal.\n\n"
                        "What to do: Open the Task Manager (press Ctrl+Shift+Esc) and "
                        "open Startup apps to see which apps are slowing you "
                        "down."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "boot_degradation",
                        "event_count": boot_degradation["event_count"],
                    },
                )
            )

        # Check for multiple boot entries (dual boot)
        boot_entries = boot_config.get("boot_entry_count", 0)
        if boot_entries > 1:
            findings.append(
                Finding(
                    title=f"Boot options: {boot_entries} found",
                    description=(
                        f"System has {boot_entries} boot entries. "
                        "This may indicate dual boot setup or orphaned boot entries."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "multiple_boot_entries",
                        "boot_entries": boot_entries,
                    },
                )
            )

        # Add informational finding about boot status
        if not findings or all(f.severity != Severity.CRITICAL for f in findings):
            boot_timeout = boot_config.get("boot_timeout")
            boot_device = boot_config.get("boot_device")
            recovery_text = {True: "enabled", False: "disabled", None: "not reported"}[recovery_status]
            findings.append(
                Finding(
                    title="Your boot settings",
                    description=(
                        f"Boot configuration: {boot_entries} operating system entr"
                        f"{'y' if boot_entries == 1 else 'ies'}, "
                        f"menu timeout {boot_timeout + 's' if boot_timeout is not None else 'not reported'}, "
                        f"recovery {recovery_text}, "
                        f"boot device {boot_device if boot_device else 'not reported'}."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "boot_status",
                        "boot_entries": boot_entries,
                        "boot_timeout": boot_timeout,
                        "recovery_enabled": recovery_status,
                        "boot_device": boot_device,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "recovery_missing":
                actions.append(
                    Action(
                        title="Recovery mode not available",
                        description=(
                            "The Windows recovery sequence is missing or disabled. "
                            "Recommendations: (1) Boot into Windows Recovery Environment using installation media. "
                            "(2) Run 'Startup Repair' from the recovery options. "
                            "(3) If recovery media is unavailable, use Windows installation media or recovery USB. "
                            "(4) From recovery, you can restore boot configuration or reset Windows."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "boot_degradation":
                event_count = finding.data.get("event_count", 0)
                actions.append(
                    Action(
                        title=f"Boot performance issues detected ({event_count} events)",
                        description=(
                            f"Found {event_count} boot performance degradation events. "
                            "Recommendations: (1) Run Windows Startup Settings to disable unnecessary startup programs. "
                            "(2) Check Device Manager for driver issues (yellow exclamation marks). "
                            "(3) Run 'msconfig' and disable unnecessary services on Startup tab. "
                            "(4) Update chipset and system drivers. "
                            "(5) Consider running 'sfc /scannow' to repair system files."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "unusual_entries":
                entries = finding.data.get("entries", [])
                actions.append(
                    Action(
                        title="Unusual boot entries detected",
                        description=(
                            f"Found {len(entries)} unusual boot configuration entries. "
                            "Recommendations: (1) Review boot entries with 'bcdedit /enum' command. "
                            "(2) Remove orphaned or suspicious entries with 'bcdedit /delete' (requires admin). "
                            "(3) If unsure, use 'startup repair' from recovery environment. "
                            "(4) Backup system before making boot configuration changes."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "multiple_boot_entries":
                boot_entries = finding.data.get("boot_entries", 0)
                actions.append(
                    Action(
                        title=f"Multiple boot entries ({boot_entries})",
                        description=(
                            f"System has {boot_entries} boot entries. "
                            "Recommendations: (1) Use 'bcdedit /enum' to list all entries. "
                            "(2) Identify which entry is current and which are orphaned. "
                            "(3) Remove orphaned entries with 'bcdedit /delete {identifier}' (requires admin). "
                            "(4) Set default boot entry with 'bcdedit /default {identifier}'. "
                            "(5) If managing dual boot, ensure all entries are intentional."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "boot_status":
                actions.append(
                    Action(
                        title="Boot configuration summary",
                        description=(
                            "Boot configuration is available. "
                            "Regular maintenance recommendations: (1) Periodically check boot configuration. "
                            "(2) Keep Windows and drivers updated. "
                            "(3) Monitor startup performance. "
                            "(4) Maintain regular system backups. "
                            "(5) Consider enabling System Protection for volume shadow copies."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "boot_config_failed":
                actions.append(
                    Action(
                        title="Unable to assess boot configuration",
                        description=(
                            "Failed to retrieve boot configuration. "
                            "Ensure you have Administrator privileges. "
                            "Try running 'bcdedit /enum' in Command Prompt (as Administrator). "
                            "If command fails, boot into Safe Mode and try again. "
                            "If boot is severely damaged, use Windows Recovery Environment with startup repair."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run(self, cmd, timeout=30):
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

    def _get_boot_config(self) -> Optional[dict]:
        """Get boot configuration from bcdedit (needs administrator rights)."""
        config = {
            "recovery_enabled": None,
            "boot_entry_count": 0,
            "boot_timeout": None,
            "boot_device": None,
            "unusual_entries": [],
        }

        result = self._run(["bcdedit", "/enum", "{current}"])
        if result is None or result.returncode != 0 or not result.stdout.strip():
            return None
        current_text = result.stdout
        current = _parse_bcdedit_output(current_text)
        config["boot_device"] = current.get("device")
        # `recoveryenabled Yes` / `No` is listed for the running Windows entry
        recovery = current.get("recoveryenabled")
        if recovery is not None:
            config["recovery_enabled"] = recovery.lower() == "yes"

        result = self._run(["bcdedit", "/enum", "{bootmgr}"])
        if result is not None and result.returncode == 0:
            timeout = _parse_bcdedit_output(result.stdout).get("timeout")
            if timeout is not None and timeout.isdigit():
                config["boot_timeout"] = timeout

        all_text = ""
        result = self._run(["bcdedit", "/enum"])
        if result is not None and result.returncode == 0:
            all_text = result.stdout
            config["boot_entry_count"] = _count_boot_entries(all_text)
        config["unusual_entries"] = _find_unusual_entries(current_text + "\n" + all_text)
        return config

    def _get_boot_degradation(self) -> Optional[dict]:
        """Count start-up degradation events logged in the last 30 days (None if unreadable).

        Microsoft-Windows-Diagnostics-Performance event 100 is logged at every
        boot; 101-110 are the "this app / driver / service slowed start-up"
        records, so only those are counted.
        """
        ps_cmd = (
            "try { "
            "$e = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; "
            "Id=101,102,103,106,109,110; StartTime=(Get-Date).AddDays(-30)} -ErrorAction Stop); $e.Count "
            "} catch { "
            "if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 0 } else { exit 1 } "
            "}"
        )
        result = self._run(["powershell", "-NoProfile", "-Command", ps_cmd], 120)
        if result is None or result.returncode != 0 or not result.stdout.strip().isdigit():
            return None
        return {"event_count": int(result.stdout.strip())}


_SECTION_TITLES = (
    "windows boot manager", "windows boot loader", "firmware boot manager",
    "windows legacy os loader", "resume from hibernate", "windows memory tester",
    "real-mode boot sector",
)


def _parse_bcdedit_output(output: str) -> dict:
    """First value of each `key<spaces>value` line, keys lower-cased (first section wins)."""
    config = {}
    for raw in output.splitlines():
        line = raw.strip()
        if not line or set(line) == {"-"} or line.lower() in _SECTION_TITLES:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() not in config:
            config[parts[0].lower()] = parts[1].strip()
    return config


def _count_boot_entries(bcdedit_output: str) -> int:
    """Number of operating systems in the boot menu (Windows Boot Loader sections)."""
    return sum(
        1 for line in bcdedit_output.splitlines()
        if line.strip().lower() in ("windows boot loader", "windows legacy os loader")
    )


def _find_unusual_entries(bcdedit_output: str) -> list:
    """Switches that weaken boot protections, from `key<spaces>value` lines.

    Ordinary lines such as `recoverysequence {guid}`, `recoveryenabled Yes` or
    `description Windows 11` are not flagged.
    """
    unusual = []
    for raw in bcdedit_output.splitlines():
        parts = raw.strip().split(None, 1)
        if len(parts) != 2:
            continue
        key, value = parts[0].lower(), parts[1].strip()
        on = value.lower() in ("yes", "on", "true")
        msg = None
        if key == "testsigning" and on:
            msg = "testsigning Yes (accepts unsigned drivers)"
        elif key == "nointegritychecks" and on:
            msg = "nointegritychecks Yes (driver signature checks off)"
        elif key == "debug" and on:
            msg = "debug Yes (kernel debugging on)"
        elif key == "bootstatuspolicy" and value.lower() == "ignoreallfailures":
            msg = "bootstatuspolicy IgnoreAllFailures (automatic repair off)"
        elif key == "safeboot":
            msg = f"safeboot {value} (starts in Safe Mode)"
        elif key == "loadoptions" and "disable_integrity_checks" in value.lower():
            msg = "loadoptions DISABLE_INTEGRITY_CHECKS"
        if msg and msg not in unusual:
            unusual.append(msg)
    return unusual
