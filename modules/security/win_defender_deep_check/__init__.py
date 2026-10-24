import json
import subprocess
import re
from datetime import datetime, timedelta, timezone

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
    name = "win_defender_deep_check"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 66
    depends_on = []
    estimated_duration = "15s"

    emits_codes = [
        "security.win_defender_deep_check.realtime_disabled",
        "security.win_defender_deep_check.cloud_protection_off",
        "security.win_defender_deep_check.tamper_protection_disabled",
        "security.win_defender_deep_check.excessive_exclusions",
        "security.win_defender_deep_check.pua_protection_disabled",
        "security.win_defender_deep_check.stale_full_scan",
        "security.win_defender_deep_check.controlled_folder_access_disabled",
        "security.win_defender_deep_check.all_passed",
        "security.win_defender_deep_check.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get Defender preferences
        pref_output = self._run_get_preferences()
        prefs = _parse_json_output(pref_output)

        # Get Defender computer status
        status_output = self._run_get_status()
        status = _parse_json_output(status_output)

        if prefs is None and status is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows Defender's settings could not be read (its service may be "
                    "stopped, or another antivirus manages protection), so nothing "
                    "was checked. That is not the same as a clean result."
                ),
            )

        # With another antivirus active, Defender sits in passive mode and its
        # real-time protection etc. read as off. That is normal, not a finding.
        mode = str((status or {}).get("AMRunningMode") or "")
        others = None
        if "passive" in mode.lower():
            others = ["another antivirus"]
        elif prefs and prefs.get("DisableRealtimeMonitoring") is True:
            others = self._active_third_party_av()
        # Defender's own protection settings don't apply while another
        # antivirus runs, but its exclusion list still does: a malware-added
        # exclusion matters whichever product is active, so it's always read.
        defender_active = not others

        not_checked: list[str] = []
        if prefs is None:
            not_checked.append("Defender's settings (cloud protection, exclusions, unwanted-app blocking)")
        if status is None:
            not_checked.append("Defender's status (tamper protection, last full scan)")
        if not defender_active:
            not_checked.append(
                "Defender's own protection settings ("
                + ", ".join(others)
                + " reports itself as the active antivirus)"
            )

        # Check 1: Real-time protection (CRITICAL if disabled)
        if defender_active and prefs and prefs.get("DisableRealtimeMonitoring") is True:
            findings.append(
                Finding(
                    title="Your computer's main security shield is turned off",
                    description=(
                        "Windows Defender's real-time protection is currently disabled. "
                        "This feature scans files the moment they are opened or downloaded "
                        "to catch threats immediately. Without it, your computer is not "
                        "actively checking for new dangers as you use it.\n\n"
                        "This is a significant gap in your security. It does not mean "
                        "you are currently hacked, but it means new threats can enter "
                        "without being stopped.\n\n"
                        "What to do: Open Windows Security (search for it in the Start "
                        "menu), go to 'Virus & threat protection,' and turn on 'Real-time "
                        "protection'."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    code="security.win_defender_deep_check.realtime_disabled",
                    data={"check": "realtime_disabled"},
                )
            )

        # Check 2: Cloud protection (WARNING if off)
        if defender_active and prefs and prefs.get("MAPSReporting") == 0:
            findings.append(
                Finding(
                    title="Windows Defender's cloud help is turned off",
                    description=(
                        "Windows Defender uses a cloud service to check if a file is a "
                        "known threat. This feature is currently off. It helps catch very "
                        "new viruses that your computer might not have seen before.\n\n"
                        "This is a minor gap. Your computer is still protected by its "
                        "local rules, but it may miss brand-new threats that the cloud "
                        "would have caught.\n\n"
                        "What to do: Open Windows Security, go to 'Virus & threat protection' "
                        "> 'Manage settings,' and turn on 'Cloud-based protection'."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_defender_deep_check.cloud_protection_off",
                    data={"check": "cloud_protection_off"},
                )
            )

        # Check 3: Tamper protection (WARNING if disabled)
        if defender_active and status and status.get("IsTamperProtected") is False:
            findings.append(
                Finding(
                    title="Windows Defender's self-defense is turned off",
                    description=(
                        "Tamper protection is a feature that stops other programs from "
                        "changing Windows Defender's settings. It is currently disabled. "
                        "This means a malicious program could potentially turn off your "
                        "security protections without you knowing.\n\n"
                        "This is a warning sign. It doesn't mean something is wrong right "
                        "now, but it makes it easier for bad software to disable your "
                        "defenses.\n\n"
                        "What to do: Open Windows Security, go to 'Virus & threat protection' "
                        "> 'Manage settings,' and turn on 'Tamper protection'."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_defender_deep_check.tamper_protection_disabled",
                    data={"check": "tamper_protection_disabled"},
                )
            )

        # Check 4: Scan exclusions. Defender hides the list from non-administrators.
        exclusions = self._exclusions(prefs)
        if prefs is not None and exclusions is None:
            not_checked.append(
                "Defender's scan exclusions (Windows only shows them to an administrator)"
            )
        exclusion_count = sum(len(v) for v in exclusions.values()) if exclusions else 0
        risky = _risky_exclusions(exclusions) if exclusions else []
        if risky or exclusion_count > 10:
            listed = ", ".join(risky[:5]) + ("..." if len(risky) > 5 else "")
            if risky:
                title = f"Defender is told to ignore {len(risky)} risky place(s)"
                detail = (
                    "Some of them cover a whole drive, your user folder, Temp or "
                    "Downloads, or whole kinds of programs, which are the places "
                    "malware likes to hide. Risky ones: " + listed + ".\n\n"
                )
            else:
                title = f"Defender is ignoring {exclusion_count} folders, files or programs"
                detail = ""
            findings.append(
                Finding(
                    title=title,
                    description=(
                        f"Windows Defender has {exclusion_count} exclusions: folders, file "
                        "types or programs it is told not to scan. When Defender "
                        "ignores something, it does not scan it.\n\n"
                        + detail +
                        "Developers and some software add exclusions on purpose. If you "
                        "did not add these yourself, they could be a sign of a problem.\n\n"
                        "What to do: Open Windows Security, go to 'Virus & threat protection' "
                        "> 'Manage settings' > 'Exclusions.' Review the list and remove "
                        "any you do not recognize or did not add intentionally."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_defender_deep_check.excessive_exclusions",
                    data={
                        "check": "excessive_exclusions",
                        "exclusion_count": exclusion_count,
                        "risky_exclusions": risky,
                    },
                )
            )

        # Check 5: PUA protection (WARNING if disabled)
        if defender_active and prefs and prefs.get("PUAProtection") == 0:
            findings.append(
                Finding(
                    title="Protection against unwanted apps is off",
                    description=(
                        "Windows Defender has a setting to block 'Potentially Unwanted "
                        "Applications' (PUAs). These are not viruses, but they can be "
                        "annoying, like adware that shows pop-ups or software that tracks "
                        "your browsing. This setting is currently off.\n\n"
                        "This setting is off by default on many Windows installs. Your computer is "
                        "still protected from serious viruses, but you might see more "
                        "unwanted ads or software.\n\n"
                        "What to do: Open Windows Security, go to 'Virus & threat protection' "
                        "> 'Manage settings,' and turn on 'PUA protection'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_defender_deep_check.pua_protection_disabled",
                    data={"check": "pua_protection_disabled"},
                )
            )

        # Check 6: Last full scan date. Windows only runs quick scans by itself, so
        # an old full scan is the normal state; this is an FYI.
        if defender_active and status and status.get("FullScanEndTime"):
            last_scan = self._parse_scan_time(status.get("FullScanEndTime"))
            if last_scan:
                days_since = (datetime.now(timezone.utc) - last_scan).days
                if days_since > 30:
                    findings.append(
                        Finding(
                            title=f"Your last full security scan was {days_since} days ago",
                            description=(
                                "Windows Defender last did a full scan of your entire "
                                f"computer {days_since} days ago. A full scan checks every "
                                "file; Windows normally only runs quick scans by itself, "
                                "so this is common.\n\n"
                                "What to do: If you want a deeper check, open Windows "
                                "Security, go to 'Virus & threat protection' > 'Scan "
                                "options,' select 'Full scan,' and click 'Scan now'."
                            ),
                            severity=Severity.INFO,
                            category=self.category,
                            code="security.win_defender_deep_check.stale_full_scan",
                            data={
                                "check": "stale_full_scan",
                                "days_since_scan": days_since,
                            },
                        )
                    )

        # Check 7: Controlled folder access (WARNING if disabled)
        if defender_active and prefs and prefs.get("EnableControlledFolderAccess") == 0:
            findings.append(
                Finding(
                    title="Windows Defender's ransomware shield is off",
                    description=(
                        "Controlled folder access is a feature that stops programs from "
                        "changing your important files (like photos and documents) unless "
                        "you allow it. It is off, which is how Windows ships it. Turning it on "
                        "is an extra defense against ransomware, which tries to lock your "
                        "files, but it can also block programs you use, so it is optional.\n\n"
                        "What to do: Open Windows Security, go to 'Virus & threat protection' "
                        "> 'Ransomware protection,' and turn on 'Controlled folder access'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_defender_deep_check.controlled_folder_access_disabled",
                    data={"check": "controlled_folder_access_disabled"},
                )
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Some Windows Defender settings couldn't be checked",
                    description=(
                        "These were not checked, so they are not cleared: "
                        + "; ".join(not_checked) + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_defender_deep_check.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        # Info: Report summary
        if not any(f.severity != Severity.INFO for f in findings):
            findings.append(
                Finding(
                    title="Windows Defender configuration summary",
                    description=(
                        "None of the Defender settings this check looks at "
                        "(real-time protection, cloud protection, tamper protection, "
                        "scan exclusions) raised a concern."
                        + (" Some could not be read; see the note above." if not_checked else "")
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_defender_deep_check.all_passed",
                    data={"check": "all_passed"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "realtime_disabled":
                actions.append(
                    Action(
                        title="Enable real-time protection",
                        description=(
                            "Open Windows Security > Virus & threat protection > "
                            "Manage settings, and enable 'Real-time protection'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual action required - cannot auto-enable with current permissions",
                    )
                )
            elif check == "cloud_protection_off":
                actions.append(
                    Action(
                        title="Enable cloud protection",
                        description=(
                            "Open Windows Security > Virus & threat protection > "
                            "Manage settings, and enable 'Cloud-delivered protection'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual action required - cannot auto-enable with current permissions",
                    )
                )
            elif check == "tamper_protection_disabled":
                actions.append(
                    Action(
                        title="Enable tamper protection",
                        description=(
                            "Open Windows Security > Virus & threat protection > "
                            "Manage settings, and enable 'Tamper protection'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual action required - cannot auto-enable with current permissions",
                    )
                )
            elif check == "excessive_exclusions":
                count = finding.data.get("exclusion_count", 0)
                actions.append(
                    Action(
                        title=f"Review {count} scan exclusions",
                        description=(
                            "Open Windows Security > Virus & threat protection > "
                            "Manage settings > Exclusions. Review each exclusion and remove any "
                            "that are not needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual action required - review exclusions",
                    )
                )
            elif check == "pua_protection_disabled":
                actions.append(
                    Action(
                        title="Enable PUA protection",
                        description=(
                            "Open Windows Security > Virus & threat protection > "
                            "Manage settings, and enable 'PUA protection'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual action required - cannot auto-enable with current permissions",
                    )
                )
            elif check == "stale_full_scan":
                days = finding.data.get("days_since_scan", 0)
                actions.append(
                    Action(
                        title=f"Run full system scan (last scan {days} days ago)",
                        description=(
                            "Open Windows Security > Virus & threat protection > "
                            "Scan options, select 'Full scan', and click 'Scan now'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual action required - full scan takes significant time",
                    )
                )
            elif check == "controlled_folder_access_disabled":
                actions.append(
                    Action(
                        title="Enable controlled folder access",
                        description=(
                            "Open Windows Security > Virus & threat protection > "
                            "Ransomware protection, and enable 'Controlled folder access'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual action required - cannot auto-enable with current permissions",
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_get_preferences(self) -> str:
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-MpPreference | Select-Object DisableRealtimeMonitoring, MAPSReporting, "
                    "PUAProtection, EnableControlledFolderAccess, ExclusionPath, "
                    "ExclusionExtension, ExclusionProcess | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            return result.stdout if result.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _run_get_status(self) -> str:
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, "
                    "RealTimeProtectionEnabled, IsTamperProtected, "
                    "@{n='FullScanEndTime';e={ if ($_.FullScanEndTime) { "
                    "$_.FullScanEndTime.ToUniversalTime().ToString('s') + 'Z' } }} | "
                    "ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            return result.stdout if result.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _exclusions(self, prefs: dict | None) -> dict | None:
        """Exclusions by kind, or None if unreadable.

        Get-MpPreference shows "N/A: Must be an administrator to view
        exclusions" in place of the lists for a non-administrator.
        """
        if not prefs:
            return None
        out = {}
        for key in ("ExclusionPath", "ExclusionExtension", "ExclusionProcess"):
            value = prefs.get(key)
            if value is None:
                items = []
            elif isinstance(value, list):
                items = [str(v) for v in value if v]
            else:
                items = [str(value)]
            if any(i.upper().startswith("N/A") for i in items):
                return None
            out[key] = items
        return out

    def _active_third_party_av(self) -> list[str] | None:
        """Non-Microsoft antivirus products Security Center reports as on (see win_defender)."""
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct "
                    "-ErrorAction Stop | ForEach-Object { [pscustomobject]@{ "
                    "name = [string]$_.displayName; "
                    "scanner = (([int]$_.productState -shr 12) -band 0xF) } } | "
                    "ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0 or not result.stdout.strip():
                return None
            data = json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            return None
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return None
        return [
            str(i.get("name"))
            for i in data
            if isinstance(i, dict) and i.get("scanner") == 1
            and i.get("name") and "defender" not in str(i.get("name")).lower()
        ]

    def _parse_scan_time(self, time_str) -> datetime | None:
        """Parse the UTC ISO time the status query prints (or PowerShell 5.1's /Date(ms)/)."""
        if not time_str:
            return None
        text = str(time_str).strip()
        m = re.match(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$", text)
        if m:
            return datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc)
        try:
            ts = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


_RISKY_EXTENSIONS = {
    "exe", "dll", "ps1", "bat", "cmd", "js", "vbs", "vbe", "scr", "com", "msi", "jar",
    "hta", "wsf", "lnk", "sys",
}
_RISKY_PROCESSES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "svchost.exe",
}
_RISKY_PATH_TAILS = ("\\temp", "\\downloads", "\\appdata", "\\appdata\\local",
                    "\\appdata\\roaming", "\\users", "\\windows", "\\programdata",
                    "\\desktop", "\\documents")
_RISKY_WHOLE = ("*", "%systemdrive%", "%userprofile%", "%temp%", "%tmp%", "%appdata%",
                "%localappdata%", "%programdata%", "%homepath%")


def _risky_exclusions(exclusions: dict) -> list[str]:
    """Exclusions that cover far more than one program."""
    risky = []
    for path in exclusions.get("ExclusionPath", []):
        norm = path.strip().lower().rstrip("\\/")
        if (
            re.fullmatch(r"[a-z]:", norm)
            or norm in _RISKY_WHOLE
            or re.fullmatch(r"[a-z]:\\users\\[^\\]+", norm)  # a whole user profile
            or norm.startswith(("%temp%\\*", "%appdata%\\*", "%localappdata%\\*"))
        ):
            risky.append(path)
        elif norm.endswith(_RISKY_PATH_TAILS) or "*" in norm:
            risky.append(path)
    for ext in exclusions.get("ExclusionExtension", []):
        if ext.strip().lstrip(".*").lower() in _RISKY_EXTENSIONS:
            risky.append(f"*.{ext.strip().lstrip('.*')}")
    for proc in exclusions.get("ExclusionProcess", []):
        if proc.strip().lower().split("\\")[-1] in _RISKY_PROCESSES:
            risky.append(proc)
    return risky


def _parse_json_output(output: str) -> dict | None:
    """Parse JSON output from PowerShell commands."""
    if not output or not output.strip():
        return None
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None
