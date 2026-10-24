import json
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

# Optional apps that many people do not need running from the moment they sign in.
# Matched as whole words. Security software and hardware drivers (antivirus,
# graphics and mouse/keyboard control panels) are deliberately NOT here:
# disabling those at startup can leave a computer unprotected or a device
# half-working.
OPTIONAL_STARTUP_APPS = {
    "onedrive",
    "teams",
    "skype",
    "cortana",
    "groove",
    "xbox",
    "discord",
    "steam",
    "dropbox",
    "spotify",
    "google drive",
}

# Folders that are not where an installed program normally starts from
SUSPICIOUS_PATH_PATTERNS = (
    re.compile(r"\\(?:local\\)?temp\\", re.IGNORECASE),
    re.compile(r"%temp%", re.IGNORECASE),
    re.compile(r"\\downloads\\", re.IGNORECASE),
    re.compile(r"\\users\\public\\", re.IGNORECASE),
    re.compile(r"\$recycle\.bin", re.IGNORECASE),
)

# Windows' own scheduled-task folder, and what counts as "a lot" of startup items
MICROSOFT_TASK_PREFIX = "\\microsoft\\"
EXCESSIVE_THRESHOLD = 20


class Module(ModuleBase):
    name = "win_startup_programs_audit"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["performance.win_startup_programs_audit.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Collect all startup items from the sources that could be read
        startup_items, not_read = self._collect_startup_items()
        if startup_items is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "None of the places Windows keeps startup programs could be read, "
                    "so they were not checked. That is not the same as a clean result."
                ),
            )

        total_items = len(startup_items)
        excessive_count = total_items > EXCESSIVE_THRESHOLD

        optional_items = []
        suspicious_path_items = []
        for item in startup_items:
            text = f"{item.get('name', '')} {item.get('command', '')}".lower()
            if any(re.search(rf"\b{re.escape(app)}\b", text) for app in OPTIONAL_STARTUP_APPS):
                optional_items.append(item)
            if any(p.search(item.get("command", "")) or p.search(item.get("path", ""))
                   for p in SUSPICIOUS_PATH_PATTERNS):
                suspicious_path_items.append(item)

        if excessive_count:
            findings.append(
                Finding(
                    title=f"Your computer starts {total_items} programs at login",
                    description=(
                        f"Your computer is set to launch {total_items} programs automatically "
                        "when you sign in. That is more than most computers need, and it can "
                        "make startup slower.\n\n"
                        "What to do: Open Task Manager (right-click the taskbar and select "
                        "Task Manager), open Startup apps, and disable programs you "
                        "don't use every day."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "excessive_count",
                        "count": total_items,
                        "threshold": EXCESSIVE_THRESHOLD,
                    },
                )
            )

        if suspicious_path_items:
            findings.append(
                Finding(
                    title=(
                        f"Found {len(suspicious_path_items)} startup item(s) in suspicious paths"
                    ),
                    description=(
                        "We found programs set to start automatically from unusual folders, "
                        "like your Downloads or Temp folders. Legitimate software usually "
                        "starts from its own installation folder. While this is often "
                        "just leftover junk, it can sometimes be a sign of unwanted software: "
                        + ", ".join([f"{i['name']}" for i in suspicious_path_items[:3]])
                        + ("..." if len(suspicious_path_items) > 3 else "")
                        + "\n\n"
                        "What to do: Open Task Manager (right-click the taskbar and select "
                        "Task Manager), open Startup apps, and disable these items. "
                        "If you don't recognize them, you can right-click them to see "
                        "where they are located."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "suspicious_paths",
                        "items": suspicious_path_items,
                    },
                )
            )

        if optional_items:
            findings.append(
                Finding(
                    title=(
                        f"Found {len(optional_items)} optional startup item(s)"
                    ),
                    description=(
                        "These programs start automatically when you sign in. You may "
                        "not need them running all the time; they still work when you open "
                        "them yourself: "
                        + ", ".join([f"{i['name']}" for i in optional_items[:3]])
                        + ("..." if len(optional_items) > 3 else "")
                        + ".\n\n"
                        "What to do: Open Task Manager (right-click the taskbar and select "
                        "Task Manager), open Startup apps, and disable the ones you don't "
                        "need at sign-in."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "bloatware_detected",
                        "items": optional_items,
                    },
                )
            )

        if not_read:
            findings.append(
                Finding(
                    title="Some startup places could not be read",
                    description=(
                        "These could not be read, so they were not checked: "
                        + ", ".join(not_read)
                        + ". That is not the same as a clean result."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.win_startup_programs_audit.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_read},
                )
            )

        counts = {}
        for item in startup_items:
            counts[item.get("source")] = counts.get(item.get("source"), 0) + 1
        findings.append(
            Finding(
                title=f"Startup programs: {total_items} found",
                description=(
                    f"Total startup programs detected: {total_items}\n"
                    f"  From Registry (HKCU Run): {counts.get('registry_user', 0)}\n"
                    f"  From Registry (HKLM Run): {counts.get('registry_system', 0)}\n"
                    f"  From Startup folders: {counts.get('startup_folder', 0)}\n"
                    f"  From Task Scheduler (at sign-in): {counts.get('task_scheduler', 0)}"
                ),
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "startup_programs_list",
                    "total_count": total_items,
                    "items": startup_items,
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """
        Provide informational actions for startup program optimization.
        This is a diagnostic tool - it reports startup items but does NOT modify the system.
        """
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "excessive_count":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title="Reduce excessive startup programs",
                        description=(
                            f"You have {count} startup items. To improve boot time:\n"
                            "1. Open Task Manager (Ctrl+Shift+Esc) and go to Startup tab\n"
                            "2. Right-click unnecessary programs and select Disable\n"
                            "3. Leave security software (antivirus, Windows Security) and device "
                            "drivers enabled\n"
                            "You only need to turn off the ones you don't use every day."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual action required in Task Manager or Services",
                    )
                )

            elif check == "suspicious_paths":
                items = finding.data.get("items", [])
                if items:
                    sample_items = items[:2]
                    actions.append(
                        Action(
                            title="Review startup items in suspicious paths",
                            description=(
                                "The following startup items are running from temporary/download directories:\n"
                                + "\n".join([f"  - {i['name']} ({i.get('path', 'unknown')})" for i in sample_items])
                                + "\n\nThese may be malware or adware. Recommendations:\n"
                                "1. Search the file path in Windows Defender or VirusTotal\n"
                                "2. If malicious, use Malwarebytes or Windows Defender Offline scan\n"
                                "3. Disable or uninstall the suspicious application\n"
                                "4. Consider a full system malware scan"
                            ),
                            risk_level=RiskLevel.MODERATE,
                            success=False,
                            error="Manual investigation and removal required",
                        )
                    )

            elif check == "bloatware_detected":
                items = finding.data.get("items", [])
                if items:
                    sample_items = items[:3]
                    actions.append(
                        Action(
                            title="Disable performance-impacting startup items",
                            description=(
                                "The following startup items are known to impact performance:\n"
                                + "\n".join([f"  - {i['name']}" for i in sample_items])
                                + "\n\nTo disable:\n"
                                "1. Open Task Manager (Ctrl+Shift+Esc) → Startup tab\n"
                                "2. Right-click each item and select Disable\n"
                                "3. Or use Settings > Apps > Startup to disable items\n"
                                "\nThese items can always be re-enabled if needed."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=False,
                            error="Manual action required in Task Manager",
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

    def _collect_startup_items(self) -> tuple[list[dict] | None, list[str]]:
        """Startup items from every readable source.

        Returns (items, sources_that_could_not_be_read). Items is None when no
        source at all could be read. Win32_StartupCommand is not used: it merely
        re-lists the Run keys and startup folders read here, and counting both
        would count each program twice.
        """
        items: list[dict] = []
        not_read: list[str] = []
        readers = (
            ("the HKCU Run key", self._get_registry_user),
            ("the HKLM Run key", self._get_registry_system),
            ("the Startup folders", self._get_startup_folder_items),
            ("sign-in tasks in Task Scheduler", self._get_task_scheduler_items),
        )
        for label, reader in readers:
            got = reader()
            if got is None:
                not_read.append(label)
            else:
                items.extend(got)
        if len(not_read) == len(readers):
            return None, not_read

        seen = set()
        unique_items = []
        for item in items:
            key = (item.get("name", "").lower(), item.get("command", "").lower())
            if key not in seen:
                seen.add(key)
                unique_items.append(item)
        return unique_items, not_read

    def _get_registry_user(self) -> list[dict] | None:
        return self._query_registry_key(
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "registry_user"
        )

    def _get_registry_system(self) -> list[dict] | None:
        a = self._query_registry_key(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "registry_system"
        )
        b = self._query_registry_key(
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "registry_system"
        )
        if a is None:
            return None
        return a + (b or [])

    def _query_registry_key(self, key_path: str, source_label: str) -> list[dict] | None:
        """Entries of a Run key (``    Name With Spaces    REG_SZ    command``); None if unreadable."""
        result = self._run(["reg", "query", key_path])
        if result is None:
            return None
        if result.returncode != 0:
            err = (result.stdout + result.stderr).lower()
            # A key that does not exist simply has no entries
            return [] if "unable to find" in err else None
        items = []
        for line in result.stdout.splitlines():
            m = re.match(r"^\s+(.+?)\s+REG_\w+\s+(.*?)\s*$", line)
            if m:
                items.append(
                    {"name": m.group(1), "command": m.group(2), "path": m.group(2), "source": source_label}
                )
        return items

    def _get_startup_folder_items(self) -> list[dict] | None:
        """Files in the per-user and all-users Startup folders; None if unreadable."""
        ps = (
            "$f = @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')); "
            "$i = @($f | Where-Object { $_ -and (Test-Path $_) } | ForEach-Object { "
            "Get-ChildItem -LiteralPath $_ -File -Force -ErrorAction SilentlyContinue | "
            "Where-Object { $_.Name -ne 'desktop.ini' } | "
            "ForEach-Object { [pscustomobject]@{ name = $_.Name; path = $_.FullName; command = $_.FullName } } }); "
            "ConvertTo-Json -InputObject $i"
        )
        data = self._ps_json(ps)
        if data is None:
            return None
        return [
            {"name": d.get("name", ""), "command": d.get("command", ""), "path": d.get("path", ""),
             "source": "startup_folder"}
            for d in data if isinstance(d, dict)
        ]

    def _get_task_scheduler_items(self) -> list[dict] | None:
        """Non-Microsoft scheduled tasks that start at sign-in; None if unreadable.

        Uses Get-ScheduledTask (same field names on every Windows language),
        not `schtasks /v`, whose column titles are translated.
        """
        ps = (
            "$t = @(Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and "
            "$_.TaskPath -notlike '\\Microsoft\\*' -and "
            "@($_.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' }).Count -gt 0 } | "
            "ForEach-Object { [pscustomobject]@{ name = $_.TaskName; path = $_.TaskPath; "
            "command = (@($_.Actions | ForEach-Object { (([string]$_.Execute) + ' ' + ([string]$_.Arguments)).Trim() }) -join ' | ') } }); "
            "ConvertTo-Json -InputObject $t"
        )
        data = self._ps_json(ps)
        if data is None:
            return None
        return [
            {"name": d.get("name", ""), "command": d.get("command", "") or d.get("name", ""),
             "path": d.get("command", "") or d.get("path", ""), "source": "task_scheduler"}
            for d in data if isinstance(d, dict)
        ]

    def _ps_json(self, script: str) -> list | None:
        """Run PowerShell that prints JSON; a list, or None if it failed."""
        result = self._run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script])
        if result is None or result.returncode != 0:
            return None
        text = result.stdout.strip()
        if not text:
            return []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict):
            return [data]
        return data if isinstance(data, list) else None
