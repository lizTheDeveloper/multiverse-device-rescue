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
    name = "win_autoruns_audit"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.win_autoruns_audit.temp_path_execution",
        "security.win_autoruns_audit.obfuscated_command",
        "security.win_autoruns_audit.excessive_entries",
        "security.win_autoruns_audit.inventory",
        "security.win_autoruns_audit.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        autoruns = {}
        not_checked = []

        # (label, hive, key, optional). Optional keys are normally absent, so a
        # failed read of one of them just means "empty".
        run_keys = [
            ("HKLM\\Run", "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", False),
            ("HKCU\\Run", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", False),
            ("HKLM\\RunOnce", "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", True),
            ("HKCU\\RunOnce", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", True),
            ("HKLM\\Run (32-bit programs)", "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", True),
            ("HKLM\\RunOnce (32-bit programs)", "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", True),
            ("HKLM\\Policies Run", "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", True),
            ("HKCU\\Policies Run", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", True),
        ]
        for label, hive, key, optional in run_keys:
            entries = self._query_registry_run(hive, key)
            if entries is None:
                if optional:
                    entries = {}
                else:
                    not_checked.append(label)
                    continue
            autoruns[label] = entries
        for label, which in (
            ("Startup (Current User)", "APPDATA"),
            ("Startup (All Users)", "PROGRAMDATA"),
        ):
            entries = self._get_startup_folder_entries(which)
            if entries is None:
                not_checked.append(label)
            else:
                autoruns[label] = entries

        required = {"HKLM\\Run", "HKCU\\Run", "Startup (Current User)", "Startup (All Users)"}
        if required.issubset(set(not_checked)):
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "The startup locations could not be read, so nothing was "
                    "checked. That is not the same as a clean result."
                ),
            )

        # Flatten and analyze all entries
        all_entries = {}
        for location, entries in autoruns.items():
            if entries:
                all_entries.update({f"{location}: {k}": v for k, v in entries.items()})

        total_count = len(all_entries)

        # Check for suspicious entries
        for location_entry, command in all_entries.items():
            location, entry_name = location_entry.rsplit(": ", 1)

            # Check for temp directory execution (CRITICAL)
            if self._is_temp_path(command):
                findings.append(
                    Finding(
                        title=f"Program '{entry_name}' starts from a temporary folder",
                        description=(
                            f"A program named '{entry_name}' ({location}) is set to run automatically, "
                            "but it is stored in a temporary folder. Legitimate software "
                            "is usually installed in specific folders, not temporary "
                            "ones. This is a common sign of malicious software trying "
                            f"to hide. Command: {command}\n\n"
                            "What to do: Don't delete the file yet. Turn the program off in "
                            "Task Manager (Ctrl+Shift+Esc) > Startup apps, then run a "
                            "Microsoft Defender Offline scan (Windows Security > Virus & "
                            "threat protection > Scan options)."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.win_autoruns_audit.temp_path_execution",
                        data={
                            "entry_name": entry_name,
                            "location": location,
                            "command": command,
                        },
                    )
                )

            # Check for obfuscated commands (WARNING)
            elif self._is_obfuscated_command(command):
                findings.append(
                    Finding(
                        title=f"Program '{entry_name}' uses a hidden command",
                        description=(
                            f"A program named '{entry_name}' ({location}) is set to start automatically, "
                            "but its command is encoded in a way that hides what it actually "
                            "does. Normal programs usually have clear, readable commands. "
                            "This can sometimes be a sign of malicious software, though "
                            f"some legitimate tools do this. Command: {command}\n\n"
                            "What to do: Check if you recognize this program. If you "
                            "don't, look it up online or ask a trusted tech-savvy friend "
                            "to review it before disabling it."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_autoruns_audit.obfuscated_command",
                        data={
                            "entry_name": entry_name,
                            "location": location,
                            "command": command,
                        },
                    )
                )

        # Check for excessive autorun entries (WARNING)
        if total_count > 20:
            findings.append(
                Finding(
                    title=f"Many programs are set to start automatically ({total_count})",
                    description=(
                        f"Your computer has {total_count} programs set to start when you "
                        "log in. Most computers have fewer than 20. This usually means "
                        "you have a lot of extra software installed, which can slow down "
                        "your computer.\n\n"
                        "What to do: Open Task Manager (press Ctrl+Shift+Esc), click "
                        "Startup apps, and look for programs you don't recognize "
                        "or don't need. You can right-click them to 'Disable' them."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_autoruns_audit.excessive_entries",
                    data={"total_autorun_count": total_count},
                )
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Some startup locations couldn't be checked",
                    description=(
                        "These locations could not be read, so they were not checked: "
                        + ", ".join(not_checked) + ". That is not the same as them being clean."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_autoruns_audit.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        # Always list all entries (INFO)
        if all_entries:
            entry_list = "\n".join(
                [f"  {location}: {entry_name} -> {command}" for location, entry_name, command in
                 [(loc.rsplit(": ", 1)[0], loc.rsplit(": ", 1)[1], cmd) for loc, cmd in all_entries.items()]]
            )
            findings.append(
                Finding(
                    title=f"Startup programs: {total_count} found",
                    description=(
                        f"Found {total_count} autorun entries across all locations:\n{entry_list}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_autoruns_audit.inventory",
                    data={
                        "total_count": total_count,
                        "entries_by_location": autoruns,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if finding.severity == Severity.CRITICAL:
                entry_name = finding.data.get("entry_name", "")
                location = finding.data.get("location", "")
                actions.append(
                    Action(
                        title=f"Remove suspicious autorun entry: {entry_name}",
                        description=(
                            f"To remove the malicious autorun entry '{entry_name}' from {location}:\n"
                            f"1. Press Win+R, type 'regedit' and hit Enter\n"
                            f"2. Navigate to the registry location for this entry\n"
                            f"3. Delete the entry '{entry_name}'\n"
                            f"Alternatively, use 'msconfig' (Win+R -> msconfig) to disable startup programs."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual intervention required (informational fix)",
                    )
                )
            elif finding.code == "security.win_autoruns_audit.obfuscated_command":
                entry_name = finding.data.get("entry_name", "")
                location = finding.data.get("location", "")
                actions.append(
                    Action(
                        title=f"Review obfuscated autorun entry: {entry_name}",
                        description=(
                            f"Autorun entry '{entry_name}' at {location} uses obfuscated commands. "
                            f"Verify this entry is legitimate:\n"
                            f"1. Search for the entry name online or in your installed software\n"
                            f"2. Use 'msconfig' (Win+R -> msconfig) to disable it and test if the system still works\n"
                            f"3. If legitimate, re-enable it. If not, remove it via regedit."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual review required (informational fix)",
                    )
                )
        return FixResult(module_name=self.name, actions=actions)

    def _query_registry_run(self, hive: str, path: str) -> dict[str, str] | None:
        """Query a registry location for autorun entries using reg query.

        Returns {entry_name: command}, or None if the key couldn't be read
        (reg exits 1 both for a missing key and for access denied).
        """
        try:
            result = subprocess.run(
                ["reg", "query", f"{hive}\\{path}"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        return self._parse_reg_query_output(result.stdout)

    def _parse_reg_query_output(self, output: str) -> dict[str, str]:
        """Parse the output of 'reg query' command.

        Example output (values are REG_SZ or, very often, REG_EXPAND_SZ):
            HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run
                OneDrive    REG_SZ    "C:\\Users\\User\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe" /background
                Teams    REG_EXPAND_SZ    %LOCALAPPDATA%\\Microsoft\\Teams\\Update.exe --processStart
        """
        entries = {}
        for line in output.splitlines():
            line = line.strip()
            if not line or line.startswith("HKEY_"):
                continue
            m = re.match(r"^(.+?)\s+(REG_[A-Z_]+)\s*(.*)$", line)
            if not m:
                continue
            name, reg_type, value = m.group(1).strip(), m.group(2), m.group(3).strip()
            # Only string values hold commands; numbers and binary blobs do not.
            if reg_type not in ("REG_SZ", "REG_EXPAND_SZ", "REG_MULTI_SZ"):
                continue
            if name and value:
                entries[name] = value
        return entries

    def _get_startup_folder_entries(self, folder_type: str) -> dict[str, str] | None:
        """Get entries from Windows Startup folder using PowerShell.

        folder_type: "APPDATA" for current user or "PROGRAMDATA" for all users.
        Returns None if the folder couldn't be listed.
        """
        base = "$env:APPDATA" if folder_type == "APPDATA" else "$env:PROGRAMDATA"
        ps_cmd = (
            f'Get-ChildItem "{base}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" '
            '-ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name'
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        entries = {}
        for line in result.stdout.splitlines():
            line = line.strip()
            if line:
                entries[line] = f"Startup folder: {line}"
        return entries

    def _is_temp_path(self, command: str) -> bool:
        """Check if command path is in a temp or downloads directory.

        Run values are often REG_EXPAND_SZ, so %TEMP% and friends appear
        unexpanded and are matched as written.
        """
        temp_patterns = [
            r"\\Temp\\",
            r"\\Temp$",
            r"%TEMP%",
            r"%TMP%",
            r"%LOCALAPPDATA%\\Temp",
            r"AppData\\Local\\Temp",
            r"\\Downloads\\",
            r"%USERPROFILE%\\Downloads",
        ]
        for pattern in temp_patterns:
            if re.search(pattern, command, re.IGNORECASE):
                return True
        return False

    def _is_obfuscated_command(self, command: str) -> bool:
        """Check if command uses obfuscation techniques."""
        # PowerShell encoded command, only when PowerShell is what is being run
        # (a bare "-e " is an ordinary argument for plenty of programs).
        if re.search(r"\b(?:powershell|pwsh)(?:\.exe)?\b", command, re.IGNORECASE) and re.search(
            r"\s-(?:e|ec|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+\S{8,}",
            command,
            re.IGNORECASE,
        ):
            return True
        obfuscation_patterns = [
            r"IEX\(",  # PowerShell IEX (Invoke-Expression)
            r"Invoke-Expression",
            r"\|.*iex",  # Pipe to IEX
            r"cmd.*\/c.*\|",  # cmd with pipe (often used to hide commands)
            r"powershell.*-decode",
            r"certutil.*-decode",
            r"base64",
        ]
        for pattern in obfuscation_patterns:
            if re.search(pattern, command, re.IGNORECASE):
                return True
        return False
