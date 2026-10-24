import subprocess
import re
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

# Known malware process names
KNOWN_MALWARE = {
    "xmrig",
    "coinhive",
    "cryptonight",
    "minergate",
    "emotet",
    "trickbot",
    "cobalt_strike",
    "mimikatz",
    "lazagne",
    "meterpreter",
}

# Windows processes that never have a file path (or whose path is hidden from tools
# without special rights). A missing path on these is normal.
PATHLESS_SYSTEM_PROCESSES = {
    "idle", "system", "system idle process", "registry", "memory compression",
    "memcompression", "secure system", "vmmem", "vmmemwsl", "interrupts",
}

# Core Windows processes whose path can only be read when running as administrator
PROTECTED_WHEN_NOT_ELEVATED = {
    "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso", "svchost",
    "fontdrvhost", "dwm", "sihost", "spoolsv", "msmpeng", "nissrv", "securityhealthservice",
    "sgrmbroker", "wudfhost", "audiodg", "taskhostw", "ctfmon", "conhost",
}

# Suspicious path patterns
SUSPICIOUS_PATH_PATTERNS = [
    r"C:\\Users\\[^\\]+\\AppData\\Local\\Temp",
    r"C:\\Windows\\Temp",
]


class Module(ModuleBase):
    name = "win_suspicious_processes"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.win_suspicious_processes.known_malware",
        "security.win_suspicious_processes.mining_software",
        "security.win_suspicious_processes.suspicious_path",
        "security.win_suspicious_processes.no_file_path",
        "security.win_suspicious_processes.encoded_powershell",
        "security.win_suspicious_processes.summary",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get list of running processes
        listing = self._get_processes()
        if listing is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows did not return the list of running programs, so they "
                    "were not checked."
                ),
            )
        processes = listing["processes"]
        elevated = listing["elevated"]
        unreadable_path_count = 0

        # Check for known malware processes
        for proc in processes:
            proc_name_lower = proc.get("Name", "").lower()

            # Check for known malware
            if any(malware in proc_name_lower for malware in KNOWN_MALWARE):
                findings.append(
                    Finding(
                        title=f"A program named {proc['Name']} looks like known malware",
                        description=(
                            f"We found a program running on your computer called {proc['Name']} "
                            f"(ID {proc['Id']}). Its name matches a list of known harmful "
                            "software. This is a serious sign that your computer may "
                            "be compromised.\n\n"
                            "What to do: Run a full scan with your antivirus software "
                            "immediately. If you do not have one, download a reputable "
                            "free tool like Malwarebytes. Do not use the computer for "
                            "banking or email until the scan is complete."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.win_suspicious_processes.known_malware",
                        data={
                            "pid": proc["Id"],
                            "name": proc["Name"],
                            "path": proc.get("Path", ""),
                            "type": "known_malware",
                        },
                    )
                )
                continue

            # Check for special case: nicehash only flagged if unexpected
            if "nicehash" in proc_name_lower:
                findings.append(
                    Finding(
                        title=f"A program named {proc['Name']} is mining cryptocurrency",
                        description=(
                            f"We found a program called {proc['Name']} (ID {proc['Id']}) "
                            "that is using your computer's power to mine cryptocurrency. "
                            "This is often done without permission to steal processing "
                            "power.\n\n"
                            "What to do: If you did not install this software, end the "
                            "task in Task Manager (right-click the taskbar, select Task "
                            "Manager, find the process, and click 'End Task'). Then run "
                            "a full antivirus scan to remove the source."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_suspicious_processes.mining_software",
                        data={
                            "pid": proc["Id"],
                            "name": proc["Name"],
                            "path": proc.get("Path", ""),
                            "type": "mining_software",
                        },
                    )
                )
                continue

            # Check for suspicious paths
            proc_path = proc.get("Path", "")
            if proc_path and self._matches_suspicious_path(proc_path):
                findings.append(
                    Finding(
                        title=(
                            f"A program named {proc['Name']} is running from a temporary folder"
                        ),
                        description=(
                            f"The program {proc['Name']} (ID {proc['Id']}) is running "
                            f"from a temporary folder: {proc_path}. Legitimate apps usually "
                            "install in standard locations like 'Program Files'. Running "
                            "from a temporary folder is a common trick used by malware "
                            "to hide itself.\n\n"
                            "What to do: Check if you recognize this program. If not, "
                            "end the task in Task Manager and run a full antivirus scan. "
                            "Do not delete the file manually; let the antivirus handle "
                            "removal to ensure all related files are cleaned."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_suspicious_processes.suspicious_path",
                        data={
                            "pid": proc["Id"],
                            "name": proc["Name"],
                            "path": proc_path,
                            "type": "suspicious_path",
                        },
                    )
                )
                continue

            # Check for processes with no file path (possible in-memory injection)
            pname = proc.get("Name", "")
            base = pname.lower().removesuffix(".exe")
            if not proc_path and base not in PATHLESS_SYSTEM_PROCESSES:
                if base in PROTECTED_WHEN_NOT_ELEVATED and elevated is not True:
                    unreadable_path_count += 1
                    continue
                if elevated is not True:
                    # Without administrator rights Windows hides other users' and
                    # protected programs' paths; that is not evidence of anything.
                    unreadable_path_count += 1
                    continue
                findings.append(
                    Finding(
                        title=f"A program named {proc['Name']} has no file location",
                        description=(
                            f"The program {proc['Name']} (ID {proc['Id']}) is running, "
                            "but Windows does not report a file for it even to an "
                            "administrator. That is unusual: it can happen with certain "
                            "system components, but it is also a technique used by malware "
                            "to hide its presence, so it's worth a closer look.\n\n"
                            "What to do: Run a full scan with your antivirus software. "
                            "If the scan is clean and you do not recognize the program "
                            "name, you can safely ignore it, but keep an eye on your "
                            "computer's performance."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_suspicious_processes.no_file_path",
                        data={
                            "pid": proc["Id"],
                            "name": proc["Name"],
                            "type": "no_file_path",
                        },
                    )
                )
                continue

        # Check for encoded PowerShell commands
        ps_findings = self._check_powershell_commands()
        findings.extend(ps_findings)

        if unreadable_path_count:
            findings.append(
                Finding(
                    title="Some program locations couldn't be read",
                    description=(
                        f"Windows would not tell this check where {unreadable_path_count} running "
                        "program(s) are stored, because the check was not run as an "
                        "administrator. Those programs were not checked for odd locations."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_suspicious_processes.summary",
                    data={"type": "paths_unreadable", "count": unreadable_path_count},
                )
            )

        # Add informational summary if any suspicious processes found
        if [f for f in findings if f.severity != Severity.INFO]:
            summary_count = len([f for f in findings if f.severity != Severity.INFO])
            findings.insert(
                0,
                Finding(
                    title=f"Processes that need a look: {summary_count}",
                    description=(
                        f"Found {summary_count} suspicious process(es) during scan. "
                        "Review findings and investigate or remove suspicious processes."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_suspicious_processes.summary",
                    data={"count": summary_count, "type": "summary"},
                ),
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            # Skip summary findings
            if finding.data.get("type") in ("summary", "paths_unreadable"):
                continue

            proc_name = finding.data.get("name", "Unknown")
            proc_id = finding.data.get("pid", "Unknown")

            severity_map = {
                Severity.CRITICAL: RiskLevel.MODERATE,
                Severity.WARNING: RiskLevel.MODERATE,
            }
            risk = severity_map.get(finding.severity, RiskLevel.SAFE)

            actions.append(
                Action(
                    title=f"Investigate and remove suspicious process: {proc_name}",
                    description=(
                        f"Process {proc_name} (PID {proc_id}) requires investigation. "
                        "Use Windows Task Manager to end the process, then run a full "
                        "antivirus scan. Do not force kill processes without understanding "
                        "their function, as this may cause system instability."
                    ),
                    risk_level=risk,
                    success=True,
                    data={"pid": proc_id, "name": proc_name},
                )
            )

        return FixResult(module_name=self.name, actions=actions)

    def _get_processes(self) -> dict | None:
        """Running programs plus whether the check runs as administrator; None on failure.

        Without administrator rights Get-Process cannot read the path of protected
        and other users' processes, so the elevation state travels with the list.
        """
        import json

        script = (
            "$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"
            ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); "
            "ConvertTo-Json -Compress -Depth 3 -InputObject ([pscustomobject]@{ elevated = $admin; "
            "processes = @(Get-Process | ForEach-Object { [pscustomobject]@{ Name = $_.Name; "
            "Id = $_.Id; Path = $_.Path } }) })"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", script],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict) and "processes" in data:
            procs = data["processes"]
            elevated = data.get("elevated")
        else:  # a bare list or object: elevation unknown
            procs = data
            elevated = None
        if isinstance(procs, dict):
            procs = [procs]
        if not isinstance(procs, list):
            return None
        procs = [p for p in procs if isinstance(p, dict) and p.get("Name") is not None]
        return {"processes": procs, "elevated": elevated if isinstance(elevated, bool) else None}

    def _matches_suspicious_path(self, path: str) -> bool:
        """Check if path matches suspicious patterns."""
        path_lower = path.lower()
        for pattern in SUSPICIOUS_PATH_PATTERNS:
            if re.search(pattern, path_lower, re.IGNORECASE):
                return True
        return False

    def _check_powershell_commands(self) -> list[Finding]:
        """Check for other PowerShell processes running encoded commands."""
        findings = []
        try:
            cmd = [
                "powershell",
                "-NoProfile",
                "-Command",
                "ConvertTo-Json -InputObject @(Get-Process powershell, pwsh -ErrorAction SilentlyContinue | "
                "Where-Object { $_.Id -ne $PID } | ForEach-Object { $procId = $_.Id; "
                "(Get-CimInstance Win32_Process -Filter \"ProcessId=$procId\").CommandLine })",
            ]
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL
            )
            if result.returncode == 0 and result.stdout:
                import json

                try:
                    command_lines = json.loads(result.stdout)
                    if not isinstance(command_lines, list):
                        command_lines = [command_lines]

                    for cmd_line in command_lines:
                        if cmd_line and self._is_encoded_command(cmd_line):
                            findings.append(
                                Finding(
                                    title="PowerShell is running a hidden command",
                                    description=(
                                        "We found a PowerShell process running a command "
                                        "that is encoded (hidden in a scrambled format). "
                                        "Some management and installer software does this "
                                        "legitimately, but it is also a common technique used by "
                                        "malware to hide what it is doing.\n\n"
                                        "What to do: Run a full scan with your antivirus "
                                        "software. If you do not use PowerShell regularly, "
                                        "this may be a sign of an infection that needs "
                                        "to be cleaned."
                                    ),
                                    severity=Severity.WARNING,
                                    category=self.category,
                                    code="security.win_suspicious_processes.encoded_powershell",
                                    data={
                                        "command": cmd_line[:100],
                                        "type": "encoded_powershell",
                                    },
                                )
                            )
                except json.JSONDecodeError:
                    pass
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass

        return findings

    def _is_encoded_command(self, cmd_line: str) -> bool:
        """True if a PowerShell command line passes an encoded (base64) command.

        A bare "-e" argument elsewhere on a command line does not count: the flag
        must be followed by a long base64-looking blob.
        """
        return bool(
            re.search(
                r"\s-(?:e|ec|enc|enco|encod|encode|encoded|encodedc|encodedcom|encodedcomm|"
                r"encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{16,}",
                cmd_line,
                re.IGNORECASE,
            )
        )
