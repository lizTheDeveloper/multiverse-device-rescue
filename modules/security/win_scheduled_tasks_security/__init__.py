import json
import re
import subprocess
from datetime import datetime, timedelta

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
    name = "win_scheduled_tasks_security"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.win_scheduled_tasks_security.encoded_powershell",
        "security.win_scheduled_tasks_security.temp_path_system",
        "security.win_scheduled_tasks_security.temp_path_user",
        "security.win_scheduled_tasks_security.non_microsoft_system",
        "security.win_scheduled_tasks_security.frequent_schedule",
        "security.win_scheduled_tasks_security.recent_boot_logon",
        "security.win_scheduled_tasks_security.hidden_attributes",
        "security.win_scheduled_tasks_security.inventory",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        tasks = self._get_scheduled_tasks()

        if tasks is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows would not list the scheduled tasks, so they were not "
                    "checked. That is not the same as a clean result."
                ),
            )

        total_count = len(tasks)
        recent_tasks = []
        suspicious_tasks = []

        # Analyze each task
        for task in tasks:
            task_name = task.get("TaskName", "") or "(unnamed task)"
            task_path = task.get("TaskPath", "")
            command = task.get("Task To Run", "").strip('"')
            run_as_user = task.get("RunAsUser", "").strip('"')
            created_date_str = task.get("Created", "").strip('"')
            schedule = task.get("ScheduleType", "").strip('"')
            attributes = task.get("Attributes", "").strip('"')

            # A disabled task does not run, so it is not a present risk.
            if task.get("Status", "").lower() == "disabled":
                continue

            # Skip Microsoft-owned tasks and well-known updaters, unless they run
            # something from a temp/download folder or use an encoded command.
            # Only a task whose program is a Windows/Program Files binary is skipped;
            # a task registered under \\Microsoft\\ that runs something else is examined.
            if self._is_microsoft_task(task_name, task_path, run_as_user, command) and \
                    self._is_installed_program_path(command) and not (
                self._is_temp_path(command) or self._has_encoded_powershell(command)
            ):
                continue
            if self._is_known_vendor_task(task_name, command):
                continue

            # Check for encoded PowerShell (CRITICAL)
            if self._has_encoded_powershell(command):
                suspicious_tasks.append(task)
                findings.append(
                    Finding(
                        title=f"A scheduled task runs a scrambled (encoded) command: {task_name}",
                        description=(
                            f"A task named '{task_name}' is set to run a command that "
                            "is scrambled (encoded) so it is hard to read. Legitimate "
                            "software rarely does this. It is a common way for unwanted "
                            "software to hide what it is doing. The command starts with: "
                            f"{command[:100]}...\n\n"
                            "What to do: Open Task Scheduler (search for it in the Start "
                            "menu), find this task, right-click it and choose Disable. If you are unsure, "
                            "take a screenshot and ask a trusted tech-savvy friend or "
                            "a professional to review it."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.win_scheduled_tasks_security.encoded_powershell",
                        data={
                            "task_name": task_name,
                            "task_path": task_path,
                            "command": command,
                            "run_as_user": run_as_user,
                        },
                    )
                )

            # Check for temp directory execution as SYSTEM (CRITICAL)
            elif self._is_temp_path(command) and self._runs_as_system(run_as_user):
                suspicious_tasks.append(task)
                findings.append(
                    Finding(
                        title=f"A task runs a file from a temp folder as SYSTEM: {task_name}",
                        description=(
                            f"The task '{task_name}' is running a file from a temporary "
                            "folder using the highest level of computer access (SYSTEM). "
                            "Normal programs usually install in specific folders and "
                            "do not run from temporary locations with maximum power. "
                            f"This is a strong sign of unwanted software. Command: {command}\n\n"
                            "What to do: Open Task Scheduler, find this task, right-click it "
                            "and choose Disable. Then run a Microsoft Defender Offline scan "
                            "(Windows Security > Virus & threat protection > Scan options)."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.win_scheduled_tasks_security.temp_path_system",
                        data={
                            "task_name": task_name,
                            "task_path": task_path,
                            "command": command,
                        },
                    )
                )

            # Check for non-Microsoft SYSTEM tasks (WARNING)
            # Any other account running a program from Temp/Downloads/AppData/Public
            elif self._is_temp_path(command):
                suspicious_tasks.append(task)
                findings.append(
                    Finding(
                        title=f"A task runs a file from a temp or download folder: {task_name}",
                        description=(
                            f"The task '{task_name}' runs a file from a temporary, "
                            "download or user-profile folder. Installed programs normally "
                            "live in Program Files, so this is a pattern often used by "
                            f"unwanted software to keep running. Command: {command[:200]}\n\n"
                            "What to do: Open Task Scheduler, find this task, and check "
                            "whether you recognize the program. If you do not, right-click "
                            "it and choose Disable."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_scheduled_tasks_security.temp_path_user",
                        data={
                            "task_name": task_name,
                            "task_path": task_path,
                            "command": command,
                            "run_as_user": run_as_user,
                        },
                    )
                )

            elif self._runs_as_system(run_as_user) and not self._is_installed_program_path(command):
                suspicious_tasks.append(task)
                findings.append(
                    Finding(
                        title=f"A non-Microsoft task runs with full SYSTEM access: {task_name}",
                        description=(
                            f"The task '{task_name}' is running with the highest level "
                            "of computer access (SYSTEM), and the program it runs is not in "
                            "Program Files or Windows. While some software does this, it is "
                            "unusual and can be a sign of unwanted software trying to gain control. "
                            f"Command: {command[:100]}...\n\n"
                            "What to do: Open Task Scheduler, find this task, and check "
                            "if you recognize the software. If you do not, right-click it "
                            "and choose Disable."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_scheduled_tasks_security.non_microsoft_system",
                        data={
                            "task_name": task_name,
                            "task_path": task_path,
                            "command": command,
                        },
                    )
                )

            # Check for very frequent schedules (WARNING)
            if self._is_frequent_schedule(schedule):
                suspicious_tasks.append(task)
                findings.append(
                    Finding(
                        title=f"A task runs very frequently: {task_name}",
                        description=(
                            f"The task '{task_name}' is set to run every 1-5 minutes. "
                            "Most normal apps do not need to run this often. Unwanted "
                            "software sometimes uses frequent, quiet runs to check in "
                            f"with a remote server. Current schedule: {schedule}\n\n"
                            "What to do: Open Task Scheduler, locate this task, and check "
                            "if you recognize the software. If you do not, right-click it "
                            "and choose Disable."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_scheduled_tasks_security.frequent_schedule",
                        data={
                            "task_name": task_name,
                            "task_path": task_path,
                            "schedule": schedule,
                        },
                    )
                )

            # Check for recent tasks with boot/logon trigger
            if self._is_recent_task(created_date_str) and self._is_boot_logon_trigger(schedule):
                recent_tasks.append(task)
                findings.append(
                    Finding(
                        title=f"A recently added task starts automatically: {task_name}",
                        description=(
                            f"The task '{task_name}' was created recently (on {created_date_str}) "
                            "and is set to run every time your computer starts or you "
                            "log in. New tasks that start automatically can be a sign "
                            "of unwanted software trying to stay on your computer. Schedule: "
                            f"{schedule}\n\n"
                            "What to do: Open Task Scheduler, find this task, and check "
                            "if you installed the software recently. If you do not recognize "
                            "it, right-click the task and choose Disable."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.win_scheduled_tasks_security.recent_boot_logon",
                        data={
                            "task_name": task_name,
                            "task_path": task_path,
                            "created_date": created_date_str,
                            "schedule": schedule,
                        },
                    )
                )

            # Check for hidden attributes (INFO)
            if self._is_hidden_task(attributes):
                findings.append(
                    Finding(
                        title=f"Hidden scheduled task: {task_name}",
                        description=(
                            f"Scheduled task '{task_name}' has hidden attributes. "
                            f"Hidden tasks are often used to conceal malware. "
                            f"Attributes: {attributes}"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.win_scheduled_tasks_security.hidden_attributes",
                        data={
                            "task_name": task_name,
                            "task_path": task_path,
                            "attributes": attributes,
                        },
                    )
                )

        # Summary findings
        findings.append(
            Finding(
                title=f"Your scheduled tasks ({total_count} total)",
                description=(
                    f"Found {total_count} total scheduled tasks. "
                    f"Identified {len(suspicious_tasks)} potentially suspicious tasks. "
                    f"Review the tasks listed above for any unfamiliar or suspicious entries."
                ),
                severity=Severity.INFO,
                category=self.category,
                code="security.win_scheduled_tasks_security.inventory",
                data={
                    "total_count": total_count,
                    "suspicious_count": len(suspicious_tasks),
                    "recent_additions": len(recent_tasks),
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if finding.severity == Severity.CRITICAL:
                task_name = finding.data.get("task_name", "")
                actions.append(
                    Action(
                        title=f"Remove malicious scheduled task: {task_name}",
                        description=(
                            f"To remove the malicious scheduled task '{task_name}':\n"
                            "1. Open Task Scheduler (type Task Scheduler in the Start menu)\n"
                            "2. Open Task Scheduler Library and find the task by name\n"
                            "3. Right-click it and choose Disable (or Delete)\n"
                            f"WARNING: Only delete tasks you are certain are malicious. "
                            f"Deleting legitimate system tasks can break Windows functionality."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual intervention required (informational fix)",
                    )
                )
            elif finding.severity == Severity.WARNING:
                task_name = finding.data.get("task_name", "")
                actions.append(
                    Action(
                        title=f"Review scheduled task: {task_name}",
                        description=(
                            f"Scheduled task '{task_name}' has suspicious characteristics. "
                            f"Review it carefully:\n"
                            f"1. Open Task Scheduler (Win+R -> taskschd.msc)\n"
                            f"2. Find the task '{task_name}'\n"
                            f"3. Check its properties, including:\n"
                            f"   - Command/action being executed\n"
                            f"   - User it runs as\n"
                            f"   - Schedule/triggers\n"
                            f"   - Last run time\n"
                            f"4. Search online for the task name to verify legitimacy\n"
                            f"5. If suspicious, delete it using Task Scheduler or schtasks /delete command"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                        error="Manual review required (informational fix)",
                    )
                )
        return FixResult(module_name=self.name, actions=actions)

    # Language-independent: Get-ScheduledTask returns the same property names on
    # every Windows language, unlike `schtasks /fo CSV`, whose column titles are
    # translated and which has no creation date or hidden flag.
    _PS_LIST_TASKS = (
        "$t = @(Get-ScheduledTask | ForEach-Object { "
        "$trg = @($_.Triggers | ForEach-Object { [pscustomobject]@{ "
        "Type = $_.CimClass.CimClassName; Interval = [string]$_.Repetition.Interval } }); "
        "$act = @($_.Actions | ForEach-Object { "
        "(([string]$_.Execute) + ' ' + ([string]$_.Arguments)).Trim() }); "
        "[pscustomobject]@{ TaskName = $_.TaskName; TaskPath = $_.TaskPath; "
        "State = [string]$_.State; RunAs = [string]$_.Principal.UserId; "
        "Created = [string]$_.Date; Hidden = [bool]$_.Settings.Hidden; "
        "Actions = $act; Triggers = $trg } }); "
        "ConvertTo-Json -InputObject $t -Depth 4 -Compress"
    )

    def _get_scheduled_tasks(self) -> list[dict[str, str]] | None:
        """List scheduled tasks, or None if Windows would not list them."""
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", self._PS_LIST_TASKS],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        return self._parse_tasks_json(result.stdout)

    @staticmethod
    def _interval_minutes(iso: str) -> int | None:
        """Minutes in an ISO 8601 duration such as PT5M, PT1H or P0DT0H5M."""
        m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?", (iso or "").strip())
        if not m or not any(m.groups()):
            return None
        d, h, mi, sec = (int(g) if g else 0 for g in m.groups())
        return d * 1440 + h * 60 + mi + (1 if sec and not (d or h or mi) else 0)

    def _parse_tasks_json(self, output: str) -> list[dict[str, str]] | None:
        """Turn Get-ScheduledTask JSON into task dicts; None if unparseable."""
        try:
            data = json.loads(output)
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return None
        tasks = []
        for row in data:
            if not isinstance(row, dict):
                continue
            actions = row.get("Actions") or []
            if isinstance(actions, str):
                actions = [actions]
            triggers = row.get("Triggers") or []
            if isinstance(triggers, dict):
                triggers = [triggers]
            parts = []
            for trg in triggers:
                kind = str(trg.get("Type", ""))
                if "Logon" in kind:
                    parts.append("At logon")
                elif "Boot" in kind:
                    parts.append("At startup")
                minutes = self._interval_minutes(str(trg.get("Interval", "")))
                if minutes:
                    parts.append(f"Repeat every {minutes} min")
            tasks.append(
                {
                    "TaskName": row.get("TaskName", ""),
                    "TaskPath": row.get("TaskPath", ""),
                    "Task To Run": " | ".join(a for a in actions if a),
                    "RunAsUser": row.get("RunAs", "") or "",
                    "Created": row.get("Created", "") or "",
                    "Status": row.get("State", "") or "",
                    "ScheduleType": ", ".join(parts),
                    "Attributes": "Hidden" if row.get("Hidden") else "",
                }
            )
        return tasks

    @staticmethod
    def _runs_as_system(run_as_user: str) -> bool:
        return run_as_user.strip().upper() in ("SYSTEM", "NT AUTHORITY\\SYSTEM", "S-1-5-18")

    def _is_installed_program_path(self, command: str) -> bool:
        """True if the program lives in Program Files or Windows (where an installer puts it)."""
        c = command.strip().strip('"').lower().replace("/", "\\")
        return c.startswith((
            "c:\\program files\\", "c:\\program files (x86)\\", "c:\\windows\\",
            "%windir%\\", "%systemroot%\\", "%programfiles%\\", "%programfiles(x86)%\\",
            "cmd.exe", "powershell.exe", "wscript.exe", "rundll32.exe", "schtasks.exe",
        )) and not self._has_encoded_powershell(command)

    @staticmethod
    def _is_known_vendor_task(task_name: str, command: str) -> bool:
        """A few mainstream per-user updaters run from AppData by design.

        Both the task name and the program location must match, so a task that
        merely borrows the name is still examined.
        """
        n = task_name.lower()
        c = command.lower()
        pairs = (
            ("googleupdate", "\\google\\update\\"),
            ("microsoftedgeupdate", "\\microsoft\\edgeupdate\\"),
            ("onedrive", "\\microsoft\\onedrive\\"),
            ("dropbox", "\\dropbox\\update\\"),
        )
        return any(n.startswith(name) and path in c for name, path in pairs)

    def _is_microsoft_task(self, task_name: str, task_path: str, run_as_user: str, command: str) -> bool:
        """True for tasks in Windows' own \\Microsoft\\ task folder.

        A task merely *named* "Windows..." or "Defender..." is not Microsoft's.
        """
        return task_path.lower().startswith("\\microsoft\\")

    def _has_encoded_powershell(self, command: str) -> bool:
        """Check if command uses encoded PowerShell."""
        patterns = [
            # PowerShell accepts -e, -ec, -enc ... -EncodedCommand followed by base64
            r"-e(?:c|nc\w*)?\s+[A-Za-z0-9+/=]{16,}",
        ]
        if "powershell" not in command.lower() and "pwsh" not in command.lower():
            return False
        for pattern in patterns:
            if re.search(pattern, command, re.IGNORECASE):
                return True
        return False

    def _is_temp_path(self, command: str) -> bool:
        """Check if command executes from temp directory."""
        temp_patterns = [
            r"\\Temp\\",
            r"\\TEMP\\",
            r"\\temp\\",
            r"AppData\\Local\\Temp",
            r"AppData\\Local\\temp",
            r"\\AppData\\Roaming\\",
            r"\\Users\\Public\\",
            r"\\Downloads\\",
            r"\\downloads\\",
            r"ProgramData\\Temp",
        ]
        for pattern in temp_patterns:
            if re.search(pattern, command, re.IGNORECASE):
                return True
        return False

    def _is_frequent_schedule(self, schedule: str) -> bool:
        """Check if schedule indicates very frequent execution (beaconing pattern)."""
        if not schedule:
            return False

        # Look for patterns indicating 1-5 minute intervals
        freq_patterns = [
            r"every\s+[1-5]\s+min",
            r"repeat\s+every\s+[1-5]\s+min",
            r"\*/1\s+",  # Every 1 minute (escaped asterisk)
            r"\*/2\s+",  # Every 2 minutes
            r"\*/3\s+",  # Every 3 minutes
            r"\*/4\s+",  # Every 4 minutes
            r"\*/5\s+",  # Every 5 minutes
        ]

        for pattern in freq_patterns:
            if re.search(pattern, schedule, re.IGNORECASE):
                return True
        return False

    def _is_boot_logon_trigger(self, schedule: str) -> bool:
        """Check if task triggers on boot or logon."""
        if not schedule:
            return False

        boot_logon_patterns = [
            r"at logon",
            r"at startup",
            r"at boot",
            r"on startup",
            r"on logon",
            r"system startup",
            r"user logon",
        ]

        for pattern in boot_logon_patterns:
            if re.search(pattern, schedule, re.IGNORECASE):
                return True
        return False

    def _is_recent_task(self, created_date_str: str) -> bool:
        """Check if task was created within the last 7 days."""
        if not created_date_str:
            return False

        try:
            # Try common Windows date formats
            formats = [
                "%m/%d/%Y %I:%M:%S %p",
                "%m/%d/%Y %H:%M:%S",
                "%Y-%m-%d %H:%M:%S",
                "%d/%m/%Y %H:%M:%S",
            ]

            created_date = None
            try:
                created_date = datetime.fromisoformat(created_date_str.strip())
                if created_date.tzinfo is not None:
                    created_date = created_date.astimezone().replace(tzinfo=None)
            except ValueError:
                created_date = None
            for fmt in ([] if created_date else formats):
                try:
                    created_date = datetime.strptime(created_date_str.strip(), fmt)
                    break
                except ValueError:
                    continue

            if created_date is None:
                return False

            # Check if created within last 7 days
            seven_days_ago = datetime.now() - timedelta(days=7)
            return created_date >= seven_days_ago
        except (ValueError, TypeError):
            return False

    def _is_hidden_task(self, attributes: str) -> bool:
        """Check if task has hidden attributes."""
        if not attributes:
            return False

        hidden_patterns = [
            r"hidden",
            r"H\b",  # Single letter H flag
        ]

        for pattern in hidden_patterns:
            if re.search(pattern, attributes, re.IGNORECASE):
                return True
        return False
