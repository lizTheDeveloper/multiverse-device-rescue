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


class Module(ModuleBase):
    name = "win_scheduled_tasks"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.win_scheduled_tasks.non_microsoft_tasks",
        "security.win_scheduled_tasks.suspicious_path",
        "security.win_scheduled_tasks.encoded_command",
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

        # Flag all non-Microsoft tasks as INFO
        if tasks:
            findings.append(
                Finding(
                    title=f"Non-Microsoft scheduled tasks: {len(tasks)}",
                    description=(
                        "The system has non-Microsoft scheduled tasks. "
                        "Review them for unauthorized or suspicious activity."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_scheduled_tasks.non_microsoft_tasks",
                    data={
                        "check": "non_microsoft_tasks",
                        "task_count": len(tasks),
                        "tasks": [t.get("TaskName", "Unknown") for t in tasks],
                    },
                )
            )

        # Check each task for suspicious patterns
        for task in tasks:
            task_name = task.get("TaskName", "Unknown")
            task_path = task.get("TaskPath", "")
            actions = task.get("Actions", [])

            # Check for suspicious execution paths
            if self._is_suspicious_path(actions) and not self._is_known_vendor(task_name, actions):
                findings.append(
                    Finding(
                        title=f"Task '{task_name}' runs from a folder often used by malware",
                        description=(
                            f"We found a scheduled task named '{task_name}' that is set "
                            "to run a program from a temporary, AppData, or Downloads "
                            "folder. Legitimate software usually lives in the main Program "
                            "Files folder. Malware often hides in these other folders "
                            "to keep running after you restart your computer.\n\n"
                            "This does not prove your computer is infected, but it is "
                            "a common sign of unwanted software.\n\n"
                            "What to do: Open Task Scheduler (search for it in the Start "
                            "menu), find the task, and check if you recognize the program "
                            "it runs. If you do not recognize it, right-click the task "
                            "and select 'Disable' to stop it from running. Do not delete "
                            "the file yet; move it to a safe folder so you can investigate "
                            "further."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_scheduled_tasks.suspicious_path",
                        data={
                            "check": "suspicious_path",
                            "task_name": task_name,
                            "task_path": task_path,
                        },
                    )
                )

            # Check for encoded/obfuscated commands
            if self._has_encoded_command(actions):
                findings.append(
                    Finding(
                        title=f"Task '{task_name}' uses a hidden command",
                        description=(
                            f"The scheduled task '{task_name}' contains a command that "
                            "is scrambled (encoded) so it is hard to read. This is often "
                            "done to hide what the task is actually doing. While some "
                            "legitimate tools use this, it is a very common trick used "
                            "by malware to hide its actions.\n\n"
                            "This is a strong signal that this task might be unwanted.\n\n"
                            "What to do: Open Task Scheduler, find the task, and right-click "
                            "it to select 'Disable'. This stops it from running without "
                            "deleting it, which is safer while you figure out what it "
                            "is."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_scheduled_tasks.encoded_command",
                        data={
                            "check": "encoded_command",
                            "task_name": task_name,
                            "task_path": task_path,
                        },
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            task_name = finding.data.get("task_name", "Unknown")

            if check == "non_microsoft_tasks":
                action = Action(
                    title="Review non-Microsoft scheduled tasks",
                    description=(
                        "Review the non-Microsoft scheduled tasks in Task Scheduler "
                        "and disable or remove any that are unauthorized or suspicious. "
                        "Right-click each task and select 'Disable' to prevent execution "
                        "without deletion, or 'Delete' to remove it entirely."
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                    data={"tasks": finding.data.get("tasks", [])},
                )
            elif check == "suspicious_path":
                action = Action(
                    title=f"Review task '{task_name}' execution path",
                    description=(
                        f"The task '{task_name}' executes from a suspicious location. "
                        "Disable this task immediately in Task Scheduler and investigate "
                        "the executable location for signs of malware."
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                    data={"task_name": task_name},
                )
            elif check == "encoded_command":
                action = Action(
                    title=f"Review encoded command in task '{task_name}'",
                    description=(
                        f"The task '{task_name}' contains obfuscated PowerShell commands. "
                        "Review the full command in Task Scheduler Properties by right-clicking "
                        "the task and selecting 'Properties'. Disable or delete this task if "
                        "the command appears suspicious or unauthorized."
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                    data={"task_name": task_name},
                )
            else:
                continue

            actions.append(action)

        return FixResult(module_name=self.name, actions=actions)

    def _get_scheduled_tasks(self) -> list[dict] | None:
        """Non-Microsoft scheduled tasks via PowerShell, or None if not listable.

        ``ConvertTo-Json -AsArray`` only exists in PowerShell 7; Windows
        PowerShell 5.1 (the one on every PC) rejects it, so the list goes in
        with ``-InputObject`` instead, which always gives a JSON array.
        """
        ps_command = (
            "$t = @(Get-ScheduledTask | "
            "Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | "
            "ForEach-Object { [pscustomobject]@{ TaskName = $_.TaskName; "
            "TaskPath = $_.TaskPath; State = [string]$_.State; "
            "Actions = @($_.Actions | ForEach-Object { [pscustomobject]@{ "
            "Execute = [string]$_.Execute; Arguments = [string]$_.Arguments } }) } }); "
            "ConvertTo-Json -InputObject $t -Depth 4 -Compress"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_command],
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

    def _parse_tasks_json(self, output: str) -> list[dict] | None:
        """Parse JSON output from PowerShell; None if it isn't a task list."""
        try:
            tasks = json.loads(output)
        except json.JSONDecodeError:
            return None
        # Handle single task returned as dict vs list
        if isinstance(tasks, dict):
            return [tasks]
        return tasks if isinstance(tasks, list) else None

    def _is_known_vendor(self, task_name: str, actions: list | str) -> bool:
        """Mainstream per-user updaters that run from AppData by design.

        Name and program location must both match, so a borrowed name alone
        does not hide a task.
        """
        n = task_name.lower()
        a = self._stringify_actions(actions).lower()
        pairs = (
            ("googleupdate", "\\google\\update\\"),
            ("microsoftedgeupdate", "\\microsoft\\edgeupdate\\"),
            ("onedrive", "\\microsoft\\onedrive\\"),
            ("dropbox", "\\dropbox\\update\\"),
        )
        return any(n.startswith(name) and path in a for name, path in pairs)

    def _is_suspicious_path(self, actions: list | str) -> bool:
        """Check if task actions contain suspicious execution paths."""
        suspicious_patterns = [
            "\\temp\\",
            "\\appdata\\",
            "\\downloads\\",
            "%temp%",
            "%appdata%",
            "\\users\\",  # User-specific appdata
        ]

        action_str = self._stringify_actions(actions)
        action_lower = action_str.lower()

        for pattern in suspicious_patterns:
            if pattern in action_lower:
                return True
        return False

    def _has_encoded_command(self, actions: list | str) -> bool:
        """Check for encoded/obfuscated PowerShell commands."""
        action_str = self._stringify_actions(actions)

        # Check for base64 encoding patterns
        if "base64" in action_str.lower():
            return True

        # Check for PowerShell -enc or -encodedcommand flags
        if " -enc " in action_str.lower() or " -encodedcommand " in action_str.lower():
            return True
        # PowerShell accepts -e, -ec, -en, -enc ... followed by base64
        if re.search(r"(?:^|\s)-e(?:c|nc\w*)?\s+[A-Za-z0-9+/=]{16,}", action_str, re.IGNORECASE):
            return True

        # Check for Windows API calls via base64 or obfuscated patterns
        if "frombase64" in action_str.lower() or "decodedcommand" in action_str.lower():
            return True

        return False

    def _stringify_actions(self, actions: list | str) -> str:
        """Convert actions to a single string for analysis."""
        if isinstance(actions, str):
            return actions
        if isinstance(actions, list):
            result = []
            for action in actions:
                if isinstance(action, dict):
                    # Extract Execute field from action dict
                    if "Execute" in action:
                        result.append(str(action["Execute"]))
                    # Also check for Arguments
                    if "Arguments" in action:
                        result.append(str(action["Arguments"]))
                else:
                    result.append(str(action))
            return " ".join(result)
        return ""
