import json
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

# Most PCs have 5-15 startup items, so only a long list is worth a note.
INFO_COUNT = 10
WARNING_COUNT = 25


class Module(ModuleBase):
    name = "win_startup"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        items = self._get_startup_items()
        if items is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows would not list the startup programs, so they were not "
                    "counted. That is not the same as having few."
                ),
            )
        findings = []
        if len(items) >= WARNING_COUNT:
            findings.append(self._make_finding(items, Severity.WARNING))
        elif len(items) >= INFO_COUNT:
            findings.append(self._make_finding(items, Severity.INFO))
        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            names = finding.data.get("names", [])
            preview = ", ".join(names[:5])
            if len(names) > 5:
                preview += ", ..."
            actions.append(
                Action(
                    title="Startup items report",
                    description=(
                        f"{finding.data.get('count', len(names))} program(s) "
                        f"launch at sign-in: {preview}. Disable unneeded ones "
                        "via Task Manager > Startup apps."
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    def _make_finding(self, items: list[dict[str, str]], severity: Severity) -> Finding:
        names = [item.get("Name", "") for item in items]
        return Finding(
            title=f"{len(items)} programs start automatically when you sign in",
            description=(
                f"We found {len(items)} programs set to run automatically every time you "
                "sign in to your computer. This is normal, but if there are many, they "
                "can make your computer take longer to start up.\n\n"
                "What to do: Open Task Manager (right-click the taskbar and select Task "
                "Manager), then click the Startup apps tab. Look for programs you don't "
                "need running all the time and select 'Disable'."
            ),
            severity=severity,
            category=self.category,
            data={"names": names, "count": len(items)},
        )

    def _get_startup_items(self) -> list[dict[str, str]] | None:
        """Startup programs from CIM (``wmic`` is gone from current Windows 11).

        None if Windows would not list them. Windows lists each Run-key entry and
        Startup-folder file once.
        """
        ps = (
            "ConvertTo-Json -InputObject @(Get-CimInstance Win32_StartupCommand | "
            "Select-Object Name, Command)"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        return _parse_startup_list(result.stdout)


def _parse_startup_list(output: str) -> list[dict[str, str]] | None:
    """Parse the JSON from ``Get-CimInstance Win32_StartupCommand | ConvertTo-Json``."""
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return None
    return [
        {"Name": str(row.get("Name") or ""), "Command": str(row.get("Command") or "")}
        for row in data
        if isinstance(row, dict) and row.get("Name")
    ]
