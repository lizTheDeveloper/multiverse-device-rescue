import json
import subprocess

from rescue.models import (
    Action,
    ActionKind,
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
    name = "win_updates"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.MODERATE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        service = _parse_service_status(self._run_get_service())

        if service is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "The Windows Update service could not be queried, so it was not checked."
                ),
            )

        status = str(service.get("Status", "")).strip()
        start_type = str(service.get("StartType", "")).strip()
        # Stopped is Windows Update's normal resting state (it starts on demand
        # and when updates are due); only a Disabled start type stops updates.
        if start_type.lower() == "disabled":
            findings.append(
                Finding(
                    title="Windows Update service is switched off",
                    description=(
                        "Your computer's automatic update system (the Windows Update "
                        "service) is set to Disabled, so Windows cannot install new "
                        "security patches. Normally it is set to Manual or Automatic. "
                        "Some people turn it off on purpose, and some malware does it too.\n\n"
                        "What to do: Open the Start menu, type 'Services', and press "
                        "Enter. Scroll down to 'Windows Update', open Properties and set "
                        "'Startup type' to Manual (the Windows default), then click Start."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "service_status", "status": status, "start_type": start_type},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check != "service_status":
                continue
            try:
                result = subprocess.run(
                    [
                        "powershell",
                        "-NoProfile",
                        "-Command",
                        "Set-Service -Name wuauserv -StartupType Manual; Start-Service -Name wuauserv",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    stdin=subprocess.DEVNULL,
                )
                success = result.returncode == 0
                error = None if success else (
                    result.stderr.strip()
                    or "PowerShell command failed (may require Administrator privileges)"
                )
            except (OSError, subprocess.SubprocessError) as e:
                success = False
                error = str(e)
            actions.append(
                Action(
                    title="Turn Windows Update service back on",
                    description="Set Windows Update to start on demand (Manual) and started it.",
                    risk_level=RiskLevel.MODERATE,
                    kind=ActionKind.MUTATION,
                    executed=True,
                    success=success,
                    error=error,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    def _run_get_service(self) -> str:
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-Service -Name wuauserv | ForEach-Object { [pscustomobject]@{ "
                    "Name = [string]$_.Name; Status = [string]$_.Status; "
                    "StartType = [string]$_.StartType } } | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            return result.stdout if result.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""


def _parse_service_status(output: str) -> dict | None:
    if not output or not output.strip():
        return None
    try:
        data = json.loads(output)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None
