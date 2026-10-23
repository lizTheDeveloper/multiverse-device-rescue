import json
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
    name = "win_print_spooler_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "20s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get Print Spooler service status
        spooler_status = self._get_spooler_service_status()
        if not spooler_status:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "The Print Spooler service could not be queried, so the "
                    "printer service was not checked."
                ),
            )

        spooler_running = spooler_status.get("running", False)

        # Get printer information
        if spooler_running:
            printers_info = self._get_printers_info()
            printer_count = printers_info.get("printer_count") if printers_info else None
            drivers_info = printers_info.get("drivers_info", {}) if printers_info else {}
        else:
            # Get-Printer needs the spooler; the registry lists printers without it.
            printer_count = self._count_printers_from_registry()
            drivers_info = {}

        # Check for stuck print jobs (only if spooler running)
        stuck_jobs = None
        if spooler_running:
            stuck_jobs = self._get_stuck_print_jobs()

        # Check spooler queue folder size (only if spooler running)
        queue_size_mb = None
        if spooler_running:
            queue_size_mb = self._get_spooler_queue_size()

        # Check for remote connections (security risk)
        accepts_remote = self._check_remote_connections()

        # INFO: Spooler running AND accepting remote print connections. That is
        # how Windows ships, and PrintNightmare was patched in 2021, so this is
        # exposure to know about, not an alarm.
        if spooler_running and accepts_remote:
            findings.append(
                Finding(
                    title="Your printer service accepts connections from other computers",
                    description=(
                        "Windows' Print Spooler is running and, as is normal for Windows, "
                        "accepts print requests from other devices on your network. "
                        "Attackers have abused this service in the past (PrintNightmare, "
                        "CVE-2021-34527, since patched by Microsoft), so if you never "
                        "print from or share a printer with other computers it is "
                        "safer to turn this off. Keeping Windows updated is what protects "
                        "you here.\n\n"
                        "What to do: If you don't print at all, open Services (type "
                        "services.msc in the Start menu), double-click Print Spooler, "
                        "and set Startup type to Disabled. If you print but don't share "
                        "a printer, ask a technical helper to set the Group Policy "
                        "'Allow Print Spooler to accept client connections' to Disabled."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "remote_spooler_running",
                        "spooler_status": "running",
                        "accepts_remote": True,
                    },
                )
            )

        # WARNING: Stuck print jobs
        if stuck_jobs and stuck_jobs.get("count", 0) > 0:
            findings.append(
                Finding(
                    title=f"Your printer has {stuck_jobs['count']} stuck jobs",
                    description=(
                        f"We found {stuck_jobs['count']} print job(s) that are in an error, "
                        "paused, offline or blocked state in your printer's queue. Stuck jobs can slow down your "
                        "computer and prevent new documents from printing.\n\n"
                        "What to do: Open the printer's properties in Settings > Bluetooth "
                        "& devices > Printers & scanners, select your printer, and choose "
                        "'Open print queue'. Cancel the stuck jobs to clear the list."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "stuck_print_jobs",
                        "count": stuck_jobs["count"],
                        "jobs": stuck_jobs.get("jobs", []),
                    },
                )
            )

        # WARNING: Spooler queue folder too large
        if queue_size_mb and queue_size_mb > 100:
            findings.append(
                Finding(
                    title=f"Your printer's waiting folder is very large ({queue_size_mb}MB)",
                    description=(
                        f"The folder where your computer stores print jobs is {queue_size_mb}MB, "
                        "which is larger than usual. This usually means old print files "
                        "have built up over time. While this isn't a security risk, it "
                        "can slow down your system and use up disk space.\n\n"
                        "What to do: Clear your print queue by opening the printer's "
                        "properties in Settings > Bluetooth & devices > Printers & scanners "
                        "and canceling any waiting jobs."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "queue_size_large",
                        "size_mb": queue_size_mb,
                    },
                )
            )

        # WARNING: Spooler stopped but printers installed
        if not spooler_running and printer_count:
            findings.append(
                Finding(
                    title="Your printer service is off, so printing won't work",
                    description=(
                        "Your computer's Print Spooler service is currently stopped, "
                        f"but you have {printer_count} printer(s) installed. This means "
                        "you won't be able to send documents to your printer until the "
                        "service is running.\n\n"
                        "What to do: Open Services (type 'services.msc' in the Start "
                        "menu), find 'Print Spooler', right-click it, and select 'Start'. "
                        "If you turned it off on purpose for security, leave it."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "spooler_stopped_with_printers",
                        "printer_count": printer_count,
                    },
                )
            )

        # INFO: Spooler status and printer information
        status_msg = "running" if spooler_running else "stopped"
        info_msg = f"Print Spooler is {status_msg}. "
        if printer_count is None:
            info_msg += "The list of printers could not be read. "
        elif printer_count > 0:
            info_msg += f"{printer_count} printer(s) installed. "
        else:
            info_msg += "No printers installed. "

        if drivers_info.get("total", 0) > 0:
            info_msg += f"{drivers_info['total']} printer driver(s) installed."

        findings.append(
            Finding(
                title="Your printer status",
                description=info_msg,
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "spooler_status_info",
                    "spooler_running": spooler_running,
                    "printer_count": printer_count,
                    "drivers_info": drivers_info,
                    "accepts_remote": accepts_remote,
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "remote_spooler_running":
                actions.append(
                    Action(
                        title="Print Spooler accepting remote connections",
                        description=(
                            "The Print Spooler is running and accepts print requests from other computers, "
                            "which is Windows' default. "
                            "Recommended actions: "
                            "(1) Keep Windows updated (PrintNightmare, CVE-2021-34527, was patched in 2021). "
                            "(2) If you never print from or share a printer with other computers, "
                            "set the Group Policy 'Allow Print Spooler to accept client connections' to Disabled "
                            "(Computer Configuration > Administrative Templates > Printers). "
                            "(3) Or disable the service entirely if you don't print at all."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "stuck_print_jobs":
                actions.append(
                    Action(
                        title="Stuck print jobs detected",
                        description=(
                            f"Found {finding.data.get('count', 0)} stuck print job(s). "
                            "Recommended actions: "
                            "(1) Stop the Print Spooler service (net stop spooler). "
                            "(2) Delete all files in C:\\Windows\\System32\\spool\\PRINTERS. "
                            "(3) Restart the Print Spooler service (net start spooler). "
                            "(4) Retry printing."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "queue_size_large":
                size_mb = finding.data.get("size_mb", 0)
                actions.append(
                    Action(
                        title=f"Spooler queue folder too large ({size_mb}MB)",
                        description=(
                            f"The print spooler queue is consuming {size_mb}MB of disk space. "
                            "This typically indicates stale or accumulating print jobs. "
                            "Recommended actions: "
                            "(1) Stop the Print Spooler service (net stop spooler). "
                            "(2) Clear the spool folder: Remove all files from C:\\Windows\\System32\\spool\\PRINTERS. "
                            "(3) Restart the Print Spooler service (net start spooler). "
                            "(4) Monitor disk usage and printer queue in the future."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "spooler_stopped_with_printers":
                printer_count = finding.data.get("printer_count", 0)
                actions.append(
                    Action(
                        title=f"Print Spooler stopped ({printer_count} printer(s) installed)",
                        description=(
                            f"The Print Spooler service is not running, but {printer_count} printer(s) are installed. "
                            "Users cannot print. "
                            "Recommended actions: "
                            "(1) Start the Print Spooler service: Run 'net start spooler' in Command Prompt (as Administrator) "
                            "or use Services (services.msc). "
                            "(2) Set Print Spooler to start automatically. "
                            "(3) Test printing to verify functionality."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "spooler_status_failed":
                actions.append(
                    Action(
                        title="Unable to assess Print Spooler status",
                        description=(
                            "The Print Spooler status check failed. Ensure you are running "
                            "the diagnostic with Administrator privileges. "
                            "Try running: sc query Spooler"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "spooler_status_info":
                actions.append(
                    Action(
                        title="Print Spooler status summary",
                        description=(
                            "Print Spooler diagnostics completed. "
                            "No critical issues detected. Continue monitoring printer health."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_spooler_service_status(self) -> Optional[dict]:
        """Check Print Spooler service status via 'sc query Spooler'."""
        try:
            result = subprocess.run(
                ["sc", "query", "Spooler"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None

            # Parse output to determine if running ("STATE : 4  RUNNING")
            output = result.stdout.lower()
            running = bool(re.search(r"state\s*:\s*4\s+running", output))

            return {
                "running": running,
                "output": result.stdout,
            }
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _run_ps(self, command: str, timeout: int = 60):
        try:
            return subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_printers_info(self) -> Optional[dict]:
        """Installed printers and drivers via PowerShell; None if the printers couldn't be listed."""
        result = self._run_ps(
            "$ErrorActionPreference = 'Stop'; "
            "ConvertTo-Json -Compress -InputObject @(Get-Printer | ForEach-Object { "
            "[pscustomobject]@{ Name = [string]$_.Name; DriverName = [string]$_.DriverName } })"
        )
        if result is None or result.returncode != 0 or not result.stdout.strip():
            return None
        try:
            printers = json.loads(result.stdout)
        except json.JSONDecodeError:
            return None
        if not isinstance(printers, list):
            printers = [printers]

        # Driver count only; the drivers' ages are not available here.
        drivers_info = {"total": 0}
        result = self._run_ps(
            "$ErrorActionPreference = 'Stop'; "
            "(@(Get-PrinterDriver)).Count"
        )
        if result is not None and result.returncode == 0 and result.stdout.strip().isdigit():
            drivers_info["total"] = int(result.stdout.strip())

        return {
            "printer_count": len(printers),
            "printers": printers,
            "drivers_info": drivers_info,
        }

    def _count_printers_from_registry(self) -> Optional[int]:
        """Number of installed printers from the registry (works while the spooler is stopped)."""
        try:
            result = subprocess.run(
                ["reg", "query", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Printers"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        # One "HKEY_...\\Printers\\<name>" line per printer, directly under the Printers key
        prefix = "\\control\\print\\printers\\"
        names = {
            line.strip().lower().split(prefix, 1)[1].split("\\")[0]
            for line in result.stdout.splitlines()
            if prefix in line.strip().lower()
        }
        return len(names)

    def _get_stuck_print_jobs(self) -> Optional[dict]:
        """Print jobs in an error / paused / offline / blocked state, across all printers.

        Get-PrintJob needs a printer name (it does not accept a wildcard), and
        JobStatus is a flags enum that Windows PowerShell 5.1 writes as a
        number, so it is cast to text.
        """
        result = self._run_ps(
            "$ErrorActionPreference = 'Stop'; "
            "ConvertTo-Json -Compress -InputObject @(Get-Printer | ForEach-Object { "
            "$p = $_.Name; Get-PrintJob -PrinterName $p | ForEach-Object { "
            "[pscustomobject]@{ PrinterName = $p; JobStatus = [string]$_.JobStatus; "
            "DocumentName = [string]$_.DocumentName } } })"
        )
        if result is None or result.returncode != 0:
            return None
        text = result.stdout.strip()
        if not text:
            return {"count": 0, "jobs": []}
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, list):
            data = [data]
        bad = ("error", "paused", "offline", "paperout", "blocked", "userintervention")
        jobs = [
            j for j in data
            if isinstance(j, dict) and any(b in str(j.get("JobStatus", "")).lower() for b in bad)
        ]
        return {"count": len(jobs), "jobs": jobs}

    def _get_spooler_queue_size(self) -> Optional[int]:
        """Check print spooler queue folder size via PowerShell (in MB)."""
        try:
            ps_cmd = (
                "(Get-ChildItem -Recurse 'C:\\Windows\\System32\\spool\\PRINTERS' "
                "-ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )

            if result.returncode == 0 and result.stdout.strip():
                try:
                    size_bytes = int(result.stdout.strip())
                    size_mb = size_bytes // (1024 * 1024)
                    return size_mb
                except (ValueError, TypeError):
                    return None
            return 0
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _check_remote_connections(self) -> Optional[bool]:
        """Whether the spooler accepts print requests from other computers.

        Group Policy / registry value
        HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RegisterSpoolerRemoteRpcEndPoint:
        1 = enabled, 2 = disabled. When the value is absent (the Windows
        default) remote requests are accepted. The spooler always has some
        RPC ports open locally, so listening sockets say nothing about this.
        """
        try:
            result = subprocess.run(
                [
                    "reg", "query",
                    "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers",
                    "/v", "RegisterSpoolerRemoteRpcEndPoint",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            # key or value not set: Windows default
            return True
        m = re.search(r"RegisterSpoolerRemoteRpcEndPoint\s+REG_DWORD\s+0x([0-9a-fA-F]+)", result.stdout)
        if not m:
            return None
        value = int(m.group(1), 16)
        if value == 2:
            return False
        if value == 1:
            return True
        return None
