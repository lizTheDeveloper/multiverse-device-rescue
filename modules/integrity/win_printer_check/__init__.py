import json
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
    name = "win_printer_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check Print Spooler service status
        spooler_status = self._get_spooler_status()
        if spooler_status:
            status = spooler_status.get("status", "unknown").lower()
            startup_type = spooler_status.get("startup_type", "unknown").lower()

            findings.append(
                Finding(
                    title="Your print service status",
                    description=(
                        f"Print Spooler service status: {status}. "
                        f"Startup type: {startup_type}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "spooler_status",
                        "service_status": status,
                        "startup_type": startup_type,
                    },
                )
            )

            # Flag CRITICAL if spooler is stopped
            if status not in ["running", "ok"]:
                findings.append(
                    Finding(
                        title="Your computer's print helper is turned off",
                        description=(
                            "Windows uses a background helper called the Print Spooler "
                            f"to manage printing. Right now, it is stopped (status: {status}).\n\n"
                            "Until it's running again you can't print. This often happens "
                            "after a restart or a system update.\n\n"
                            "What to do: Open the Start menu, type 'Services', and press "
                            "Enter. Find 'Print Spooler' in the list, right-click it, "
                            "and select 'Start'. If it stops again, check if your printer "
                            "is connected."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        data={
                            "check": "spooler_stopped",
                            "service_status": status,
                        },
                    )
                )

        # Get list of printers
        printers_info = self._get_printers()
        if printers_info:
            printers = printers_info.get("printers", [])
            if printers:
                for printer in printers:
                    findings.append(
                        Finding(
                            title=f"Printer: {printer['name']}",
                            description=(
                                f"Status: {printer['status']}. "
                                f"Port: {printer['port']}. "
                                f"Driver: {printer['driver']}. "
                                f"Shared: {printer['shared']}"
                            ),
                            severity=Severity.INFO,
                            category=self.category,
                            data={
                                "check": "printer_info",
                                "printer_name": printer["name"],
                                "printer_status": printer["status"],
                                "printer_port": printer["port"],
                                "printer_driver": printer["driver"],
                                "printer_shared": printer["shared"],
                            },
                        )
                    )

                    # Flag WARNING if printer is in error or offline state
                    if printer["status"].lower() not in _OK_PRINTER_STATES:
                        findings.append(
                            Finding(
                                title=f"Your printer '{printer['name']}' is having a problem",
                                description=(
                                    f"Your printer named '{printer['name']}' is currently "
                                    f"reporting a status of: {printer['status']}.\n\n"
                                    "The printer may be offline, out of paper, or jammed.\n\n"
                                    "What to do: Check the physical printer to see if "
                                    "it is plugged in, has paper, and is not jammed. "
                                    "If it looks fine, try turning it off and on again."
                                ),
                                severity=Severity.WARNING,
                                category=self.category,
                                data={
                                    "check": "printer_error",
                                    "printer_name": printer["name"],
                                    "printer_status": printer["status"],
                                },
                            )
                        )

        # Check for default printer
        default_printer = self._get_default_printer()
        if default_printer:
            findings.append(
                Finding(
                    title=f"Default printer: {default_printer}",
                    description=f"Default printer is set to: {default_printer}",
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "default_printer",
                        "printer_name": default_printer,
                    },
                )
            )
        else:
            findings.append(
                Finding(
                    title="No default printer set",
                    description="No default printer is currently set.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "no_default_printer"},
                )
            )

        # Check print queue for stuck jobs
        print_jobs = self._get_print_jobs()
        if print_jobs and print_jobs.get("jobs"):
            for job in print_jobs["jobs"]:
                findings.append(
                    Finding(
                        title=f"Print job: {job['name']} (ID: {job['id']})",
                        description=(
                            f"Job status: {job['status']}. "
                            f"Printer: {job['printer_name']}"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "print_job_info",
                            "job_id": job["id"],
                            "job_name": job["name"],
                            "job_status": job["status"],
                            "printer_name": job["printer_name"],
                        },
                    )
                )

                # Flag WARNING for stuck jobs (not "completed" or "normal")
                if _job_is_stuck(job["status"]):
                    findings.append(
                        Finding(
                            title=f"A document is stuck waiting to print: {job['name']}",
                            description=(
                                f"Your computer is holding onto a document named '{job['name']}' "
                                f"(ID: {job['id']}) that hasn't finished printing. Its "
                                f"current status is: {job['status']}.\n\n"
                                "This usually happens if a printer runs out of paper, gets "
                                "unplugged, or pauses. The stuck document might prevent "
                                "other documents from printing.\n\n"
                                "What to do: Open the print queue (usually by double-clicking "
                                "your printer icon in the system tray) and cancel or "
                                "delete the stuck job. Then check your physical printer "
                                "for paper or jams."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            data={
                                "check": "stuck_print_job",
                                "job_id": job["id"],
                                "job_name": job["name"],
                                "job_status": job["status"],
                                "printer_name": job["printer_name"],
                            },
                        )
                    )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "spooler_stopped":
                actions.append(
                    Action(
                        title="Restart Print Spooler service",
                        description=(
                            "Print Spooler service is not running. "
                            "Try the following: (1) Restart your computer. "
                            "(2) Open Services (services.msc) and find 'Print Spooler'. "
                            "(3) Right-click and select 'Start' if it's not running. "
                            "(4) Set startup type to 'Automatic' to ensure it starts on boot."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "printer_error":
                printer_name = finding.data.get("printer_name", "Unknown")
                printer_status = finding.data.get("printer_status", "Unknown")
                actions.append(
                    Action(
                        title=f"Resolve printer '{printer_name}' error",
                        description=(
                            f"Printer '{printer_name}' is in {printer_status} state. "
                            "Try the following: (1) Power-cycle the printer. "
                            "(2) Check the printer's display panel for error messages. "
                            "(3) Verify the printer is connected to the network or USB port. "
                            "(4) Restart the Print Spooler service. "
                            "(5) Remove and re-add the printer in Windows Settings."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "stuck_print_job":
                job_id = finding.data.get("job_id", "Unknown")
                job_name = finding.data.get("job_name", "Unknown")
                actions.append(
                    Action(
                        title=f"Clear stuck print job '{job_name}'",
                        description=(
                            f"Print job '{job_name}' (ID: {job_id}) is stuck. "
                            "Try the following: (1) Open Devices and Printers. "
                            "(2) Right-click the printer and select 'See what's printing'. "
                            "(3) Select the stuck job and click 'Printer' menu, then 'Cancel All Documents'. "
                            "(4) Restart the Print Spooler service if cancellation doesn't work."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "printer_info":
                printer_name = finding.data.get("printer_name", "Unknown")
                actions.append(
                    Action(
                        title=f"Printer '{printer_name}' is functional",
                        description=(
                            f"Printer '{printer_name}' is working normally."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "print_job_info":
                job_name = finding.data.get("job_name", "Unknown")
                actions.append(
                    Action(
                        title=f"Print job '{job_name}' is in queue",
                        description=(
                            f"Print job '{job_name}' is in the queue and will print normally."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "default_printer":
                printer_name = finding.data.get("printer_name", "Unknown")
                actions.append(
                    Action(
                        title=f"Default printer is set to '{printer_name}'",
                        description=(
                            f"Default printer is configured as '{printer_name}'. "
                            "This printer will be used by default when you print."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_default_printer":
                actions.append(
                    Action(
                        title="No default printer is set",
                        description=(
                            "No default printer is currently configured. "
                            "You will need to select a printer each time you print. "
                            "To set a default printer: (1) Open Settings > Devices > Printers & scanners. "
                            "(2) Click on a printer and select 'Manage'. "
                            "(3) Click 'Set as default'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "spooler_status":
                service_status = finding.data.get("service_status", "unknown")
                actions.append(
                    Action(
                        title="Print Spooler service is running",
                        description=(
                            f"Print Spooler service is {service_status} and available for use."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_spooler_status(self) -> Optional[dict]:
        """Get Print Spooler service status."""
        try:
            result = subprocess.run(
                ["sc", "query", "Spooler"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                return None

            return _parse_service_status(result.stdout)
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_printers(self) -> Optional[dict]:
        """Get printer information from PowerShell."""
        try:
            ps_cmd = (
                "Get-Printer | "
                "Select-Object Name, @{N='PrinterStatus';E={[string]$_.PrinterStatus}}, "
                "PortName, DriverName, Shared | "
                "ConvertTo-Json"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                return None

            return _parse_printers_info(result.stdout)
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_default_printer(self) -> Optional[str]:
        """Get the default printer name."""
        try:
            ps_cmd = (
                "(Get-WmiObject -Query 'select * from Win32_Printer where Default=True') | "
                "Select-Object -ExpandProperty Name"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                return None

            printer_name = result.stdout.strip()
            if printer_name:
                return printer_name
            return None
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_print_jobs(self) -> Optional[dict]:
        """Get print jobs from the queue."""
        # Get-PrintJob does not accept wildcards: list the printers, then ask each.
        ps_cmd = (
            "@(Get-Printer -ErrorAction Stop | ForEach-Object { "
            "Get-PrintJob -PrinterName $_.Name -ErrorAction SilentlyContinue } | "
            "Select-Object @{N='Name';E={$_.DocumentName}}, @{N='Id';E={$_.Id}}, PrinterName, "
            "@{N='Status';E={[string]$_.JobStatus}}) | ConvertTo-Json"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        return _parse_print_jobs_info(result.stdout)


def _parse_service_status(output: str) -> dict:
    """Parse sc query output for service status."""
    status_info = {"status": "unknown", "startup_type": "unknown"}

    try:
        for line in output.split("\n"):
            line = line.strip()
            if "STATE" in line:
                # Extract status (Running, Stopped, etc.)
                if "RUNNING" in line:
                    status_info["status"] = "running"
                elif "STOPPED" in line:
                    status_info["status"] = "stopped"
                else:
                    # Extract the status value
                    parts = line.split(":")
                    if len(parts) > 1:
                        status_info["status"] = parts[1].strip()
            elif "START_TYPE" in line:
                # Extract startup type
                parts = line.split(":")
                if len(parts) > 1:
                    startup = parts[1].strip()
                    if "AUTO" in startup:
                        status_info["startup_type"] = "automatic"
                    elif "DEMAND" in startup:
                        status_info["startup_type"] = "manual"
                    elif "DISABLED" in startup:
                        status_info["startup_type"] = "disabled"
                    else:
                        status_info["startup_type"] = startup

        return status_info
    except (ValueError, IndexError):
        return status_info


def _parse_printers_info(json_output: str) -> dict:
    """Parse PowerShell JSON output for printers."""
    info = {"printers": []}

    if not json_output.strip():
        return info

    try:
        # Handle both single object and array
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        for printer in data:
            name = printer.get("Name", "Unknown")
            status = _status_text(printer.get("PrinterStatus"))
            port = printer.get("PortName", "Unknown")
            driver = printer.get("DriverName", "Unknown")
            shared = printer.get("Shared", False)

            info["printers"].append(
                {
                    "name": name,
                    "status": status,
                    "port": port,
                    "driver": driver,
                    "shared": shared,
                }
            )

        return info
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return info


def _parse_print_jobs_info(json_output: str) -> dict:
    """Parse PowerShell JSON output for print jobs."""
    info = {"jobs": []}

    if not json_output.strip():
        return info

    try:
        # Handle both single object and array
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        for job in data:
            name = job.get("Name", "Unknown")
            job_id = job.get("Id", "Unknown")
            printer_name = job.get("PrinterName", "Unknown")
            status = _job_status_text(job.get("Status"))

            info["jobs"].append(
                {
                    "name": name,
                    "id": job_id,
                    "printer_name": printer_name,
                    "status": status,
                }
            )

        return info
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return info


# Windows PowerShell 5.1 writes the PrinterStatus enum into JSON as a number.
_PRINTER_STATUS_NAMES = {
    0: "Normal", 1: "Paused", 2: "Error", 3: "PendingDeletion", 4: "PaperJam",
    5: "PaperOut", 6: "ManualFeed", 7: "PaperProblem", 8: "Offline", 9: "IOActive",
    10: "Busy", 11: "Printing", 12: "OutputBinFull", 13: "NotAvailable", 14: "Waiting",
    15: "Processing", 16: "Initializing", 17: "WarmingUp", 18: "TonerLow", 19: "NoToner",
    20: "PagePunt", 21: "UserIntervention", 22: "OutOfMemory", 23: "DoorOpen",
    24: "ServerUnknown", 25: "PowerSave",
}

# States that are ordinary working states, not faults
_OK_PRINTER_STATES = [
    "normal", "idle", "processing", "printing", "busy", "waiting",
    "initializing", "warmingup", "powersave", "tonerlow", "ioactive",
    "not reported",
]


def _status_text(value) -> str:
    """A status as text: accepts a string or the enum's number; never raises."""
    if value is None or value == "":
        return "not reported"
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return _PRINTER_STATUS_NAMES.get(value, f"status code {value}")
    return str(value)


# PrintJobStatus flags (Microsoft Learn: PrintJob.JobStatus). Not the printer status enum.
_JOB_STATUS_FLAGS = {
    1: "Paused", 2: "Error", 4: "Deleting", 8: "Spooling", 16: "Printing", 32: "Offline",
    64: "PaperOut", 128: "Printed", 256: "Deleted", 512: "BlockedDeviceQueue",
    1024: "UserIntervention", 2048: "Restarted", 4096: "Complete", 8192: "Retained",
    16384: "RenderingLocally",
}
_JOB_STUCK = {"paused", "error", "offline", "paperout", "blockeddevicequeue", "userintervention"}


def _job_status_text(value) -> str:
    """A job's status as flag names; accepts the number (PowerShell 5.1 JSON) or text."""
    if value is None or value == "":
        return "not reported"
    if isinstance(value, int) and not isinstance(value, bool):
        names = [n for bit, n in _JOB_STATUS_FLAGS.items() if value & bit]
        return ", ".join(names) if names else "Normal"
    return str(value)


def _job_is_stuck(status: str) -> bool:
    parts = {p.strip().lower() for p in str(status).replace("|", ",").split(",")}
    return bool(parts & _JOB_STUCK)
