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
    name = "win_driver_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "20s"

    emits_codes = ["integrity.win_driver_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked: list[str] = []

        # Devices Windows reports as having a problem (only devices that are
        # plugged in/present: Windows keeps "Unknown" ghosts of old hardware).
        problem_devices = self._get_problem_devices()
        if problem_devices is None:
            not_checked.append("devices reporting a problem")
            problem_devices = []
        for device in problem_devices:
            findings.append(
                Finding(
                    title=f"Problem with: {device['friendly_name']}",
                    description=(
                        f"Your computer is reporting a problem with the {device['friendly_name']} "
                        f"({device['class']}). The status is: {device['status']}. "
                        "This usually means the software that controls this hardware "
                        "is missing, outdated, or the hardware itself is failing. "
                        "\n\n"
                        "What to do: Open Device Manager, find this device, and check "
                        "for a yellow warning icon. If you see one, right-click it "
                        "and choose 'Update driver'."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "problem_device",
                        "friendly_name": device["friendly_name"],
                        "class": device["class"],
                        "status": device["status"],
                    },
                )
            )

        # Drivers Windows itself says are not digitally signed
        unsigned_drivers = self._get_unsigned_drivers()
        if unsigned_drivers is None:
            not_checked.append("unsigned drivers")
            unsigned_drivers = []
        if unsigned_drivers:
            findings.append(
                Finding(
                    title=(
                        f"{len(unsigned_drivers)} driver(s) on your PC are not digitally signed"
                    ),
                    description=(
                        f"Windows found {len(unsigned_drivers)} driver(s) that lack a "
                        "digital signature from a verified manufacturer. Signatures help "
                        "prove the file is safe. While this is often just an older or "
                        "third-party driver, unsigned files can sometimes be used by "
                        f"malicious software to hide. Examples: {', '.join(unsigned_drivers[:3])}.\n\n"
                        "What to do: Open Device Manager, look for these names, and check "
                        "if they have a yellow warning icon. If they do, try updating "
                        "them via Windows Update or the manufacturer's website."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "unsigned_drivers",
                        "count": len(unsigned_drivers),
                        "drivers": unsigned_drivers,
                    },
                )
            )

        # Installed drivers: the list gives the total and which automatic ones are stopped
        rows = self._get_driver_rows()
        stopped_drivers: list[str] = []
        total_drivers = None
        if rows is None:
            not_checked.append("the list of installed drivers")
        else:
            total_drivers = len(rows)
            stopped_drivers = [
                r["name"] for r in rows
                if r["state"].lower() == "stopped"
                and r["start_mode"].lower() in ("auto", "boot", "system")
            ]
        if stopped_drivers:
            findings.append(
                Finding(
                    title=f"{len(stopped_drivers)} automatic driver(s) are currently stopped",
                    description=(
                        f"Windows lists {len(stopped_drivers)} driver(s) set to start "
                        "automatically that are not running right now. "
                        "This is common: many drivers start only when their hardware "
                        "is used, or after a recent update. "
                        "\n\n"
                        f"Examples: {', '.join(stopped_drivers[:3])}.\n\n"
                        "What to do: Nothing right now. If a specific device (like your "
                        "mouse or camera) isn't working, restart your computer to see "
                        "if it comes back."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "stopped_drivers",
                        "count": len(stopped_drivers),
                        "drivers": stopped_drivers,
                    },
                )
            )

        # Recently updated drivers (needs administrator)
        recent_drivers = self._get_recent_drivers()
        if recent_drivers is None:
            not_checked.append("recently updated drivers (needs administrator)")
            recent_drivers = []
        if recent_drivers:
            findings.append(
                Finding(
                    title=f"Drivers updated in the last 30 days: {len(recent_drivers)}",
                    description=(
                        f"Found {len(recent_drivers)} driver(s) updated in the last 30 days. "
                        "These are typically recent updates. Monitor system stability if "
                        "you experience issues after updates. Examples: {}.".format(
                            ", ".join(recent_drivers[:3])
                        )
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "recent_drivers",
                        "count": len(recent_drivers),
                        "drivers": recent_drivers,
                    },
                )
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Some driver checks could not run",
                    description=(
                        "These could not be read, so they were not checked: "
                        + ", ".join(not_checked)
                        + ". That is not the same as a clean result."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_driver_check.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        # Summary: only claim what was actually looked at
        if total_drivers is not None:
            summary = {
                "total": total_drivers,
                "problematic": len(problem_devices),
                "unsigned": len(unsigned_drivers),
                "stopped": len(stopped_drivers),
                "recent": len(recent_drivers),
            }
            if problem_devices or unsigned_drivers:
                status_msg = "issues detected"
            elif not_checked:
                status_msg = "partly checked"
            else:
                status_msg = "no problems found"
            description = (
                f"Total drivers installed: {summary['total']}. "
                f"Devices with a problem: {summary['problematic']}, "
                f"Unsigned: {summary['unsigned']}, "
                f"Automatic but stopped: {summary['stopped']}, "
                f"Recently updated (30 days): {summary['recent']}."
            )
            if not_checked:
                description += " Some checks could not run; see the note above."
            findings.append(
                Finding(
                    title=f"Driver status: {status_msg}",
                    description=description,
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "driver_summary", **summary},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "problem_device":
                device_name = finding.data.get("friendly_name")
                actions.append(
                    Action(
                        title=f"Device issue: {device_name}",
                        description=(
                            f"The device '{device_name}' is not functioning properly. "
                            "Recommendations: (1) Open Device Manager (devmgmt.msc). "
                            "(2) Locate the device with a warning icon or error status. "
                            "(3) Right-click and select 'Update driver'. "
                            "(4) Choose 'Search automatically for updated driver software'. "
                            "(5) If that fails, visit the device manufacturer's website "
                            "and download the latest driver. (6) If the device still fails, "
                            "uninstall it and restart the system to let Windows reinstall "
                            "the default driver."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "unsigned_drivers":
                count = finding.data.get("count", 0)
                drivers = finding.data.get("drivers", [])
                actions.append(
                    Action(
                        title=f"Unsigned drivers ({count})",
                        description=(
                            f"Found {count} unsigned driver(s): {', '.join(drivers[:5])}. "
                            "Unsigned drivers are a security risk. Recommendations: "
                            "(1) Identify the driver source and manufacturer. "
                            "(2) Visit the manufacturer's website to check for a signed version. "
                            "(3) Update or replace with the manufacturer's certified driver. "
                            "(4) Consider disabling problematic drivers if they are optional. "
                            "(5) Run Windows Update to get signed driver updates. "
                            "(6) If from a trusted source, the driver may be legitimately unsigned "
                            "but should be evaluated carefully."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "stopped_drivers":
                count = finding.data.get("count", 0)
                drivers = finding.data.get("drivers", [])
                actions.append(
                    Action(
                        title=f"Stopped drivers ({count})",
                        description=(
                            f"Found {count} driver(s) in stopped state: "
                            f"{', '.join(drivers[:5])}. Recommendations: "
                            "(1) Open Device Manager (devmgmt.msc). "
                            "(2) Check if the device with this driver is disabled or has errors. "
                            "(3) Right-click the device and select 'Enable device' if disabled. "
                            "(4) If there's an error code, right-click and 'Update driver'. "
                            "(5) Restart the system if driver updates are applied. "
                            "(6) Check System event log for driver-related errors. "
                            "(7) Some stopped drivers may be optional or deactivated by policy."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "recent_drivers":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"Recently updated drivers ({count})",
                        description=(
                            f"Detected {count} driver(s) updated in the last 30 days. "
                            "Recommendations: (1) Monitor system stability and performance. "
                            "(2) If you experience BSOD or hardware issues, they may be "
                            "related to recent driver updates. (3) Check the Windows Update "
                            "history to see which drivers were updated. (4) If problems occur, "
                            "you can roll back a driver: Open Device Manager, right-click "
                            "the device, select Properties, go to Driver tab, and choose "
                            "'Roll Back Driver'. (5) Report issues to the manufacturer if "
                            "a driver consistently causes problems. (6) Keep Windows Update "
                            "enabled for future driver fixes."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "driver_summary":
                actions.append(
                    Action(
                        title="Driver summary",
                        description=(
                            "Driver summary shows the overall state of installed drivers on your system. "
                            "Recommendations: (1) Regularly update drivers to fix bugs and improve "
                            "security. Use Windows Update or manufacturer websites. "
                            "(2) Monitor for problematic devices and address them promptly. "
                            "(3) Avoid unsigned drivers unless from trusted sources. "
                            "(4) If you experience system instability, check Device Manager for "
                            "devices with warnings or errors. (5) Keep driver software current by "
                            "running manufacturer driver update tools where available."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    @staticmethod
    def _run(cmd: list[str], timeout: int = 60):
        try:
            return subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_problem_devices(self) -> list[dict] | None:
        """Present devices whose status is Error or Degraded; None if unreadable."""
        ps_cmd = (
            "@(Get-PnpDevice -PresentOnly | "
            "Where-Object { $_.Status -eq 'Error' -or $_.Status -eq 'Degraded' } | "
            "Select-Object Status, Class, FriendlyName, InstanceId) | ConvertTo-Json"
        )
        result = self._run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
        if result is None or result.returncode != 0:
            return None
        return _parse_pnp_devices(result.stdout)

    def _get_unsigned_drivers(self) -> list[str] | None:
        """Names of installed, non-Microsoft drivers Windows reports as unsigned.

        ``Win32_SystemDriver`` has no signature property; ``Win32_PnPSignedDriver``
        has ``IsSigned``. None if unreadable.
        """
        ps_cmd = (
            "@(Get-CimInstance Win32_PnPSignedDriver | "
            "Where-Object { $_.IsSigned -eq $false -and $_.DeviceName -and "
            "$_.DriverProviderName -ne 'Microsoft' } | "
            "Select-Object -ExpandProperty DeviceName) | ConvertTo-Json"
        )
        result = self._run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
        if result is None or result.returncode != 0:
            return None
        return _parse_string_array(result.stdout)

    def _get_driver_rows(self) -> list[dict] | None:
        """Installed drivers from ``driverquery /v /fo CSV``; None if unreadable.

        Real columns: "Module Name","Display Name","Description","Driver Type",
        "Start Mode","State","Status",... (English headings; other languages make
        the columns unfindable, which is reported as not checked).
        """
        result = self._run(["driverquery", "/v", "/fo", "CSV"], timeout=120)
        if result is None or result.returncode != 0:
            return None
        lines = [l for l in result.stdout.splitlines() if l.strip()]
        if len(lines) < 2:
            return None
        headers = [h.strip().lower() for h in _parse_csv_line(lines[0])]
        try:
            name_i = headers.index("module name")
            mode_i = headers.index("start mode")
            state_i = headers.index("state")
        except ValueError:
            return None
        rows = []
        for line in lines[1:]:
            fields = _parse_csv_line(line)
            if len(fields) > max(name_i, mode_i, state_i):
                rows.append({
                    "name": fields[name_i],
                    "start_mode": fields[mode_i],
                    "state": fields[state_i],
                })
        return rows

    def _get_recent_drivers(self) -> list[str] | None:
        """Driver packages added in the last 30 days (needs administrator); None if unreadable."""
        ps_cmd = (
            "@(Get-WindowsDriver -Online -ErrorAction Stop | "
            "Where-Object {$_.Date -gt (Get-Date).AddDays(-30)} | "
            "Select-Object -ExpandProperty OriginalFileName) | ConvertTo-Json"
        )
        result = self._run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
        if result is None or result.returncode != 0:
            return None
        return _parse_string_array(result.stdout)


def _parse_pnp_devices(json_output: str) -> list[dict] | None:
    """Parse PowerShell JSON output from Get-PnpDevice."""
    devices = []

    if not json_output.strip():
        return devices

    try:
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        for device in data:
            devices.append(
                {
                    "status": device.get("Status") or "not reported",
                    "class": device.get("Class") or "unclassified device",
                    "friendly_name": device.get("FriendlyName") or device.get("InstanceId") or "an unnamed device",
                    "instance_id": device.get("InstanceId") or "",
                }
            )
    except (json.JSONDecodeError, ValueError, KeyError, TypeError, AttributeError):
        return None

    return devices


def _parse_string_array(json_output: str) -> list[str] | None:
    """Parse PowerShell JSON output as array of strings."""
    items = []

    if not json_output.strip():
        return items

    try:
        data = json.loads(json_output)
        if isinstance(data, list):
            items = [str(item) for item in data]
        elif isinstance(data, str):
            items = [data]
    except (json.JSONDecodeError, ValueError, TypeError):
        return None

    return items


def _parse_driverquery_csv(csv_output: str, column_name: str = "State", filter_value: str = "Stopped") -> list[str]:
    """Parse driverquery CSV output looking for drivers with specific column value."""
    drivers = []

    if not csv_output.strip():
        return drivers

    lines = csv_output.strip().split("\n")
    if len(lines) < 2:
        return drivers

    # Parse CSV header (quoted fields)
    header_line = lines[0]
    headers = _parse_csv_line(header_line)

    # Find the column index and driver name index
    column_idx = -1
    name_idx = -1
    for i, header in enumerate(headers):
        if column_name.lower() in header.lower():
            column_idx = i
        if "driver name" in header.lower() or "module name" in header.lower():
            name_idx = i

    if column_idx == -1 or name_idx == -1:
        return drivers

    # Parse data rows
    for line in lines[1:]:
        if not line.strip():
            continue

        fields = _parse_csv_line(line)
        if len(fields) > max(column_idx, name_idx):
            if filter_value in fields[column_idx]:
                drivers.append(fields[name_idx])

    return drivers


def _parse_csv_line(line: str) -> list[str]:
    """Parse a CSV line handling quoted fields."""
    fields = []
    current = ""
    in_quotes = False

    for char in line:
        if char == '"':
            in_quotes = not in_quotes
        elif char == "," and not in_quotes:
            fields.append(current.strip())
            current = ""
        else:
            current += char

    fields.append(current.strip())
    return fields
