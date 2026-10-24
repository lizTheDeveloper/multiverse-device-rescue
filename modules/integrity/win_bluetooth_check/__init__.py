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
    name = "win_bluetooth_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_bluetooth_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get Bluetooth adapter status
        adapter_info = self._get_bluetooth_adapters()
        if not adapter_info:
            findings.append(
                Finding(
                    title="Could not check your Bluetooth adapter",
                    description=(
                        "We couldn't get information about your Bluetooth hardware, so "
                        "it was not checked. That is not the same as Bluetooth working.\n\n"
                        "What to do: Check if Bluetooth is turned on in Windows Settings "
                        "> Bluetooth & devices."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_bluetooth_check.couldnt_check",
                    data={"check": "adapter_query_failed"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # No Bluetooth hardware (for example a desktop without it): nothing to check
        if not adapter_info.get("adapters"):
            findings.append(
                Finding(
                    title="No Bluetooth adapter found",
                    description=(
                        "Windows does not list a Bluetooth adapter on this computer, so "
                        "there is nothing to check. That is normal for many desktops."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "no_adapter"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Get service status
        service_status = self._get_service_status()


        # Check for adapter errors
        adapters = adapter_info.get("adapters", [])
        if adapters:
            for adapter in adapters:
                findings.append(
                    Finding(
                        title=f"Bluetooth adapter: {adapter['name']}",
                        description=(
                            f"Adapter status: {adapter['status']}. "
                            f"Instance ID: {adapter['instance_id']}"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "adapter_info",
                            "adapter_name": adapter["name"],
                            "adapter_status": adapter["status"],
                        },
                    )
                )

                # Flag warning if adapter has error status
                if adapter["status"].lower() not in ["ok", "working", "unknown", "not reported"]:
                    findings.append(
                        Finding(
                            title=f"Bluetooth adapter error: {adapter['name']}",
                            description=(
                                f"Your Bluetooth adapter '{adapter['name']}' is reporting "
                                f"a problem: {adapter['status']}. This means the hardware "
                                "might be malfunctioning or needs a reset.\n\n"
                                "What to do: Turn Bluetooth off and then back on in Windows "
                                "Settings. If it still shows an error, search for 'Device "
                                "Manager' in the Start menu, find your Bluetooth adapter, "
                                "right-click it, and select 'Disable device' then 'Enable "
                                "device'."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            data={
                                "check": "adapter_error",
                                "adapter_name": adapter["name"],
                                "adapter_status": adapter["status"],
                            },
                        )
                    )

        # Get paired devices
        paired_devices = self._get_paired_devices()
        if paired_devices and paired_devices.get("devices"):
            for device in paired_devices["devices"]:
                findings.append(
                    Finding(
                        title=f"Paired device: {device['name']}",
                        description=(
                            f"Device status: {device['status']}"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "paired_device_info",
                            "device_name": device["name"],
                            "device_status": device["status"],
                        },
                    )
                )

                # Flag warning if paired device has error status
                if device["status"].lower() not in ["ok", "working", "unknown", "not reported"]:
                    findings.append(
                        Finding(
                            title=f"Paired device error: {device['name']}",
                            description=(
                                f"The paired device '{device['name']}' is reporting a "
                                f"problem: {device['status']}. This usually means the "
                                "connection is unstable or the device needs to be reconnected.\n\n"
                                "If you don't recognize this device name, check whether you "
                                "paired it yourself.\n\n"
                                "What to do: Go to Windows Settings > Bluetooth & devices, "
                                "find the device, and select 'Remove device'. Then pair "
                                "it again if you still want to use it."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            data={
                                "check": "device_error",
                                "device_name": device["name"],
                                "device_status": device["status"],
                            },
                        )
                    )

        # Check service status
        if service_status:
            status = service_status.get("status", "unknown").lower()
            startup_type = service_status.get("startup_type", "unknown").lower()

            findings.append(
                Finding(
                    title="Bluetooth Support Service status",
                    description=(
                        f"Bluetooth Support Service (bthserv) status: {status}. "
                        f"Startup type: {startup_type if startup_type != 'unknown' else 'not reported'}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "service_status",
                        "service_status": status,
                        "startup_type": startup_type,
                    },
                )
            )

            # Windows starts this service on demand, so "stopped" is normal.
            # Only a disabled service stops Bluetooth from working.
            if startup_type == "disabled":
                findings.append(
                    Finding(
                        title="Bluetooth Support Service is disabled",
                        description=(
                            "The background service that helps Bluetooth work (bthserv) "
                            "is turned off (disabled), so Bluetooth features won't work.\n\n"
                            "What to do: Search for 'Services' in the Start menu, find "
                            "'Bluetooth Support Service', double-click it, set 'Startup "
                            "type' to 'Manual', and click 'Start'."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "service_not_running",
                            "service_status": status,
                        },
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "adapter_query_failed":
                actions.append(
                    Action(
                        title="Unable to query Bluetooth adapters",
                        description=(
                            "Could not retrieve Bluetooth adapter information. "
                            "Ensure you have Administrator privileges and Bluetooth drivers are installed. "
                            "Try running PowerShell as Administrator and running: "
                            "Get-PnpDevice -Class Bluetooth"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "adapter_error":
                adapter_name = finding.data.get("adapter_name", "Unknown")
                actions.append(
                    Action(
                        title=f"Restart Bluetooth adapter '{adapter_name}'",
                        description=(
                            f"Bluetooth adapter '{adapter_name}' is reporting an error. "
                            "Try the following: (1) Restart the computer to reset the adapter. "
                            "(2) Disable and re-enable the adapter in Device Manager. "
                            "(3) Update Bluetooth drivers from the manufacturer's website. "
                            "(4) Uninstall and reinstall the Bluetooth device driver."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "device_error":
                device_name = finding.data.get("device_name", "Unknown")
                actions.append(
                    Action(
                        title=f"Re-pair Bluetooth device '{device_name}'",
                        description=(
                            f"Paired device '{device_name}' is reporting an error. "
                            "Try the following: (1) Disable Bluetooth on the device. "
                            "(2) In Windows Settings > Devices > Bluetooth, remove the device. "
                            "(3) Restart the device and re-pair it with your computer."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "service_not_running":
                actions.append(
                    Action(
                        title="Start Bluetooth Support Service",
                        description=(
                            "Bluetooth Support Service (bthserv) is not running. "
                            "Try the following: (1) Restart your computer. "
                            "(2) Open Services (services.msc) and find 'Bluetooth Support Service' (bthserv). "
                            "(3) Right-click and select 'Start' if it's not running. "
                            "(4) Set startup type to 'Automatic' to ensure it starts on boot."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "adapter_info":
                adapter_name = finding.data.get("adapter_name", "Unknown")
                actions.append(
                    Action(
                        title=f"Bluetooth adapter '{adapter_name}' is functional",
                        description=(
                            f"Bluetooth adapter '{adapter_name}' is working normally. "
                            "You can pair devices using Bluetooth Settings."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "paired_device_info":
                device_name = finding.data.get("device_name", "Unknown")
                actions.append(
                    Action(
                        title=f"Paired device '{device_name}' is functional",
                        description=(
                            f"Paired device '{device_name}' is working normally."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "service_status":
                service_status = finding.data.get("service_status", "unknown")
                actions.append(
                    Action(
                        title="Bluetooth Support Service is running",
                        description=(
                            f"Bluetooth Support Service (bthserv) is {service_status} and available for use."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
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
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_bluetooth_adapters(self) -> Optional[dict]:
        """Bluetooth adapters that are present now (not paired devices); None if unreadable."""
        ps_cmd = (
            "@(Get-PnpDevice -Class Bluetooth -PresentOnly | "
            "Where-Object { $_.InstanceId -notmatch '^BTH' } | "
            "Select-Object FriendlyName, Status, InstanceId) | ConvertTo-Json"
        )
        result = self._run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
        if result is None or result.returncode != 0:
            return None
        return _parse_adapter_info(result.stdout)

    def _get_paired_devices(self) -> Optional[dict]:
        """Paired Bluetooth devices that are present now; None if unreadable."""
        ps_cmd = (
            "@(Get-PnpDevice -Class Bluetooth -PresentOnly | "
            "Where-Object { $_.InstanceId -match '^BTH(ENUM|LE)\\\\' } | "
            "Select-Object FriendlyName, Status) | ConvertTo-Json"
        )
        result = self._run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
        if result is None or result.returncode != 0:
            return None
        return _parse_device_info(result.stdout)

    def _get_service_status(self) -> Optional[dict]:
        """Bluetooth Support Service state (``sc query``) and start type (``sc qc``)."""
        query = self._run(["sc", "query", "bthserv"])
        if query is None or query.returncode != 0:
            return None
        config = self._run(["sc", "qc", "bthserv"])
        text = query.stdout
        if config is not None and config.returncode == 0:
            text += "\n" + config.stdout
        parsed = _parse_service_status(text)
        return None if parsed["status"] == "unknown" else parsed


def _parse_adapter_info(json_output: str) -> dict | None:
    """Parse PowerShell JSON output from Get-PnpDevice -Class Bluetooth."""
    info = {"adapters": []}

    if not json_output.strip():
        return info

    try:
        # Handle both single object and array
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        for adapter in data:
            friendly_name = adapter.get("FriendlyName") or "an unnamed Bluetooth device"
            status = adapter.get("Status") or "not reported"
            instance_id = adapter.get("InstanceId") or "not reported"

            info["adapters"].append(
                {
                    "name": friendly_name,
                    "status": status,
                    "instance_id": instance_id,
                }
            )

        return info
    except (json.JSONDecodeError, ValueError, KeyError, TypeError, AttributeError):
        return None


def _parse_device_info(json_output: str) -> dict | None:
    """Parse PowerShell JSON output for paired devices."""
    info = {"devices": []}

    if not json_output.strip():
        return info

    try:
        # Handle both single object and array
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        for device in data:
            friendly_name = device.get("FriendlyName") or "an unnamed device"
            status = device.get("Status") or "not reported"

            info["devices"].append(
                {
                    "name": friendly_name,
                    "status": status,
                }
            )

        return info
    except (json.JSONDecodeError, ValueError, KeyError, TypeError, AttributeError):
        return None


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
