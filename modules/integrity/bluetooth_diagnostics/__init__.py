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
    name = "bluetooth_diagnostics"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get Bluetooth info from system_profiler
        system_profiler_output = self._run_system_profiler()
        if not system_profiler_output:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "macOS didn't return any Bluetooth information, so Bluetooth "
                    "wasn't checked."
                ),
            )

        bt_info = _parse_system_profiler(system_profiler_output)
        if bt_info["powered_on"] is None and not bt_info["paired_devices"]:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "macOS's Bluetooth report had no controller or devices in it, so "
                    "Bluetooth wasn't checked (this Mac may have no Bluetooth)."
                ),
            )

        # Check if Bluetooth is powered on
        if bt_info.get("powered_on") is False:
            if bt_info.get("paired_devices", []):
                findings.append(
                    Finding(
                        title="Bluetooth is off, but you have saved devices",
                        description=(
                            f"Your Bluetooth is turned off, but you have {len(bt_info['paired_devices'])} "
                            "devices saved to it. They won't work until you turn Bluetooth "
                            "back on.\n\n"
                            "What to do: Open System Settings > Bluetooth and toggle "
                            "it on."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "bluetooth_off_with_devices",
                            "paired_count": len(bt_info["paired_devices"]),
                        },
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="Bluetooth is off",
                        description=(
                            "Bluetooth is currently powered off. "
                            "Enable it in System Settings if needed."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "bluetooth_off"},
                    )
                )

        # Check paired device count
        paired_count = len(bt_info.get("paired_devices", []))
        if paired_count > 15:
            findings.append(
                Finding(
                    title=f"You have a lot of paired Bluetooth devices ({paired_count})",
                    description=(
                        f"Your Mac remembers {paired_count} Bluetooth devices. Having "
                        "too many saved devices can make connections slower or flaky.\n\n"
                        "What to do: Open System Settings > Bluetooth. Look for devices "
                        "you don't use and click the 'i' icon to remove them."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "too_many_paired_devices",
                        "paired_count": paired_count,
                    },
                )
            )

        # Check for low battery and stale devices
        if bt_info.get("paired_devices"):
            low_battery_devices = []
            stale_devices = []

            for device in bt_info["paired_devices"]:
                # Check for low battery
                battery = device.get("battery")
                if battery is not None and battery < 20:
                    low_battery_devices.append((device["name"], battery))

                # macOS reports no "last used" time, so an unconnected device can't be
                # called old or unused. Only report it as paired.
                if (
                    not device.get("connected")
                    and device.get("last_connected") is not None
                    and device["last_connected"].lower().startswith(("never",))
                ):
                    stale_devices.append(device["name"])

            # Add findings for low battery devices
            for device_name, battery_level in low_battery_devices:
                findings.append(
                    Finding(
                        title=f"Low battery: {device_name} ({battery_level}%)",
                        description=(
                            f"Your Bluetooth device '{device_name}' is running low on "
                            f"power ({battery_level}%). It may disconnect soon.\n\n"
                            "What to do: Charge or replace the battery for this device."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "low_battery",
                            "device_name": device_name,
                            "battery_level": battery_level,
                        },
                    )
                )

            # Add finding for stale paired devices
            if stale_devices:
                findings.append(
                    Finding(
                        title=(
                            f"Old Bluetooth devices you haven't used ({len(stale_devices)})"
                        ),
                        description=(
                            "These devices are saved but haven't been used recently: "
                            f"{', '.join(stale_devices)}. Cleaning them up can help your "
                            "Mac connect faster.\n\n"
                            "What to do: Open System Settings > Bluetooth and remove "
                            "any devices you no longer use."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "stale_devices",
                            "stale_count": len(stale_devices),
                            "devices": stale_devices,
                        },
                    )
                )

        # Add INFO finding listing all paired devices with status
        if bt_info.get("paired_devices"):
            device_summaries = []
            for device in bt_info["paired_devices"]:
                status = "Connected" if device.get("connected") else "Paired"
                battery_str = ""
                if device.get("battery") is not None:
                    battery_str = f" (Battery: {device['battery']}%)"
                device_summaries.append(f"  - {device['name']}: {status}{battery_str}")

            findings.append(
                Finding(
                    title=f"Your paired Bluetooth devices ({paired_count})",
                    description=(
                        f"Current Bluetooth status:\n" + "\n".join(device_summaries)
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "paired_devices_list",
                        "devices": bt_info["paired_devices"],
                    },
                )
            )

        # Add INFO finding for Bluetooth firmware version if available
        if bt_info.get("firmware_version"):
            findings.append(
                Finding(
                    title=f"Bluetooth firmware version: {bt_info['firmware_version']}",
                    description=(
                        f"Bluetooth controller firmware version: {bt_info['firmware_version']}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "firmware_version",
                        "version": bt_info["firmware_version"],
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "profiler_error":
                actions.append(
                    Action(
                        title="Bluetooth diagnostics unavailable",
                        description=(
                            "Unable to retrieve Bluetooth information. "
                            "Try restarting your Mac or checking System Preferences."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "bluetooth_off_with_devices":
                actions.append(
                    Action(
                        title="Enable Bluetooth",
                        description=(
                            "To use your paired Bluetooth devices, enable Bluetooth in "
                            "System Settings > Bluetooth. Click the Bluetooth menu and "
                            "select 'Turn On Bluetooth'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "bluetooth_off":
                actions.append(
                    Action(
                        title="Bluetooth is off",
                        description=(
                            "Bluetooth is currently disabled. "
                            "You can enable it in System Settings > Bluetooth if needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "too_many_paired_devices":
                count = finding.data.get("paired_count", 0)
                actions.append(
                    Action(
                        title="Remove unused Bluetooth devices",
                        description=(
                            f"You have {count} paired devices, which exceeds the "
                            "recommended limit of 15. To remove a device: "
                            "1. Go to System Settings > Bluetooth\n"
                            "2. Find the device you want to remove\n"
                            "3. Click the gear icon and select 'Remove'"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "low_battery":
                device_name = finding.data.get("device_name")
                actions.append(
                    Action(
                        title=f"Charge {device_name}",
                        description=(
                            f"The battery of '{device_name}' is low. "
                            "Please charge the device to restore functionality."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "stale_devices":
                devices = finding.data.get("devices", [])
                devices_str = ", ".join(devices)
                actions.append(
                    Action(
                        title=f"Remove stale devices: {devices_str}",
                        description=(
                            f"These devices are paired but unused: {devices_str}. "
                            "To remove them: "
                            "1. Go to System Settings > Bluetooth\n"
                            "2. Find each device in the list\n"
                            "3. Click the gear icon and select 'Remove'\n"
                            "This will improve Bluetooth connection stability."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "paired_devices_list":
                actions.append(
                    Action(
                        title="Paired devices overview",
                        description=(
                            "This is an informational summary of your paired Bluetooth "
                            "devices. All listed devices are available for use."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "firmware_version":
                actions.append(
                    Action(
                        title="Bluetooth firmware information",
                        description=(
                            "This is your Bluetooth controller's firmware version. "
                            "It is informational only."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_system_profiler(self) -> str:
        """Run system_profiler SPBluetoothDataType and return output."""
        try:
            result = subprocess.run(
                ["system_profiler", "SPBluetoothDataType"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=60,
            )
            if result.returncode != 0:
                return ""
            return result.stdout
        except (OSError, subprocess.SubprocessError):
            return ""


def _parse_system_profiler(output: str) -> dict:
    """Parse system_profiler SPBluetoothDataType output (macOS 12+ layout).

        Bluetooth:
              Bluetooth Controller:
                  State: On
                  Firmware Version: 23.3.567.4018
              Connected:
                  <device name>:
                      Address: ...
                      Battery Level: 85%
              Not Connected:
                  <device name>:
                      Address: ...
    """
    info = {
        "powered_on": None,  # None = the report didn't say
        "paired_devices": [],
        "firmware_version": None,
    }

    def indent(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    section = None  # "controller" | "connected" | "not_connected" | None
    section_indent = None
    device_indent = None
    current = None
    batteries: list[int] = []

    def close_device():
        nonlocal current, batteries
        if current is not None:
            current["battery"] = min(batteries) if batteries else None
            info["paired_devices"].append(current)
        current = None
        batteries = []

    for raw in output.splitlines():
        if not raw.strip():
            continue
        ind = indent(raw)
        text = raw.strip()

        if section_indent is not None and ind <= section_indent and text.endswith(":"):
            close_device()
            section = None
        if section is None:
            label = text.rstrip(":")
            if text.endswith(":") and label == "Bluetooth Controller":
                section, section_indent = "controller", ind
            elif text.endswith(":") and label == "Connected":
                section, section_indent, device_indent = "connected", ind, None
            elif text.endswith(":") and label == "Not Connected":
                section, section_indent, device_indent = "not_connected", ind, None
            continue

        if section == "controller":
            key, _, value = text.partition(":")
            value = value.strip()
            if key == "State":
                info["powered_on"] = value.lower() == "on"
            elif key == "Firmware Version" and value and not info["firmware_version"]:
                info["firmware_version"] = value
            continue

        # Device sections: a device header is "<name>:" one level below the section
        if device_indent is None:
            device_indent = ind
        if ind == device_indent and text.endswith(":"):
            close_device()
            current = {
                "name": text[:-1].strip(),
                "connected": section == "connected",
                "battery": None,
                "last_connected": None,
            }
            continue
        if current is not None:
            m = re.match(r"(?:Left |Right |Case )?Battery Level:\s*(\d+)%", text)
            if m:
                batteries.append(int(m.group(1)))
    close_device()
    return info
