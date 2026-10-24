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
    name = "usb_devices_check"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "3s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get USB info from system_profiler
        system_profiler_output = self._run_system_profiler()
        if not system_profiler_output:
            findings.append(
                Finding(
                    title="We couldn't list your USB devices",
                    description=(
                        "The check that lists USB devices didn't run, so they weren't "
                        "checked. That isn't the same as everything being fine."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "profiler_error"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        devices = _parse_usb_devices(system_profiler_output)

        if not devices:
            findings.append(
                Finding(
                    title="No USB devices detected",
                    description=(
                        "No USB devices are currently connected to this Mac."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "no_devices"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # List all connected devices
        device_list = _format_device_list(devices)
        findings.append(
            Finding(
                title=f"Connected USB devices ({len(devices)})",
                description=device_list,
                severity=Severity.INFO,
                category=self.category,
                data={"check": "device_list", "device_count": len(devices)},
            )
        )

        # Check for devices in error state or not recognized
        for device in devices:
            if device.get("error_state"):
                findings.append(
                    Finding(
                        title=(
                            f"USB device not recognized: {device.get('product', 'Unknown')}"
                        ),
                        description=(
                            f"Your Mac is having trouble talking to the USB device '{device.get('product', 'Unknown')}'. "
                            "It is currently in an error state, which usually means a "
                            "loose connection or a power issue.\n\n"
                            "What to do: Unplug the device and plug it back in. If that "
                            "doesn't work, try a different USB port on your Mac. If it "
                            "still fails, try the device on another computer to see if "
                            "the device itself is broken."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "device_error",
                            "product": device.get("product"),
                            "location": device.get("location"),
                        },
                    )
                )

        # Check for USB hubs with too many devices
        hubs_by_location = {}
        for device in devices:
            if device.get("is_hub"):
                hub_id = device.get("location", "unknown")
                if hub_id not in hubs_by_location:
                    hubs_by_location[hub_id] = {
                        "hub": device,
                        "device_count": 0,
                        "children": [],
                    }

        # Count devices attached to each hub using parent_location
        for device in devices:
            parent_loc = device.get("parent_location")
            if parent_loc and parent_loc in hubs_by_location:
                hubs_by_location[parent_loc]["device_count"] += 1
                hubs_by_location[parent_loc]["children"].append(device)

        for hub_id, hub_info in hubs_by_location.items():
            device_count = hub_info["device_count"]
            if device_count > 4:
                hub_name = hub_info["hub"].get("product", "USB Hub")
                device_list_str = ", ".join(
                    d.get("product", "Unknown") for d in hub_info["children"]
                )
                findings.append(
                    Finding(
                        title=f"USB hub overloaded: {hub_name} ({device_count} devices)",
                        description=(
                            f"Your USB hub '{hub_name}' has {device_count} devices connected "
                            "to it. Hubs usually work best with 4 or fewer devices. Too "
                            "many can cause power issues, "
                            "leading to devices disconnecting or failing. Devices connected: "
                            f"{device_list_str}.\n\n"
                            "What to do: Try using a powered USB hub (one with its own "
                            "power adapter) or move some devices to a different hub or "
                            "port."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "hub_overload",
                            "hub_name": hub_name,
                            "device_count": device_count,
                            "location": hub_id,
                        },
                    )
                )

        # Check for USB 2.0 devices that could benefit from USB 3.0
        # USB 2.0 devices have "480 Mb/s" or "High-Speed" in their speed spec
        # but don't have "5 Gb/s" or "10 Gb/s" (USB 3.x)
        usb2_devices = [
            d
            for d in devices
            if (
                ("480 Mb/s" in d.get("speed", "") or "High-Speed" in d.get("speed", ""))
                and "5 Gb/s" not in d.get("speed", "")
                and "10 Gb/s" not in d.get("speed", "")
                and not d.get("is_hub")
            )
        ]
        if usb2_devices:
            usb2_list = ", ".join(d.get("product", "Unknown") for d in usb2_devices)
            findings.append(
                Finding(
                    title=f"USB 2.0 devices detected ({len(usb2_devices)})",
                    description=(
                        f"The following USB 2.0 devices are connected: {usb2_list}. "
                        "If these are high-bandwidth devices (external drives, video capture), "
                        "consider replacing with USB 3.0/3.1 versions for faster speeds."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "usb2_devices",
                        "count": len(usb2_devices),
                        "devices": usb2_list,
                    },
                )
            )

        # Check for devices drawing excessive bus power
        high_power_devices = [
            d for d in devices if d.get("power_required", 0) > 400
        ]
        if high_power_devices:
            for device in high_power_devices:
                findings.append(
                    Finding(
                        title=(
                            f"High-power USB device: {device.get('product', 'Unknown')} "
                            f"({device.get('power_required')}mA)"
                        ),
                        description=(
                            f"'{device.get('product', 'Unknown')}' requires "
                            f"{device.get('power_required')}mA of bus power. "
                            "Connecting multiple high-power devices may exceed available "
                            "power on unpowered hubs. If the device disconnects, try: "
                            "(1) Use a powered USB hub, "
                            "(2) Connect to a direct USB port on the Mac, "
                            "(3) Disconnect other high-power devices."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "high_power_device",
                            "product": device.get("product"),
                            "power_required": device.get("power_required"),
                            "location": device.get("location"),
                        },
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "no_devices":
                actions.append(
                    Action(
                        title="No USB devices connected",
                        description=(
                            "No USB devices are currently connected. "
                            "If you expect to see USB devices, check your connections "
                            "and try plugging in the device again."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "device_error":
                product = finding.data.get("product", "Unknown Device")
                actions.append(
                    Action(
                        title=f"Troubleshoot unrecognized device: {product}",
                        description=(
                            f"Device '{product}' is not recognized by macOS. "
                            "Try these steps in order:\n"
                            "1. Disconnect the device\n"
                            "2. Reconnect to a different USB port\n"
                            "3. Restart your Mac\n"
                            "4. If it's a hub, try connecting a device directly to the Mac\n"
                            "5. Check the manufacturer's website for macOS drivers\n"
                            "6. If still not recognized, the device may have a hardware issue"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "hub_overload":
                hub_name = finding.data.get("hub_name", "Unknown Hub")
                device_count = finding.data.get("device_count", 0)
                actions.append(
                    Action(
                        title=f"Resolve USB hub overload: {hub_name} ({device_count} devices)",
                        description=(
                            f"The hub '{hub_name}' has {device_count} devices connected. "
                            "To resolve power and stability issues:\n"
                            "1. Use a powered USB hub (5V, 2A minimum)\n"
                            "2. Disconnect non-essential devices\n"
                            "3. Prioritize power-hungry devices (external drives) to powered hubs\n"
                            "4. Distribute devices across multiple ports on your Mac\n"
                            "5. Test stability after reducing the number of devices"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "device_list":
                count = finding.data.get("device_count", 0)
                actions.append(
                    Action(
                        title=f"Connected USB devices: {count} detected",
                        description=(
                            f"System has {count} USB device(s) connected. "
                            "Review the list above to ensure all devices are recognized "
                            "and functioning properly. If any device is misbehaving, "
                            "try disconnecting and reconnecting it."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "usb2_devices":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"USB 2.0 devices in use ({count} detected)",
                        description=(
                            f"You have {count} USB 2.0 device(s). "
                            "These are backward compatible but significantly slower than USB 3.0+. "
                            "If you regularly transfer large files, consider upgrading to "
                            "USB 3.0 or 3.1 versions for 10-40x faster speeds."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "high_power_device":
                product = finding.data.get("product", "Unknown")
                power = finding.data.get("power_required", 0)
                actions.append(
                    Action(
                        title=f"High-power device guidance: {product} ({power}mA)",
                        description=(
                            f"The device '{product}' draws {power}mA of power. "
                            "If it frequently disconnects or isn't recognized:\n"
                            "1. Use a powered USB hub instead of bus power\n"
                            "2. Connect directly to your Mac's USB port (not through a hub)\n"
                            "3. Check if the device needs external power (check manual)\n"
                            "4. Try a different USB cable if available"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "profiler_error":
                actions.append(
                    Action(
                        title="USB diagnostics unavailable",
                        description=(
                            "Could not retrieve USB information from system_profiler. "
                            "This is typically a temporary issue. Restart your Mac or try again. "
                            "If the problem persists, your USB subsystem may need service."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_system_profiler(self) -> str:
        """USB report from system_profiler, or "" when it could not be read.

        macOS 26 prints nothing for ``SPUSBDataType`` even with devices
        attached; ``SPUSBHostDataType`` lists them. Older macOS only has the
        former, so both are tried.
        """
        for data_type in ("SPUSBHostDataType", "SPUSBDataType"):
            try:
                result = subprocess.run(
                    ["system_profiler", data_type],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    stdin=subprocess.DEVNULL,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout
        return ""


_FIELD_HEADER = re.compile(r"^(.+?):\s*$")
_FIELD_VALUE = re.compile(r"^([^:]+?):\s+(.+)$")


def _parse_usb_devices(output: str) -> list[dict]:
    """Parse system_profiler's USB report (SPUSBHostDataType or the older
    SPUSBDataType) into devices.

    Both print a tree: a line ending in ":" is a bus or a device, indented
    under its parent, followed by its ``Key: value`` lines. A device is a
    header with a USB Product ID; buses ("USB 3.1 Bus:") are not devices.
    """
    nodes: list[dict] = []
    stack: list[dict] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        text = line.strip()
        header = _FIELD_HEADER.match(text)
        if header:
            node = {"name": header.group(1), "indent": indent, "fields": {}, "parent": None}
            while stack and stack[-1]["indent"] >= indent:
                stack.pop()
            if stack:
                node["parent"] = stack[-1]
            stack.append(node)
            nodes.append(node)
            continue
        value = _FIELD_VALUE.match(text)
        if value and stack:
            stack[-1]["fields"][value.group(1).strip()] = value.group(2).strip()

    def is_device(node: dict) -> bool:
        fields = node["fields"]
        # Buses never carry a USB Product ID, so the field alone tells them
        # apart; the name is supplied by the device and proves nothing.
        return "USB Product ID" in fields or "Product ID" in fields

    device_nodes = [n for n in nodes if is_device(n)]
    devices: list[dict] = []
    by_node: dict[int, dict] = {}
    for node in device_nodes:
        fields = node["fields"]
        location = ""
        match = re.search(r"0x[0-9a-f]+", fields.get("Location ID", ""), re.IGNORECASE)
        if match:
            location = match.group(0)
        power = 0
        if "Current Required (mA)" in fields:
            try:
                power = int(fields["Current Required (mA)"])
            except ValueError:
                power = 0
        else:
            allocated = re.search(r"\((\d+)\s*mA\)", fields.get("Power Allocated", ""))
            if allocated:
                power = int(allocated.group(1))
        available = 0
        try:
            available = int(fields.get("Current Available (mA)", "0"))
        except ValueError:
            available = 0
        name = node["name"]
        lowered_values = " ".join(fields.values()).lower()
        device = {
            "product": name,
            "speed": fields.get("Link Speed") or fields.get("Speed", ""),
            "location": location,
            "power_required": power,
            "power_available": available,
            "manufacturer": fields.get("Manufacturer", ""),
            "error_state": "(Error)" in name or "not recognized" in lowered_values,
            "is_hub": "hub" in name.lower(),
            "parent_location": None,
        }
        devices.append(device)
        by_node[id(node)] = device

    # A device's parent hub is its nearest enclosing device, if that is a hub.
    for node in device_nodes:
        parent = node["parent"]
        while parent is not None and id(parent) not in by_node:
            parent = parent["parent"]
        if parent is not None and by_node[id(parent)]["is_hub"]:
            by_node[id(node)]["parent_location"] = by_node[id(parent)]["location"]

    return devices


def _format_device_list(devices: list[dict]) -> str:
    """Format device list into a readable string."""
    lines = []
    for i, device in enumerate(devices, 1):
        product = device.get("product", "Unknown")
        speed = device.get("speed", "Unknown speed")
        power = device.get("power_required", 0)
        manufacturer = device.get("manufacturer", "")

        device_type = "Hub" if device.get("is_hub") else "Device"
        mfg_str = f" ({manufacturer})" if manufacturer else ""

        power_str = f", {power}mA" if power > 0 else ""
        line = f"{i}. {product}{mfg_str} - {speed}{power_str} [{device_type}]"
        lines.append(line)

    return "\n".join(lines) if lines else "No USB devices found"
