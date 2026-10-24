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
    name = "usb_device_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.usb_device_audit.usb_devices",
        "security.usb_device_audit.no_vendor_devices",
        "security.usb_device_audit.storage_devices",
        "security.usb_device_audit.usb_hubs",
        "security.usb_device_audit.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get USB devices
        usb_devices = self._get_usb_devices()
        if usb_devices is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Couldn't read the list of USB devices from this Mac "
                    "(system_profiler gave no answer), so nothing was checked."
                ),
            )
        device_count = len(usb_devices)
        storage_unchecked = self._storage_unchecked

        # Count USB hubs
        hubs = [d for d in usb_devices if d.get("is_hub")]
        hub_count = len(hubs)

        # Find devices with no vendor info
        # (Hubs rarely carry a maker name, so they are not listed here.)
        no_vendor_devices = [
            d for d in usb_devices if not d.get("vendor") and not d.get("is_hub")
        ]

        # Find storage devices
        storage_devices = [d for d in usb_devices if d.get("is_storage")]

        # Flag INFO for total USB devices count
        if device_count > 0:
            device_list = ", ".join(
                f"{d.get('name') or 'unnamed device'} ({d.get('vendor') or 'maker not listed'})"
                for d in usb_devices
            )
            findings.append(
                Finding(
                    title=f"USB devices: {device_count} connected",
                    description=(
                        f"Connected USB devices: {device_list}. "
                        "Review the list to ensure you recognize all connected devices."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.usb_device_audit.usb_devices",
                    data={
                        "check": "usb_devices",
                        "device_count": device_count,
                        "devices": usb_devices,
                    },
                )
            )

        # Flag WARNING for devices with no vendor info
        if no_vendor_devices:
            no_vendor_list = ", ".join(
                d.get("name", "Unknown Device") for d in no_vendor_devices
            )
            findings.append(
                Finding(
                    title=(
                        f"USB device(s) with unknown maker: {len(no_vendor_devices)} device(s)"
                    ),
                    description=(
                        f"Your computer sees {len(no_vendor_devices)} USB device(s) that "
                        f"don't list a maker: {no_vendor_list}. This is common for "
                        "cheap or small-company accessories such as mice, keyboards and "
                        "adapters, and is not a sign of a problem by itself. If you "
                        "recognize these items, they are fine. If you do not recognize "
                        "one, unplug it and ask someone you trust to look at it."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.usb_device_audit.no_vendor_devices",
                    data={
                        "check": "no_vendor_devices",
                        "device_count": len(no_vendor_devices),
                        "devices": no_vendor_devices,
                    },
                )
            )

        if storage_unchecked:
            findings.append(
                Finding(
                    title="Couldn't tell which USB devices are storage drives",
                    description=(
                        "macOS didn't answer when asked which connected devices are "
                        "storage drives, so USB storage wasn't checked. The list of "
                        "devices above is still accurate."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.usb_device_audit.couldnt_check",
                    data={"check": "couldnt_check"},
                )
            )

        # Flag INFO for USB storage devices
        if storage_devices:
            storage_list = ", ".join(
                f"{d.get('name') or 'unnamed device'} ({d.get('vendor') or 'maker not listed'})"
                for d in storage_devices
            )
            findings.append(
                Finding(
                    title=f"USB storage: {len(storage_devices)} found",
                    description=(
                        f"External storage devices: {storage_list}. "
                        "Ensure these devices are from trusted sources."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.usb_device_audit.storage_devices",
                    data={
                        "check": "storage_devices",
                        "device_count": len(storage_devices),
                        "devices": storage_devices,
                    },
                )
            )

        # Flag INFO for USB hubs
        if hub_count > 0:
            hub_list = ", ".join(d.get("name", "Unknown Hub") for d in hubs)
            findings.append(
                Finding(
                    title=f"USB hubs: {hub_count} found",
                    description=(
                        f"USB hubs detected: {hub_list}. "
                        "Hubs are normal. If a device connected through a hub keeps "
                        "disconnecting, a powered hub can help."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.usb_device_audit.usb_hubs",
                    data={
                        "check": "usb_hubs",
                        "hub_count": hub_count,
                        "hubs": hubs,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "usb_devices":
                actions.append(
                    Action(
                        title="Review connected USB devices",
                        description=(
                            "Review the list of connected USB devices and verify you recognize each one. "
                            "Disconnect any devices you no longer use or do not recognize. "
                            "Unknown USB devices can be security risks."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_vendor_devices":
                actions.append(
                    Action(
                        title="Investigate USB devices with unknown vendor",
                        description=(
                            "USB devices with missing vendor information could indicate: "
                            "(1) Rogue or malicious devices, (2) Corrupted device information, "
                            "(3) Uncommon or obscure hardware. "
                            "Disconnect any unfamiliar devices and contact the device manufacturer "
                            "if you believe the vendor information should be present."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "storage_devices":
                actions.append(
                    Action(
                        title="Review USB storage devices",
                        description=(
                            "External USB storage devices should come from trusted sources. "
                            "If you do not recognize a storage device, disconnect it immediately "
                            "to prevent potential data loss or infection. "
                            "Consider enabling FileVault encryption and keeping backups on "
                            "a trusted external drive in a secure location."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "usb_hubs":
                actions.append(
                    Action(
                        title="Review USB hub configuration",
                        description=(
                            "USB hubs are detected. Multiple daisy-chained hubs can cause: "
                            "(1) Power delivery issues, (2) Device connectivity problems, "
                            "(3) Data transfer slowdowns. "
                            "Consider using a single powered USB hub or connecting devices directly to the Mac. "
                            "Avoid daisy-chaining multiple hubs."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_profiler(self, datatype: str) -> str | None:
        try:
            result = subprocess.run(
                ["system_profiler", datatype],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        return result.stdout

    def _get_usb_devices(self) -> list[dict] | None:
        """Get USB devices, or None if the list couldn't be read.

        macOS 26 only answers SPUSBHostDataType (SPUSBDataType prints nothing);
        older macOS only answers SPUSBDataType.
        """
        self._storage_unchecked = False
        out = self._run_profiler("SPUSBHostDataType")
        if out is None:
            out = self._run_profiler("SPUSBDataType")
        if out is None:
            return None
        if "Bus:" in out or "USB Vendor ID:" in out:
            devices = self._parse_usb_host_output(out)
            storage_ids = self._mass_storage_locations()
            if storage_ids is None:
                # Can't tell by class; don't guess from names.
                self._storage_unchecked = True
                for d in devices:
                    d["is_storage"] = False
            else:
                for d in devices:
                    d["is_storage"] = d.get("location_id") in storage_ids
            return devices
        return self._parse_usb_output(out)

    _storage_unchecked = False

    def _mass_storage_locations(self) -> set[int] | None:
        """Location IDs of USB devices with a mass-storage interface (class 8).

        Read from the IOKit tree, where each such interface prints a
        "USB Device Info" line with its device's locationID and bInterfaceClass.
        None if ioreg couldn't be read.
        """
        try:
            result = subprocess.run(
                ["ioreg", "-r", "-c", "IOUSBHostDevice", "-l", "-w0"],
                capture_output=True,
                text=True,
                timeout=20,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        ids: set[int] = set()
        for line in result.stdout.split("\n"):
            if '"USB Device Info"' not in line:
                continue
            if not re.search(r'"bInterfaceClass"=8\b', line):
                continue
            m = re.search(r'"locationID"=(\d+)', line)
            if m:
                ids.add(int(m.group(1)))
        return ids

    def _parse_usb_host_output(self, output: str) -> list[dict]:
        """Parse system_profiler SPUSBHostDataType: buses with nested devices.

        Device headers are "Name:" lines indented 8+ spaces (buses sit at 4).
        """
        devices: list[dict] = []
        current: dict | None = None
        for line in output.split("\n"):
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip())
            text = line.strip()
            if text.endswith(":"):
                if indent >= 8:
                    name = text[:-1]
                    current = {
                        "name": name,
                        "vendor": None,
                        "is_hub": "hub" in name.lower(),
                        "is_storage": False,
                    }
                    devices.append(current)
                else:
                    current = None
                continue
            if current is None or ": " not in text:
                continue
            key, value = text.split(": ", 1)
            value = value.strip()
            if key == "Manufacturer" and value:
                current["vendor"] = value
            elif key == "Serial Number" and value and value != "Not Provided":
                current["serial"] = value
            elif key == "Location ID":
                try:
                    current["location_id"] = int(value.split()[0], 16)
                except (ValueError, IndexError):
                    pass
            elif key == "USB Vendor ID":
                current["vendor_id"] = value
        return devices

    def _parse_usb_output(self, output: str) -> list[dict]:
        """Parse system_profiler SPUSBDataType output."""
        devices = []
        lines = output.split("\n")

        current_device = {}

        for line in lines:
            if not line.strip():
                continue

            # Calculate indentation level
            indent = len(line) - len(line.lstrip())
            line_stripped = line.strip()

            # Detect device headers: lines ending with ":" at indent level 4 (under "Root Hub:")
            # Exclude structural keywords and property names
            if line_stripped.endswith(":") and indent == 4:
                # Skip structural elements and property containers
                # Use exact matching for single-word keywords to avoid partial matches
                skip_keywords = [
                    "Root Hub:", "Storage:", "Mass Storage:", "Removable:", "Capacity:",
                    "Mount Point:", "Extra Operating Current"
                ]
                if not any(kw in line_stripped for kw in skip_keywords):
                    # This is a device header
                    if current_device and current_device.get("name"):
                        devices.append(current_device)
                    current_device = {"name": line_stripped.rstrip(":"), "vendor": None, "is_hub": False, "is_storage": False}

            # Parse device properties (indent level 6+)
            elif current_device and indent >= 6:
                # Parse vendor info
                if "Vendor ID:" in line:
                    # Extract text after "Vendor ID: " which might include vendor name in parentheses
                    parts = line.split("Vendor ID:", 1)
                    if len(parts) == 2:
                        vendor_text = parts[1].strip()
                        # Extract vendor name from parentheses if present
                        if "(" in vendor_text and ")" in vendor_text:
                            vendor_name = vendor_text.split("(")[1].split(")")[0].strip()
                            current_device["vendor"] = vendor_name
                        else:
                            current_device["vendor"] = vendor_text

                elif "Manufacturer:" in line and not current_device.get("vendor"):
                    parts = line.split("Manufacturer:", 1)
                    if len(parts) == 2:
                        current_device["vendor"] = parts[1].strip()

                # Parse serial number
                elif "Serial Number:" in line:
                    parts = line.split("Serial Number:", 1)
                    if len(parts) == 2:
                        current_device["serial"] = parts[1].strip()

                # Detect hubs
                elif "Hub:" in line and "Yes" in line:
                    current_device["is_hub"] = True

                # Detect storage devices
                elif "Mass Storage" in line:
                    current_device["is_storage"] = True

        # Don't forget the last device
        if current_device and current_device.get("name"):
            devices.append(current_device)

        # Filter out empty devices and root hubs that are system components
        devices = [
            d for d in devices
            if d.get("name") and d.get("name").lower() not in ["usb", "root hub"]
        ]

        return devices
