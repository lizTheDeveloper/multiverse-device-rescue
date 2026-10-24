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


class Module(ModuleBase):
    name = "bluetooth_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.bluetooth_audit.paired_devices",
        "security.bluetooth_audit.discoverable_state",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        info = self._read_bluetooth()
        if info is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "This Mac didn't report its Bluetooth details (the system "
                    "report failed, timed out, or lists no Bluetooth chip), so "
                    "paired devices were not checked."
                ),
            )
        discoverable = info["discoverable"] is True
        paired_devices = info["devices"]
        device_count = len(paired_devices)

        # Flag INFO for number of paired devices
        if device_count > 0:
            device_list = ", ".join(paired_devices)
            findings.append(
                Finding(
                    title=f"Bluetooth has {device_count} paired device(s)",
                    description=(
                        f"Paired devices: {device_list}. "
                        "Verify you recognize all paired devices."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.bluetooth_audit.paired_devices",
                    data={
                        "check": "paired_devices",
                        "device_count": device_count,
                        "devices": paired_devices,
                    },
                )
            )

        # Flag WARNING if Bluetooth discoverable is enabled (security risk)
        if discoverable:
            findings.append(
                Finding(
                    title="Your Mac is discoverable by other Bluetooth devices",
                    description=(
                        "Your Mac is currently set to be 'discoverable' over Bluetooth. "
                        "This means other nearby devices can see your computer and attempt "
                        "to connect to it. This is a common setting for pairing new accessories, "
                        "but it is a security risk if left on.\n\n"
                        "What to do: Your Mac is only discoverable while Bluetooth "
                        "settings are open, so close System Settings when you've finished "
                        "pairing."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.bluetooth_audit.discoverable_state",
                    data={"check": "discoverable_state"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "discoverable_state":
                actions.append(
                    Action(
                        title="Disable Bluetooth discoverability",
                        description=(
                            "Your Mac is normally discoverable only while the Bluetooth "
                            "page of System Settings is open. Close System Settings, or "
                            "turn Bluetooth off there if you aren't using it."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "paired_devices":
                actions.append(
                    Action(
                        title="Review paired Bluetooth devices",
                        description=(
                            "Review the list of paired devices. "
                            "Remove any devices you no longer use or do not recognize. "
                            "Go to System Settings > Bluetooth and click the minus icon next to unwanted devices."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _read_bluetooth(self) -> dict | None:
        """Read `system_profiler -json SPBluetoothDataType`.

        Structured layout (macOS 26): one object with "controller_properties"
        ("controller_state", "controller_discoverable": "attrib_on"/"attrib_off")
        and "device_connected" / "device_not_connected" arrays whose items are
        {"<device name>": {...}}. Device names are chosen by whoever made the
        device, so they are only ever read as dictionary keys, never parsed.
        Returns None when the report can't be read or has no controller.
        """
        try:
            result = subprocess.run(
                ["system_profiler", "-json", "SPBluetoothDataType"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=35,
            )
            if result.returncode != 0:
                return None
            data = json.loads(result.stdout)
            entries = data.get("SPBluetoothDataType")
            if not isinstance(entries, list) or not entries:
                return None
            entry = entries[0]
            props = entry.get("controller_properties")
            if not isinstance(props, dict):
                return None
        except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
            return None

        discoverable = {"attrib_on": True, "attrib_off": False}.get(
            props.get("controller_discoverable")
        )
        power_on = {"attrib_on": True, "attrib_off": False}.get(
            props.get("controller_state")
        )
        devices: list[str] = []
        for key in ("device_connected", "device_not_connected"):
            for item in entry.get(key) or []:
                if isinstance(item, dict):
                    devices.extend(str(name) for name in item)
        return {"power_on": power_on, "discoverable": discoverable, "devices": devices}
