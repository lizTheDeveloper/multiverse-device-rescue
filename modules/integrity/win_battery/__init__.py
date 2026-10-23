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
    name = "win_battery"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get battery info from WMI
        battery_info = self._get_battery_info()

        if battery_info is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows did not answer when asked about the battery, so the "
                    "battery was not checked."
                ),
            )

        # Check if battery is installed
        if not battery_info:
            findings.append(
                Finding(
                    title="No battery detected",
                    description=(
                        "Windows reports no battery in this device (for example a desktop PC). "
                        "Battery health checks do not apply."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "no_battery"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Check battery capacity percentage
        design_capacity = battery_info.get("design_capacity")
        full_charge_capacity = battery_info.get("full_charge_capacity")
        capacity_percent = None

        if design_capacity and full_charge_capacity and design_capacity > 0:
            capacity_percent = (full_charge_capacity / design_capacity) * 100

            # Flag if capacity is below 50%
            if capacity_percent < 50:
                findings.append(
                    Finding(
                        title=(
                            f"Your battery holds much less charge than when new ({capacity_percent:.1f}%)"
                        ),
                        description=(
                            f"Your battery can currently hold {capacity_percent:.1f}% "
                            "of its original capacity. This is a significant drop, meaning "
                            "your computer will run out of power much faster than it "
                            "used to.\n\n"
                            "What to do: Consider having the battery replaced by a professional "
                            "to restore your battery life."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "capacity_critical",
                            "capacity_percent": capacity_percent,
                            "full_charge_capacity": full_charge_capacity,
                            "design_capacity": design_capacity,
                        },
                    )
                )
            # Report ageing below 80% (batteries wear out; this is normal)
            elif capacity_percent < 80:
                findings.append(
                    Finding(
                        title=f"Your battery is aging ({capacity_percent:.1f}% capacity)",
                        description=(
                            f"Your battery currently holds {capacity_percent:.1f}% of "
                            "its original capacity. It just means the battery will last "
                            "a bit shorter than it did when new.\n\n"
                            "What to do: Nothing right now. Keep an eye on it, but no "
                            "action is needed unless it drops below 50%."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "capacity_warning",
                            "capacity_percent": capacity_percent,
                            "full_charge_capacity": full_charge_capacity,
                            "design_capacity": design_capacity,
                        },
                    )
                )

        # Current state (charging, on AC, low...). Every status value is a normal
        # state of a working battery, so it is reported, not flagged.
        battery_status = battery_info.get("battery_status")
        status_text = (
            _get_battery_status_text(battery_status) if battery_status is not None else None
        )

        if not any(f.severity != Severity.INFO for f in findings) and not findings:
            if capacity_percent is not None:
                summary = (
                    f"Battery can hold {min(capacity_percent, 100):.1f}% of its design capacity."
                )
            else:
                summary = (
                    "Windows does not report this battery's wear (design vs. current "
                    "capacity), so how much it has aged was not checked."
                )
            if status_text:
                summary += f" Current state: {status_text}."
            findings.append(
                Finding(
                    title="Battery present, no problems reported",
                    description=summary,
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "battery_healthy",
                        "capacity_percent": capacity_percent,
                        "status_text": status_text,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "no_battery":
                actions.append(
                    Action(
                        title="No battery to service",
                        description=(
                            "This device is a desktop PC and does not have a battery. "
                            "No action needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "capacity_critical":
                capacity = finding.data.get("capacity_percent") or 0
                actions.append(
                    Action(
                        title="Battery replacement recommended",
                        description=(
                            f"Battery capacity has degraded to {capacity:.1f}%. "
                            "Contact a qualified technician or your device manufacturer "
                            "for battery replacement. Do not rely on the battery for "
                            "critical work."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "capacity_warning":
                capacity = finding.data.get("capacity_percent") or 0
                actions.append(
                    Action(
                        title="Battery capacity degradation guidance",
                        description=(
                            f"Battery capacity has degraded to {capacity:.1f}% of design capacity. "
                            "Degradation of 10-20% is normal for a 2-3 year old battery. "
                            "When capacity drops below 50%, consider battery service."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "battery_status":
                status_text = finding.data.get("status_text")
                actions.append(
                    Action(
                        title="Battery charging issue",
                        description=(
                            f"Battery status is {status_text}. "
                            "Check that the power adapter is properly connected and functioning. "
                            "If the battery does not charge, consider battery service or "
                            "power adapter replacement."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "battery_healthy":
                actions.append(
                    Action(
                        title="Battery is healthy",
                        description=(
                            "Battery is functioning normally. Continue with regular use and "
                            "monitor battery health over time."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_battery_info(self) -> Optional[dict]:
        """Battery details, {} when there is no battery, None when Windows couldn't be asked.

        Win32_Battery rarely fills DesignCapacity / FullChargeCapacity, so the
        real figures come from the root\\wmi BatteryStaticData and
        BatteryFullChargedCapacity classes when they can be read.
        """
        status_cmd = (
            "$ErrorActionPreference = 'Stop'; "
            "ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Battery | "
            "ForEach-Object { [pscustomobject]@{ BatteryStatus = $_.BatteryStatus; "
            "DesignCapacity = $_.DesignCapacity; FullChargeCapacity = $_.FullChargeCapacity; "
            "EstimatedChargeRemaining = $_.EstimatedChargeRemaining } })"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", status_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        info = _parse_battery_info(result.stdout)
        if not info:
            return info  # None (unparseable) or {} (no battery)

        if not (info.get("design_capacity") and info.get("full_charge_capacity")):
            wmi_cmd = (
                "$ErrorActionPreference = 'Stop'; "
                "$d = @(Get-CimInstance -Namespace root/wmi -ClassName BatteryStaticData | Select-Object -First 1); "
                "$f = @(Get-CimInstance -Namespace root/wmi -ClassName BatteryFullChargedCapacity | Select-Object -First 1); "
                "ConvertTo-Json -Compress -InputObject ([pscustomobject]@{ "
                "Design = $d[0].DesignedCapacity; Full = $f[0].FullChargedCapacity })"
            )
            try:
                r2 = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", wmi_cmd],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    stdin=subprocess.DEVNULL,
                )
                if r2.returncode == 0 and r2.stdout.strip():
                    data = json.loads(r2.stdout)
                    design, full = data.get("Design"), data.get("Full")
                    if isinstance(design, (int, float)) and isinstance(full, (int, float)) and design > 0 and full > 0:
                        info["design_capacity"] = design
                        info["full_charge_capacity"] = full
            except (OSError, subprocess.SubprocessError, TimeoutError, json.JSONDecodeError, AttributeError):
                pass
        return info


def _parse_battery_info(json_output: str) -> Optional[dict]:
    """Parse the Win32_Battery JSON. {} for "[]" (no battery); None if unreadable."""
    if not json_output.strip():
        return None

    try:
        data = json.loads(json_output)
        if isinstance(data, list):
            if not data:
                return {}
            data = data[0]
        if not isinstance(data, dict):
            return None

        def _num(v):
            return v if isinstance(v, (int, float)) and v > 0 else None

        return {
            "battery_status": data.get("BatteryStatus"),
            "design_capacity": _num(data.get("DesignCapacity")),
            "full_charge_capacity": _num(data.get("FullChargeCapacity")),
            "estimated_charge": data.get("EstimatedChargeRemaining"),
        }
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return None


def _get_battery_status_text(status_code: int) -> str:
    """Convert a Win32_Battery BatteryStatus code to text (values from Microsoft's docs)."""
    status_map = {
        1: "discharging",
        2: "on AC power",
        3: "fully charged",
        4: "low",
        5: "critically low",
        6: "charging",
        7: "charging (high)",
        8: "charging (low)",
        9: "charging (critical)",
        10: "state not reported",
        11: "partially charged",
    }
    return status_map.get(status_code, "state not reported")
