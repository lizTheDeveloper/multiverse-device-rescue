import json
import re
import subprocess
from datetime import datetime, timedelta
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
    name = "win_display_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_display_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get display information
        display_info = self._get_display_info()
        if not display_info:
            findings.append(
                Finding(
                    title="We couldn't check your display settings",
                    description=(
                        "The checkup tried to look at your screen settings but the system "
                        "didn't give us the information, so your display was not checked. "
                        "That does not mean something is wrong, and it is not the same "
                        "as 'everything is fine.'\n\n"
                        "What to do: Nothing right now. If you are seeing visual glitches, "
                        "try running the checkup again."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_display_check.couldnt_check",
                    data={"check": "display_info_failed"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Check for multiple monitors
        monitor_count = self._get_monitor_count()
        displays = display_info.get("displays", [])

        # Check for outdated display drivers
        outdated_drivers = []
        for display in displays:
            if display.get("is_outdated_driver") and not _is_inbox_adapter(display.get("name", "")):
                outdated_drivers.append(display)

        if outdated_drivers:
            for driver in outdated_drivers:
                findings.append(
                    Finding(
                        title=f"Your screen driver is old: {driver['name']}",
                        description=(
                            f"The software that controls your screen ({driver['name']}) "
                            f"is dated {driver['driver_date']} (version {driver['driver_version']}). "
                            "Old drivers can cause flickering or slow performance, but "
                            "they are usually not a security risk. This is a routine "
                            "maintenance item.\n\n"
                            "What to do: Open Settings > Windows Update and check for "
                            "updates, or visit your computer manufacturer's website for "
                            "a newer driver."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "outdated_driver",
                            "adapter_name": driver["name"],
                            "driver_version": driver["driver_version"],
                            "driver_date": driver["driver_date"],
                        },
                    )
                )

        # Check for high DPI scaling
        dpi_info = self._get_dpi_scaling()
        if dpi_info and dpi_info.get("scale_percent") and dpi_info["scale_percent"] > 125:
            findings.append(
                Finding(
                    title=f"Your screen scaling is set to {dpi_info['scale_percent']}%",
                    description=(
                        f"Your display is set to {dpi_info['scale_percent']}% scaling. This "
                        "is normal for high-resolution screens, but it can make some "
                        "older apps look blurry.\n\n"
                        "What to do: If apps look fuzzy, open Settings > System > Display "
                        "and lower the 'Scale' slider."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "high_dpi_scaling",
                        "dpi_level": dpi_info["scale_percent"],
                        "dpi": dpi_info["dpi_level"],
                    },
                )
            )

        # Add informational findings about display configuration
        if displays:
            resolution_list = [
                f"{d['name']}: {d['resolution']}"
                for d in displays
                if d.get("resolution")
            ]
            resolution_summary = (
                ", ".join(resolution_list) if resolution_list else "not reported by Windows"
            )

            findings.append(
                Finding(
                    title="Display configuration",
                    description=(
                        f"Display adapters: {len(displays)}. "
                        + (f"Monitors Windows lists: {monitor_count}. " if monitor_count else "")
                        + f"Resolution(s): {resolution_summary}."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "display_config",
                        "adapter_count": len(displays),
                        "monitor_count": monitor_count or 0,
                        "displays": displays,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "outdated_driver":
                adapter_name = finding.data.get("adapter_name", "Unknown")
                actions.append(
                    Action(
                        title=f"Update display driver: {adapter_name}",
                        description=(
                            f"Display driver for '{adapter_name}' is outdated. "
                            "Recommendations: (1) Open Device Manager (devmgmt.msc). "
                            "(2) Expand 'Display adapters'. "
                            f"(3) Right-click '{adapter_name}' and select 'Update driver'. "
                            "(4) Choose 'Search automatically for updated driver software'. "
                            "Alternatively, visit the graphics card manufacturer's website "
                            "(NVIDIA, AMD, or Intel) and download the latest driver directly."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "high_dpi_scaling":
                dpi_level = finding.data.get("dpi_level", 0)
                actions.append(
                    Action(
                        title=f"High DPI scaling ({dpi_level}%)",
                        description=(
                            f"Your display is scaled to {dpi_level}% DPI. "
                            "If you experience blurry text or scaling issues: "
                            "(1) Right-click on the affected application. "
                            "(2) Select 'Properties' -> 'Compatibility'. "
                            "(3) Check 'Disable fullscreen optimizations'. "
                            "(4) Try 'Change high DPI settings' and enable 'Override high DPI scaling behavior'. "
                            "For system-wide changes, go to Settings -> Display -> Scale and layout."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "display_info_failed":
                actions.append(
                    Action(
                        title="Unable to assess display configuration",
                        description=(
                            "The display detection failed. "
                            "Ensure you have Administrator privileges and run the diagnostic again. "
                            "Try running the following in PowerShell (as Administrator): "
                            "Get-CimInstance Win32_VideoController | Select-Object Name, VideoModeDescription"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "display_config":
                monitor_count = finding.data.get("monitor_count", 0)
                actions.append(
                    Action(
                        title="Display configuration is normal",
                        description=(
                            f"All displays are configured properly. "
                            f"Detected {monitor_count} monitor(s) with {finding.data.get('adapter_count', 0)} adapter(s). "
                            "No configuration issues detected."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_display_info(self) -> Optional[dict]:
        """Get display information from PowerShell Get-CimInstance."""
        try:
            ps_cmd = (
                "Get-CimInstance Win32_VideoController | "
                "Select-Object Name, VideoModeDescription, CurrentHorizontalResolution, "
                "CurrentVerticalResolution, CurrentRefreshRate, DriverVersion, "
                "@{N='DriverDate';E={if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd') }}}, "
                "AdapterRAM | ConvertTo-Json"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0 or not result.stdout.strip():
                return None
            return _parse_display_info(result.stdout)
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_monitor_count(self) -> Optional[int]:
        """Number of monitors Windows lists (Win32_DesktopMonitor), or None."""
        try:
            ps_cmd = "@(Get-CimInstance Win32_DesktopMonitor).Count"
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None
            return _parse_monitor_count(result.stdout)
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_dpi_scaling(self) -> Optional[dict]:
        """Get display DPI scaling from registry (HKCU LogPixels; 96 = 100%)."""
        try:
            result = subprocess.run(
                ["reg", "query", "HKCU\\Control Panel\\Desktop", "/v", "LogPixels"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None
            return _parse_dpi_scaling(result.stdout)
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None


def _is_inbox_adapter(name: str) -> bool:
    """Windows' own generic adapters carry old driver dates by design."""
    n = name.lower()
    return n.startswith("microsoft") or "remote" in n or "virtual" in n


def _parse_driver_date(value) -> Optional[datetime]:
    """Understand the date shapes PowerShell/WMI emit.

    ``2023-11-01``, WMI ``20231101000000.000000+000``, and Windows PowerShell 5.1's
    ConvertTo-Json form ``/Date(1698796800000)/``.
    """
    if not value:
        return None
    text = str(value)
    m = re.search(r"Date\((-?\d+)", text)
    if m:
        try:
            return datetime(1970, 1, 1) + timedelta(milliseconds=int(m.group(1)))
        except (OverflowError, OSError, ValueError):
            return None
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", text) or re.match(r"(\d{4})(\d{2})(\d{2})", text)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return None
    return None


def _parse_display_info(json_output: str) -> Optional[dict]:
    """Parse PowerShell JSON output from Get-CimInstance Win32_VideoController."""
    info = {"displays": []}

    if not json_output.strip():
        return info

    try:
        # Handle both single object and array
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        for display in data:
            name = display.get("Name") or "an unnamed display adapter"
            driver_version = display.get("DriverVersion") or "not reported"
            driver_date = display.get("DriverDate", None)
            adapter_ram = display.get("AdapterRAM", 0)

            # Parse resolution
            h_res = display.get("CurrentHorizontalResolution", 0)
            v_res = display.get("CurrentVerticalResolution", 0)
            refresh_rate = display.get("CurrentRefreshRate", 0)

            if h_res and v_res:
                resolution = f"{h_res}x{v_res}"
                if refresh_rate:
                    resolution += f" @ {refresh_rate}Hz"
            else:
                resolution = ""

            # Outdated = more than 2 years old
            driver_dt = _parse_driver_date(driver_date)
            is_outdated = bool(driver_dt) and driver_dt < datetime.now() - timedelta(days=730)
            driver_date = driver_dt.date().isoformat() if driver_dt else None

            info["displays"].append(
                {
                    "name": name,
                    "resolution": resolution,
                    "driver_version": driver_version,
                    "driver_date": driver_date,
                    "adapter_ram": adapter_ram,
                    "is_outdated_driver": is_outdated,
                }
            )

        return info
    except (json.JSONDecodeError, ValueError, KeyError, AttributeError, TypeError):
        return None


def _parse_monitor_count(output: str) -> Optional[int]:
    """Read the count (a bare integer line, or ``Count / ----- / N``); None if absent."""
    for line in (output or "").splitlines():
        if line.strip().isdigit():
            return int(line.strip())
    return None


def _parse_dpi_scaling(output: str) -> Optional[dict]:
    """Parse DPI scaling from registry query output."""
    try:
        # Format is like: "    LogPixels    REG_DWORD    0x78"
        for line in output.split("\n"):
            if "LogPixels" in line:
                parts = line.split()
                for i, part in enumerate(parts):
                    if "0x" in part.lower():
                        hex_value = int(part, 16)
                        if hex_value <= 0:
                            return None
                        # LogPixels is dots per inch; 96 is 100% scaling.
                        return {
                            "dpi_level": hex_value,
                            "scale_percent": round(hex_value * 100 / 96),
                        }
        return None
    except (ValueError, IndexError):
        return None
