import subprocess
import json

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

# Thresholds
MIN_PAGEFILE_SIZE_MB = 0  # Disabled flag
LOW_DISK_THRESHOLD_PERCENT = 10  # Warning if pagefile drive is <10% free


class Module(ModuleBase):
    name = "win_pagefile"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        pagefile_info = self._get_pagefile_info()
        total_ram_mb = profile.ram_bytes // (1024 * 1024)

        findings = []

        if pagefile_info is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows did not report its paging file settings, so the pagefile "
                    "was not checked."
                ),
            )

        pagefile_settings = pagefile_info.get("settings", {})
        pagefile_usage = pagefile_info.get("usage", {})

        # No paging file in use at all
        if pagefile_settings.get("disabled", False):
            findings.append(
                Finding(
                    title="Your computer's extra memory (pagefile) is turned off",
                    description=(
                        "Your computer uses a file on your hard drive as extra memory "
                        "when your physical RAM runs out. Windows reports no such file "
                        "in use right now.\n\n"
                        "This means that if you open too many programs at once, your computer "
                        "might freeze or crash because it runs out of memory.\n\n"
                        "What to do: Type 'Advanced system settings' in the Start menu, "
                        "then choose Performance Settings > Advanced > Virtual memory > "
                        "Change, and tick 'Automatically manage paging file size for all "
                        "drives'."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"type": "pagefile_disabled"},
                )
            )
        else:
            # Current size of the paging file in MB (what Windows has allocated)
            pagefile_size_mb = pagefile_settings.get("size_mb", 0)
            pagefile_location = pagefile_settings.get("location", "Unknown")
            manual_max_mb = pagefile_settings.get("manual_max_mb")

            # A system-managed pagefile (the default) sizes itself, so only a
            # manually set maximum below RAM on a small machine is worth a note.
            if (
                total_ram_mb < 8192
                and manual_max_mb is not None
                and 0 < manual_max_mb < total_ram_mb
            ):
                findings.append(
                    Finding(
                        title=(
                            f"Your extra memory file is set smaller than your RAM ({manual_max_mb}MB "
                            f"vs {total_ram_mb}MB)"
                        ),
                        description=(
                            f"Your computer has {total_ram_mb}MB of physical memory, but "
                            f"someone set the maximum size of its extra memory file to {manual_max_mb}MB.\n\n"
                            "On computers with less than 8GB of RAM, a small fixed limit "
                            "can make programs crash when memory runs low.\n\n"
                            "What to do: Type 'Advanced system settings' in the Start menu, "
                            "then choose Performance Settings > Advanced > Virtual memory > "
                            "Change, and tick 'Automatically manage paging file size for all "
                            "drives'."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "type": "pagefile_too_small",
                            "pagefile_mb": manual_max_mb,
                            "ram_mb": total_ram_mb,
                        },
                    )
                )

            # Check disk space where pagefile is located
            pagefile_drive_free_percent = pagefile_settings.get(
                "drive_free_percent", None
            )
            if (
                pagefile_drive_free_percent is not None
                and pagefile_drive_free_percent < LOW_DISK_THRESHOLD_PERCENT
            ):
                findings.append(
                    Finding(
                        title=(
                            "The drive holding your extra memory file is almost full "
                            f"({pagefile_location})"
                        ),
                        description=(
                            f"The drive where your extra memory file lives ({pagefile_location}) "
                            f"has only {pagefile_drive_free_percent}% free space.\n\n"
                            "Your computer needs free space on this drive to expand the "
                            "extra memory file when needed. If the drive is too full, "
                            "the computer may crash or become very slow.\n\n"
                            "What to do: Open File Explorer, click on the drive shown "
                            "above, and look for large files you no longer need. You "
                            "can also go to Settings > System > Storage to see what is "
                            "taking up space and remove unnecessary items."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "type": "pagefile_drive_full",
                            "location": pagefile_location,
                            "free_percent": pagefile_drive_free_percent,
                        },
                    )
                )

            # Info: Report pagefile status
            pagefile_usage_percent = pagefile_usage.get("usage_percent", 0)
            findings.append(
                Finding(
                    title="Pagefile status",
                    description=(
                        f"Pagefile: {pagefile_location}, "
                        f"Size: {pagefile_size_mb}MB, "
                        f"Current usage: {pagefile_usage_percent}%. "
                        f"RAM: {total_ram_mb}MB."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "pagefile_status",
                        "location": pagefile_location,
                        "size_mb": pagefile_size_mb,
                        "usage_percent": pagefile_usage_percent,
                        "ram_mb": total_ram_mb,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            finding_type = finding.data.get("type")

            if finding_type == "pagefile_disabled":
                actions.append(
                    Action(
                        title="Enable pagefile",
                        description=(
                            "Pagefile is disabled. To re-enable: "
                            "1. Right-click 'This PC' > Properties > Advanced system settings. "
                            "2. Click 'Settings' under Performance. "
                            "3. Go to 'Advanced' tab > 'Virtual Memory' > 'Change'. "
                            "4. Select a drive with free space and set pagefile size."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "pagefile_too_small":
                ram_mb = finding.data.get("ram_mb", 0)
                actions.append(
                    Action(
                        title="Increase pagefile size",
                        description=(
                            f"Pagefile should be at least {ram_mb}MB on this machine. "
                            "To increase: "
                            "1. Right-click 'This PC' > Properties > Advanced system settings. "
                            "2. Click 'Settings' under Performance. "
                            "3. Go to 'Advanced' tab > 'Virtual Memory' > 'Change'. "
                            f"4. Set minimum and maximum to {ram_mb}MB (or 1.5x RAM for flexibility)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "pagefile_drive_full":
                location = finding.data.get("location", "the pagefile drive")
                actions.append(
                    Action(
                        title="Free up disk space",
                        description=(
                            f"The drive containing pagefile ({location}) is nearly full. "
                            "Free up space by: "
                            "1. Deleting unnecessary files or programs. "
                            "2. Running Disk Cleanup (cleanmgr.exe). "
                            "3. Moving pagefile to a different drive if available."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "pagefile_status":
                location = finding.data.get("location", "Unknown")
                size_mb = finding.data.get("size_mb", 0)
                actions.append(
                    Action(
                        title="Pagefile configuration report",
                        description=(
                            f"Pagefile at {location}: {size_mb}MB. "
                            "Monitor usage. If it consistently uses >80% of size, consider increasing it."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_pagefile_info(self) -> dict | None:
        """Paging file facts from one PowerShell query; None if Windows didn't answer.

        Win32_PageFileUsage has a row per paging file in use (size = AllocatedBaseSize,
        in MB). Win32_PageFileSetting only has rows for manually configured files, so
        its absence is the normal system-managed state, not "size 0".
        """
        script = (
            "$ErrorActionPreference = 'Stop'; "
            "$cs = Get-CimInstance Win32_ComputerSystem; "
            "$set = @(Get-CimInstance Win32_PageFileSetting); "
            "$use = @(Get-CimInstance Win32_PageFileUsage); "
            "ConvertTo-Json -Compress -Depth 4 -InputObject ([pscustomobject]@{ "
            "Auto = [bool]$cs.AutomaticManagedPagefile; "
            "Settings = @($set | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; "
            "InitialSize = [int]$_.InitialSize; MaximumSize = [int]$_.MaximumSize } }); "
            "Usage = @($use | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; "
            "CurrentUsage = [int]$_.CurrentUsage; AllocatedBaseSize = [int]$_.AllocatedBaseSize } }) })"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", script],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0 or not result.stdout.strip():
                return None
            data = json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None

        usage_rows = data.get("Usage") or []
        setting_rows = data.get("Settings") or []
        if isinstance(usage_rows, dict):
            usage_rows = [usage_rows]
        if isinstance(setting_rows, dict):
            setting_rows = [setting_rows]

        info = {"settings": {}, "usage": {}}
        if not usage_rows:
            info["settings"] = {"disabled": True}
            return info

        first = usage_rows[0]
        allocated = int(first.get("AllocatedBaseSize") or 0)
        current = int(first.get("CurrentUsage") or 0)
        location = first.get("Name") or "Unknown"
        info["settings"] = {
            "disabled": False,
            "location": location,
            "size_mb": allocated,
            "system_managed": bool(data.get("Auto")),
            "manual_max_mb": None,
        }
        if not data.get("Auto") and setting_rows:
            maximum = int(setting_rows[0].get("MaximumSize") or 0)
            initial = int(setting_rows[0].get("InitialSize") or 0)
            # A configured size of 0 means "let Windows choose", not a size of 0 MB.
            info["settings"]["manual_max_mb"] = maximum or initial or None
        info["usage"] = {
            "usage_percent": int(current / allocated * 100) if allocated > 0 else 0,
        }

        drive_letter = location.split(":")[0] if ":" in location else ""
        if drive_letter.isalpha() and len(drive_letter) == 1:
            try:
                drv = subprocess.run(
                    [
                        "powershell", "-NoProfile", "-Command",
                        f"Get-Volume -DriveLetter {drive_letter} | "
                        "Select-Object SizeRemaining, Size | ConvertTo-Json -Compress",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    stdin=subprocess.DEVNULL,
                )
                if drv.returncode == 0 and drv.stdout.strip():
                    drive_info = json.loads(drv.stdout.strip())
                    if isinstance(drive_info, dict):
                        remaining = drive_info.get("SizeRemaining")
                        total = drive_info.get("Size")
                        if remaining is not None and total and total > 0:
                            info["settings"]["drive_free_percent"] = int(remaining / total * 100)
            except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError):
                pass
        return info
