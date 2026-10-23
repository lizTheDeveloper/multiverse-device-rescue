import re
import subprocess
from datetime import datetime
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
    name = "win_shadow_copies_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_shadow_copies_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check VSS service status
        vss_running = self._check_vss_service()
        # Stopped is VSS's normal resting state (it starts on demand); only a
        # Disabled start type stops restore points from being made.
        vss_disabled = not vss_running and self._vss_start_disabled()

        # Restore points and the space set aside for them. Both vssadmin
        # commands need administrator rights; None means "couldn't read".
        shadow_info = self._get_shadow_copies()
        storage_info = self._get_shadow_storage()

        # System Restore is on for the system drive when Windows has space
        # reserved for it there (or snapshots already exist).
        if storage_info is not None:
            restore_enabled = storage_info["system_drive_configured"] or bool(
                shadow_info and shadow_info.get("count", 0) > 0
            )
        elif shadow_info is not None and shadow_info.get("count", 0) > 0:
            restore_enabled = True
        else:
            restore_enabled = None  # could not be determined

        if vss_disabled:
            findings.append(
                Finding(
                    title="Windows' restore-point service is switched off",
                    description=(
                        "The Volume Shadow Copy service, which Windows uses to make "
                        "restore points, is set to Disabled, so no new restore points "
                        "can be made. Normally it's set to Manual and starts when it's "
                        "needed. Someone may have switched it off on purpose, and some "
                        "ransomware does this so you can't roll your files back.\n\n"
                        "What to do: Open Services (type services.msc in the Start "
                        "menu), double-click Volume Shadow Copy, set Startup type to "
                        "Manual and click OK."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "vss_disabled"},
                )
            )

        if restore_enabled is None:
            findings.append(
                Finding(
                    title="Couldn't check System Restore",
                    description=(
                        "The list of restore points and the space reserved for them "
                        "could not be read (Windows' vssadmin tool needs administrator "
                        "rights), so System Restore was not checked. That is not the same "
                        "as it being off."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_shadow_copies_check.couldnt_check",
                    data={"check": "restore_unknown"},
                )
            )
        elif restore_enabled is False:
            findings.append(
                Finding(
                    title="System Restore is turned off",
                    description=(
                        "No space is reserved for restore points on your main drive, so "
                        "System Restore is off for it. Some new Windows PCs ship this way. "
                        "With it on you can roll your computer back to an earlier state "
                        "if something goes wrong; it does not replace backups.\n\n"
                        "What to do: Right-click your main drive (C:) in File Explorer, "
                        "select 'Properties', go to the 'System Protection' tab, and click "
                        "'Configure'. Select 'Turn on system protection' and click OK."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "restore_disabled"},
                )
            )

        # Check shadow copy storage allocation
        if storage_info and storage_info.get("percent_allocated") is not None:
            percent_allocated = storage_info.get("percent_allocated", 0)
            # Windows' own default maximum is a few percent, so only a
            # sliver is worth mentioning.
            if percent_allocated == 0:  # Windows prints (0%) below half a percent
                findings.append(
                    Finding(
                        title="Backup storage space is very low",
                        description=(
                            f"Windows is allowed to use only {percent_allocated}% of the drive "
                            "for backup snapshots. "
                            "This is a very small amount. It means Windows can only keep "
                            "a few recent restore points before it has to delete the oldest "
                            "ones to make room. "
                            "If a problem happened a few days ago, you might not have "
                            "a backup from that time to restore from.\n\n"
                            "What to do: Right-click your main drive (C:) in File Explorer, "
                            "select 'Properties', go to the 'System Protection' tab, and "
                            "click 'Configure'. Drag the slider to allocate at least 5-10% "
                            "of your disk space, then click OK."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "small_storage_allocation",
                            "percent_allocated": percent_allocated,
                            "storage_info": storage_info,
                        },
                    )
                )

        # Add informational findings about restore points and shadow copies
        if shadow_info is not None and shadow_info.get("count", 0) > 0:
            count = shadow_info.get("count", 0)
            oldest = shadow_info.get("oldest_date")
            newest = shadow_info.get("newest_date")

            info_msg = f"Found {count} shadow copy/restore point(s). "
            if oldest and newest:
                info_msg += f"Oldest: {oldest}, Newest: {newest}. "
            if storage_info and storage_info.get("max_human"):
                info_msg += f"Space Windows may use: {storage_info['max_human']}."

            findings.append(
                Finding(
                    title=f"Backup snapshots: {count} restore point(s)",
                    description=info_msg,
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "restore_points_available",
                        "count": count,
                        "oldest_date": oldest,
                        "newest_date": newest,
                        "storage_info": storage_info,
                    },
                )
            )
        elif restore_enabled and not any(f.severity != Severity.INFO for f in findings):
            findings.append(
                Finding(
                    title="System Restore is set up",
                    description=(
                        "Windows has space reserved for restore points on your main "
                        "drive. No restore points exist yet."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "vss_healthy"},
                )
            )

        if restore_enabled is None and not any(
            f.data.get("check") == "vss_disabled" for f in findings
        ):
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows' restore-point tools could not be read (they need "
                    "administrator rights), so nothing was checked."
                ),
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "vss_disabled":
                actions.append(
                    Action(
                        title="Enable Volume Shadow Copy Service",
                        description=(
                            "The VSS service is not running. "
                            "To re-enable it: (1) Open Services (services.msc) as Administrator. "
                            "(2) Find 'Volume Shadow Copy' service. (3) Right-click and select 'Start'. "
                            "(4) Set Startup Type to 'Automatic'. "
                            "This will allow Windows to create shadow copies for backups and recovery. "
                            "Note: If a ransomware attack disabled this, investigate the system thoroughly "
                            "before enabling it again."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "restore_disabled":
                actions.append(
                    Action(
                        title="Enable System Restore",
                        description=(
                            "System Restore is disabled. "
                            "To enable it: (1) Right-click the C: drive (or your system drive) > Properties. "
                            "(2) Go to the System Protection tab. (3) Select your drive and click Configure. "
                            "(4) Choose 'Turn on system protection' and adjust the slider to allocate space "
                            "(recommend 5-10% of disk). (5) Click OK. "
                            "This will enable creation of restore points that you can use to revert "
                            "system changes if needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "small_storage_allocation":
                percent = finding.data.get("percent_allocated", 0)
                actions.append(
                    Action(
                        title=f"Increase shadow copy storage allocation (currently {percent}%)",
                        description=(
                            f"Current shadow copy storage is only {percent}% of disk capacity, "
                            "which limits the number of restore points available. "
                            "To increase: (1) Right-click your system drive > Properties. "
                            "(2) Go to System Protection tab > Configure. "
                            "(3) Increase the slider to allocate 5-10% of disk (or more on larger drives). "
                            "(4) Click OK. "
                            "This allows Windows to keep more restore points and gives you better protection "
                            "against data loss."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "restore_points_available":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"Recovery capability available ({count} restore point(s))",
                        description=(
                            f"Your system has {count} shadow copy/restore point(s) available. "
                            "This means you can recover from system problems. "
                            "Best practices: (1) Keep System Restore and VSS enabled. "
                            "(2) Allocate 5-10% of your disk to shadow copies. "
                            "(3) Create manual restore points before major system changes. "
                            "(4) Keep backups in addition to restore points for critical data. "
                            "(5) Monitor VSS and System Restore regularly."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "vss_healthy":
                actions.append(
                    Action(
                        title="System recovery protection is enabled",
                        description=(
                            "VSS and System Restore are properly configured. "
                            "Your system has recovery capability for shadow copies and restore points. "
                            "Continue to: (1) Keep VSS and System Restore enabled. "
                            "(2) Monitor available disk space for restore points. "
                            "(3) Create regular backups for critical data. "
                            "(4) Test restore functionality periodically to ensure it works when needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _vss_start_disabled(self) -> bool:
        """True if 'sc qc VSS' reports a DISABLED start type."""
        try:
            result = subprocess.run(
                ["sc", "qc", "VSS"],
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return False
        return any(
            "START_TYPE" in line and "DISABLED" in line
            for line in (result.stdout or "").splitlines()
        )

    def _check_vss_service(self) -> bool:
        """Check if VSS service is running via 'sc query VSS'."""
        try:
            result = subprocess.run(
                ["sc", "query", "VSS"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode != 0:
                return False
            # Check for RUNNING state in output
            return "RUNNING" in result.stdout
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return False

    def _get_shadow_copies(self) -> Optional[dict]:
        """Get restore-point information via 'vssadmin list shadows' (needs admin)."""
        try:
            result = subprocess.run(
                ["vssadmin", "list", "shadows"],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None

            return _parse_shadow_copies(result.stdout)
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_shadow_storage(self) -> Optional[dict]:
        """Get reserved space via 'vssadmin list shadowstorage' (needs admin)."""
        try:
            result = subprocess.run(
                ["vssadmin", "list", "shadowstorage"],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None

            return _parse_shadow_storage(result.stdout)
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None


def _parse_shadow_copies(output: str) -> Optional[dict]:
    r"""Parse 'vssadmin list shadows'.

    Real output has one block per snapshot::

        Contents of shadow copy set ID: {...}
           Contained 1 shadow copies at creation time: 10/23/2026 10:15:12 AM
              Shadow Copy ID: {...}
                 Original Volume: (C:)\\?\Volume{...}\
                 Shadow Copy Volume: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1

    and "No items found that satisfy the query." when there are none.
    The creation time is written in the PC's own date format.
    """
    info = {"count": 0, "oldest_date": None, "newest_date": None}

    if not output.strip():
        return None
    if "no items found" in output.lower():
        return info

    # Each snapshot has exactly one "Shadow Copy ID:" line ("Shadow Copy Volume:" is the same snapshot).
    info["count"] = len(re.findall(r"^\s*Shadow Copy ID:", output, re.MULTILINE | re.IGNORECASE))

    dates = []
    for m in re.finditer(r"at creation time:\s*(.+)$", output, re.MULTILINE | re.IGNORECASE):
        text = m.group(1).strip()
        parsed = None
        for fmt in ("%m/%d/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%d.%m.%Y %H:%M:%S"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        dates.append((text, parsed))

    if dates:
        if all(p is not None for _, p in dates):
            ordered = sorted(dates, key=lambda d: d[1])
            info["oldest_date"], info["newest_date"] = ordered[0][0], ordered[-1][0]
        else:
            info["oldest_date"], info["newest_date"] = dates[0][0], dates[-1][0]

    return info


def _parse_shadow_storage(output: str) -> Optional[dict]:
    r"""Parse 'vssadmin list shadowstorage'.

    Real output (one association per drive)::

        Shadow Copy Storage association
           For volume: (C:)\\?\Volume{...}\
           Shadow Copy Storage volume: (C:)\\?\Volume{...}\
           Used Shadow Copy Storage space: 1.234 GB (0%)
           Allocated Shadow Copy Storage space: 1.5 GB (0%)
           Maximum Shadow Copy Storage space: 24.99 GB (5%)

    or "No items found that satisfy the query." when System Protection is off
    everywhere. The percentages are shares of the volume's size.
    """
    info = {
        "system_drive_configured": False,
        "max_human": None,
        "percent_allocated": None,
        "associations": 0,
    }

    if not output.strip():
        return None
    if "no items found" in output.lower():
        return info

    blocks = re.split(r"(?=^\s*For volume:)", output, flags=re.MULTILINE | re.IGNORECASE)
    for block in blocks:
        m = re.match(r"\s*For volume:\s*\(([A-Za-z]:)\)", block, re.IGNORECASE)
        if not m:
            continue
        info["associations"] += 1
        if m.group(1).upper() != "C:":
            continue
        info["system_drive_configured"] = True
        mx = re.search(r"Maximum Shadow Copy Storage space:\s*([^\n(]+?)\s*(?:\((\d+)%\))?\s*$", block, re.MULTILINE | re.IGNORECASE)
        if mx:
            info["max_human"] = mx.group(1).strip()
            if mx.group(2) is not None:
                info["percent_allocated"] = int(mx.group(2))
    return info
