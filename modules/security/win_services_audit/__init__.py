import subprocess
from pathlib import PureWindowsPath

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

# Known bloatware service names from manufacturers and third parties
BLOATWARE_SERVICES = {
    # HP/Hewlett-Packard
    "hpqvfxs",
    "hpqbam",
    "hpqsrmon",
    "hpqIdleEngine",
    "hpdevmgmt",
    # Dell
    "DellSystemDetect",
    "DellClientManagementService",
    "DellUEMService",
    "DellUEM",
    # Lenovo
    "Lssd",
    "LenovoStatusService",
    "LenovoCompanion",
    # Other common bloatware
    "FastBootDrivers",
    "TDIService",
}

# Folder names (whole path segments) a Windows service should not run from
SUSPICIOUS_PATH_SEGMENTS = {"temp", "tmp", "appdata", "downloads", "users", "%temp%", "%appdata%"}

# Where Microsoft's own services live
MICROSOFT_PATH_MARKERS = (
    "\\microsoft\\", "\\windows defender\\", "\\windowsapps\\", "\\microsoft office\\",
)

# Security services: stopped while set to start automatically is worth a WARNING
SECURITY_SERVICES = {"windefend", "mpssvc", "wscsvc", "bfe", "securityhealthservice", "sense"}

# Known Microsoft/Windows service names
MICROSOFT_SERVICES = {
    "windefend",
    "wuauserv",
    "audiosrv",
    "audiodev",
    "dclocator",
    "dfsrepl",
    "dfsn",
    "dfsr",
    "dhcp",
    "dnscache",
    "eventlog",
    "gpsvc",
    "kdc",
    "lsass",
    "lsm",
    "netbt",
    "netdde",
    "netlogon",
    "netman",
    "nsi",
    "rpcss",
    "samss",
    "spooler",
    "srvsvc",
    "svchost",
    "system",
    "tcpip",
    "termservice",
    "w32time",
    "winmgmt",
    "bits",
    "cryptsvc",
    "ikeext",
    "iphlpsvc",
    "mpssvc",
    "wecsvc",
    "wmiApSrv",
    "wscsvc",
    "wuauserv",
    "nvagent",  # NVIDIA often preinstalled
}

MICROSOFT_VENDORS = {
    "microsoft",
    "windows",
    "intel",
    "broadcom",
    "realtek",
    "amd",
}


class Module(ModuleBase):
    name = "win_services_audit"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.win_services_audit.suspicious_path",
        "security.win_services_audit.excessive_autostart",
        "security.win_services_audit.stopped_autostart",
        "security.win_services_audit.bloatware_detected",
        "security.win_services_audit.non_microsoft_autostart",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get service data from PowerShell
        services_data = self._get_services_data()
        if services_data is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows did not return its list of services, so services were "
                    "not checked."
                ),
            )

        auto_start_services = []
        auto_start_paths = {}
        suspicious_path_services = []
        bloatware_services = []
        stopped_auto_start_services = []

        for service in services_data:
            name = str(service.get("Name") or "").strip()
            display_name = str(service.get("DisplayName") or "").strip()
            status = str(service.get("Status") or "").strip()
            start_type = str(service.get("StartType") or "").strip()
            path = str(service.get("PathName") or "").strip()

            if not name or not start_type:
                continue

            # Check for auto-start services
            is_auto_start = start_type in ("Automatic", "Boot", "System")

            if is_auto_start:
                auto_start_services.append(name)
                auto_start_paths[name] = path

                # Check if it's a known bloatware service
                if name.lower() in {s.lower() for s in BLOATWARE_SERVICES}:
                    bloatware_services.append({
                        "name": name,
                        "display_name": display_name,
                    })

                # Check for suspicious paths
                if path and self._is_suspicious_path(path):
                    suspicious_path_services.append({
                        "name": name,
                        "display_name": display_name,
                        "path": path,
                    })

            # Check for stopped services set to auto-start
            if is_auto_start and status == "Stopped":
                stopped_auto_start_services.append({
                    "name": name,
                    "display_name": display_name,
                })

        # Generate findings

        # Flag WARNING for services running from suspicious locations
        for svc in suspicious_path_services:
            findings.append(
                Finding(
                    title=f"Program '{svc['display_name']}' runs from an unusual location",
                    description=(
                        f"We found a background program named '{svc['display_name']}' "
                        "that starts automatically when you turn on your computer. It "
                        "is stored in a folder that is not a standard place for such "
                        f"programs: {svc['path']}. This is not normal, but it does not "
                        "automatically mean your computer is hacked. It could be a leftover "
                        "from a past installation or a piece of software that moved itself. "
                        "Please check if you recognize this program.\n\n"
                        "What to do: If you don't recognize it, open Services (type "
                        "services.msc in the Start menu), double-click it, and set "
                        "Startup type to Disabled. Don't delete its file; an expert may "
                        "want to look at it."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_services_audit.suspicious_path",
                    data=svc,
                )
            )

        # Third-party = auto-start services that do not run from Windows or Microsoft folders
        non_microsoft_auto_start = [
            n for n in auto_start_services if not self._is_microsoft_path(auto_start_paths.get(n, ""))
        ]

        # A stock Windows install already has 60+ automatic services, so only the
        # ones added by other software are counted.
        if len(non_microsoft_auto_start) > 40:
            findings.append(
                Finding(
                    title=f"Many added programs start automatically ({len(non_microsoft_auto_start)})",
                    description=(
                        f"{len(non_microsoft_auto_start)} background services from software other "
                        "than Windows are set to start every time you turn on your computer. "
                        "That is a lot. It can make your computer take longer to boot up "
                        "and use more battery.\n\n"
                        "What to do: Nothing urgent. Leave services alone unless a "
                        "technical helper suggests a change. For apps, open Task Manager "
                        "(Ctrl+Shift+Esc) > Startup apps and turn off ones you don't use."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_services_audit.excessive_autostart",
                    data={"count": len(non_microsoft_auto_start), "services": non_microsoft_auto_start},
                )
            )

        # Stopped automatic security services stay a WARNING
        stopped_security = [
            svc for svc in stopped_auto_start_services
            if svc["name"].lower() in SECURITY_SERVICES
        ]
        if stopped_security:
            names = ", ".join(svc["name"] for svc in stopped_security)
            findings.append(
                Finding(
                    title=f"A Windows security service is set to start but is off ({names})",
                    description=(
                        f"These Windows security services are set to start automatically but "
                        f"are not running: {names}. Malware sometimes stops them; "
                        "they can also be stopped by another security product or a fault.\n\n"
                        "What to do: Open Windows Security and check for warnings; "
                        "restart the computer; if it persists, run a Microsoft Defender "
                        "Offline scan."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_services_audit.stopped_autostart",
                    data={"count": len(stopped_security), "services": stopped_security, "security": True},
                )
            )
            stopped_auto_start_services = [
                s_ for s_ in stopped_auto_start_services if s_ not in stopped_security
            ]

        # Flag INFO for the other stopped auto-start services
        if stopped_auto_start_services:
            findings.append(
                Finding(
                    title=(
                        f"{len(stopped_auto_start_services)} programs are set to start "
                        "but are currently off"
                    ),
                    description=(
                        f"We found {len(stopped_auto_start_services)} background programs "
                        "that are set to start automatically, but they are currently "
                        "stopped. Many Windows services start, do their job and stop again, "
                        "so this is common; it can also mean a program is missing a file "
                        "it needs or was uninstalled incorrectly. It is likely harmless, "
                        "but it can cause small errors or slow down your computer slightly.\n\n"
                        "What to do: You can usually ignore this. If you want to clean "
                        "it up, open 'Services' (type 'services.msc' in the Start menu), "
                        "find the listed programs, and change their 'Startup type' to "
                        "'Manual'. This stops them from trying to start and failing."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_services_audit.stopped_autostart",
                    data={
                        "count": len(stopped_auto_start_services),
                        "services": stopped_auto_start_services,
                    },
                )
            )

        # Flag INFO listing bloatware services
        if bloatware_services:
            findings.append(
                Finding(
                    title=(
                        f"{len(bloatware_services)} pre-installed app service(s) start "
                        "automatically"
                    ),
                    description=(
                        f"Found {len(bloatware_services)} known bloatware or pre-installed manufacturer service(s) "
                        "set to auto-start. These services consume resources and may not be necessary."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_services_audit.bloatware_detected",
                    data={
                        "count": len(bloatware_services),
                        "services": bloatware_services,
                    },
                )
            )

        # Flag INFO listing non-Microsoft auto-start services
        if non_microsoft_auto_start and not bloatware_services:
            findings.append(
                Finding(
                    title=(
                        f"{len(non_microsoft_auto_start)} added service(s) start "
                        "automatically"
                    ),
                    description=(
                        f"{len(non_microsoft_auto_start)} services set to auto-start run from "
                        "outside the Windows and Microsoft folders. Most are drivers and "
                        "helpers from software you installed. Review them if you do not "
                        "recognise the programs."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_services_audit.non_microsoft_autostart",
                    data={
                        "count": len(non_microsoft_auto_start),
                        "services": non_microsoft_auto_start,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if finding.code == "security.win_services_audit.bloatware_detected":
                services = finding.data.get("services", [])
                for svc in services:
                    name = svc.get("name", "") if isinstance(svc, dict) else svc
                    actions.append(
                        Action(
                            title=f"Disable bloatware service: {name}",
                            description=(
                                f"To disable the service '{name}', open services.msc, "
                                f"find '{name}', right-click and select 'Properties', "
                                "then set 'Startup type' to 'Disabled' and click 'Stop'."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                            data={"service_name": name},
                        )
                    )
        return FixResult(module_name=self.name, actions=actions)

    def _get_services_data(self) -> list[dict] | None:
        """All services in one CIM query; None if Windows didn't answer.

        Win32_Service already holds name, state, start mode and the executable path,
        as text. (Get-Service's Status/StartType are enums that Windows PowerShell 5.1
        writes to JSON as numbers, and one WMI call per service is slow.)
        """
        import json

        script = (
            "ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Service | "
            "ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; "
            "DisplayName = [string]$_.DisplayName; Status = [string]$_.State; "
            "StartType = $(if ([string]$_.StartMode -eq 'Auto') { 'Automatic' } else { [string]$_.StartMode }); "
            "PathName = [string]$_.PathName } })"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", script],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        try:
            data = json.loads(result.stdout)
        except (json.JSONDecodeError, ValueError):
            return None
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return None
        return [d for d in data if isinstance(d, dict)]

    def _is_suspicious_path(self, path: str) -> bool:
        """True if the service's program sits in a temp, downloads, AppData or Users folder.

        Whole path segments are compared, so a name that merely contains "temp"
        (a "Template" folder, say) does not count.
        """
        if not path:
            return False
        p = path.strip().lstrip('"').lower()
        # Only the executable part, not its arguments
        exe = p.split('.exe')[0] + '.exe' if '.exe' in p else p
        segments = [seg for seg in exe.replace("/", "\\").split("\\") if seg]
        return any(seg in SUSPICIOUS_PATH_SEGMENTS for seg in segments[:-1])

    def _is_microsoft_path(self, path: str) -> bool:
        """True if the service program lives under the Windows folder or a Microsoft folder."""
        if not path:
            return True  # driver-type entries without a path: nothing to attribute
        p = path.strip().lstrip('"').lower()
        if self._is_suspicious_path(path):
            return False
        if p.startswith(("c:\\windows\\", "\\systemroot\\", "%systemroot%\\", "system32\\")):
            return True
        return any(marker in p for marker in MICROSOFT_PATH_MARKERS)
