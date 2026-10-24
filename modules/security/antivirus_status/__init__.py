import subprocess
from pathlib import Path
from datetime import datetime, timedelta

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

# Common third-party AV applications to check for
THIRD_PARTY_AV_APPS = {
    "Malwarebytes": {"bundle_id": "com.malwarebytes.Malwarebytes", "process": "malwarebytes"},
    "Norton": {"bundle_id": "com.symantec.norton", "process": "Norton"},
    "Avast": {"bundle_id": "com.avast.macos", "process": "Avast"},
    "Sophos": {"bundle_id": "com.sophos.endpoint", "process": "Sophos"},
    "CrowdStrike": {"bundle_id": "com.crowdstrike.falconsensor", "process": "falcon"},
    "SentinelOne": {"bundle_id": "com.sentinelone.agent", "process": "SentinelOne"},
}

# XProtect and MRT plist paths
XPROTECT_INFO_PLIST = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
# Where these live on macOS 13+ (the Remediator scanners are inside XProtect.app; MRT.app
# moved under /Library/Apple). The older locations are tried as a fallback.
XPROTECT_REMEDIATOR_INFO_PLISTS = [
    "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist",
    "/Library/Apple/System/Library/CoreServices/XProtect Remediator.bundle/Contents/Info.plist",
]
MRT_INFO_PLISTS = [
    "/Library/Apple/System/Library/CoreServices/MRT.app/Contents/Info.plist",
    "/System/Library/CoreServices/MRT.app/Contents/Info.plist",
]


class Module(ModuleBase):
    name = "antivirus_status"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 56
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.antivirus_status.xprotect_remediator",
        "security.antivirus_status.mrt",
        "security.antivirus_status.third_party_av",
        "security.antivirus_status.av_not_running",
        "security.antivirus_status.no_third_party_av",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check XProtect Remediator version
        xprotect_remediator_version = self._get_xprotect_remediator_version()
        findings.append(
            Finding(
                title=(
                    f"Apple's malware cleanup tool: {'found' if xprotect_remediator_version else 'not found'}"
                ),
                description=(
                    f"XProtect Remediator (malware remediation tool) is "
                    f"{'installed' if xprotect_remediator_version else 'not detected'}. "
                    f"{'Version: ' + xprotect_remediator_version if xprotect_remediator_version else 'Not found at the usual locations.'}"
                ),
                severity=Severity.INFO,
                category=self.category,
                code="security.antivirus_status.xprotect_remediator",
                data={"check": "xprotect_remediator", "version": xprotect_remediator_version},
            )
        )

        # Check MRT version
        mrt_version = self._get_mrt_version()
        findings.append(
            Finding(
                title=(
                    f"Apple's malware removal tool: {'found' if mrt_version else 'not found'}"
                ),
                description=(
                    f"MRT is Apple's Malware Removal Tool, a background process that "
                    f"{'is installed' if mrt_version else 'was not detected'}. "
                    f"{'Version: ' + mrt_version if mrt_version else 'Not found at the usual locations.'}"
                ),
                severity=Severity.INFO,
                category=self.category,
                code="security.antivirus_status.mrt",
                data={"check": "mrt", "version": mrt_version},
            )
        )

        # Check for third-party AV installations
        detected_av = self._detect_third_party_av()
        if detected_av:
            av_list = ", ".join(detected_av.keys())
            findings.append(
                Finding(
                    title=f"Extra antivirus software installed: {av_list}",
                    description=(
                        f"The following third-party antivirus/anti-malware applications are installed: "
                        f"{av_list}. These provide additional protection beyond macOS built-in tools."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.antivirus_status.third_party_av",
                    data={"check": "third_party_av", "applications": list(detected_av.keys())},
                )
            )

            # Check if detected AV is running
            for av_name, av_info in detected_av.items():
                is_running = self._is_process_running(av_info["process"])
                if not is_running:
                    findings.append(
                        Finding(
                            title=f"Your antivirus {av_name} is installed but not running",
                            description=(
                                f"{av_name} is on your Mac, but it isn't currently active. "
                                "This means your computer may not be protected against "
                                "new threats right now.\n\n"
                                f"What to do: Open the {av_name} app to start it, or check "
                                "System Settings > General > Login Items & Extensions to make sure "
                                "it is set to launch at startup."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            code="security.antivirus_status.av_not_running",
                            data={"check": "av_not_running", "av_name": av_name},
                        )
                    )
        else:
            findings.append(
                Finding(
                    title="No extra antivirus software found",
                    description=(
                        "No common third-party antivirus applications were detected. "
                        "macOS has its own built-in protection (XProtect); this check does not "
                        "test whether it is running."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.antivirus_status.no_third_party_av",
                    data={"check": "no_third_party_av"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "av_not_running":
                av_name = finding.data.get("av_name")
                actions.append(
                    Action(
                        title=f"Start {av_name} protection",
                        description=(
                            f"Open {av_name} from Applications or check System Settings > General > Login Items "
                            f"to ensure {av_name} starts automatically at boot. Verify its real-time protection is enabled."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
        return FixResult(module_name=self.name, actions=actions)

    @staticmethod
    def _read_bundle_version(plists: list[str]) -> str | None:
        """First CFBundleShortVersionString found among the given Info.plist paths."""
        for plist in plists:
            try:
                result = subprocess.run(
                    ["defaults", "read", plist, "CFBundleShortVersionString"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    stdin=subprocess.DEVNULL,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            version = result.stdout.strip() if result.returncode == 0 else ""
            if version:
                return version
        return None

    def _get_xprotect_remediator_version(self) -> str | None:
        return self._read_bundle_version(XPROTECT_REMEDIATOR_INFO_PLISTS)

    def _get_mrt_version(self) -> str | None:
        return self._read_bundle_version(MRT_INFO_PLISTS)

    def _detect_third_party_av(self) -> dict[str, dict]:
        """
        Detect installed third-party antivirus applications.
        Returns a dict mapping AV name to its info (bundle_id, process name).
        """
        detected = {}
        for av_name, av_info in THIRD_PARTY_AV_APPS.items():
            if self._is_app_installed(av_name):
                detected[av_name] = av_info
        return detected

    @staticmethod
    def _application_dirs() -> list[Path]:
        return [Path("/Applications"), Path.home() / "Applications"]

    def _is_app_installed(self, app_name: str) -> bool:
        """
        Check if an application is installed in /Applications or ~/Applications.
        """
        # Spotlight can be off or incomplete, so also look in the Applications folders.
        for apps in self._application_dirs():
            try:
                if any(
                    p.name.lower().startswith(app_name.lower()) and p.suffix == ".app"
                    for p in apps.iterdir()
                ):
                    return True
            except OSError:
                pass
        try:
            # Use mdfind to search for the application
            result = subprocess.run(
                [
                    "mdfind",
                    f"kMDItemKind == 'Application' && kMDItemDisplayName == '{app_name}*'",
                ],
                capture_output=True,
                text=True,
                timeout=3,
            )
            return result.returncode == 0 and len(result.stdout.strip()) > 0
        except (OSError, subprocess.TimeoutExpired):
            # Fall back to checking /Applications directory
            try:
                result = subprocess.run(
                    ["ls", "/Applications"],
                    capture_output=True,
                    text=True,
                )
                if result.returncode == 0:
                    return app_name.lower() in result.stdout.lower()
            except OSError:
                pass
            return False

    def _is_process_running(self, process_name: str) -> bool:
        """
        Check if a process is currently running via pgrep.
        """
        try:
            result = subprocess.run(
                ["pgrep", "-i", process_name],
                capture_output=True,
                text=True,
            )
            return result.returncode == 0
        except OSError:
            return False
