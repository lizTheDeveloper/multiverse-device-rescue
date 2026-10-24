import subprocess
from pathlib import Path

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
    name = "privacy_permissions_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    # TCC service identifiers and display names
    TCC_SERVICES = {
        "kTCCServiceCamera": "Camera",
        "kTCCServiceMicrophone": "Microphone",
        "kTCCServiceScreenCapture": "Screen Recording",
        "kTCCServiceAccessibility": "Accessibility",
        "kTCCServiceSystemPolicyAllFiles": "Full Disk Access",
        "kTCCServiceAddressBook": "Contacts",
        "kTCCServiceListenEvent": "Input Monitoring",
    }

    emits_codes = [
        "security.privacy_permissions_audit.camera_access",
        "security.privacy_permissions_audit.microphone_access",
        "security.privacy_permissions_audit.screen_recording_access",
        "security.privacy_permissions_audit.accessibility_access",
        "security.privacy_permissions_audit.full_disk_access",
        "security.privacy_permissions_audit.contacts_access",
        "security.privacy_permissions_audit.input_monitoring_access",
        "security.privacy_permissions_audit.couldnt_check",
        "security.privacy_permissions_audit.excessive_camera",
        "security.privacy_permissions_audit.excessive_microphone",
        "security.privacy_permissions_audit.camera_microphone_combo",
        "security.privacy_permissions_audit.screen_accessibility_combo",
    ]

    # Maps TCC service identifiers to their stable finding code suffix.
    SERVICE_CODE_SUFFIX = {
        "kTCCServiceCamera": "camera_access",
        "kTCCServiceMicrophone": "microphone_access",
        "kTCCServiceScreenCapture": "screen_recording_access",
        "kTCCServiceAccessibility": "accessibility_access",
        "kTCCServiceSystemPolicyAllFiles": "full_disk_access",
        "kTCCServiceAddressBook": "contacts_access",
        "kTCCServiceListenEvent": "input_monitoring_access",
    }

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Query both system and user TCC databases
        system_db = "/Library/Application Support/com.apple.TCC/TCC.db"
        user_db = str(Path.home() / "Library/Application Support/com.apple.TCC/TCC.db")

        # Collect all apps per service. The permission databases are protected by
        # macOS itself, so a program without Full Disk Access can't read them.
        services_data = {}
        unreadable = set()
        any_read = False
        for service, display_name in self.TCC_SERVICES.items():
            system_apps = self._query_tcc(system_db, service)
            user_apps = self._query_tcc(user_db, service)
            if system_apps is None:
                unreadable.add("the Mac-wide permission list")
            if user_apps is None:
                unreadable.add("your own permission list")
            if system_apps is not None or user_apps is not None:
                any_read = True
            all_apps = list(set((system_apps or []) + (user_apps or [])))
            if all_apps:
                services_data[service] = {
                    "display_name": display_name,
                    "apps": sorted(all_apps),
                }

        if not any_read:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "macOS keeps the list of which apps may use your camera, "
                    "microphone and screen in a protected database, and this check "
                    "couldn't open it (it needs Full Disk Access). Nothing was "
                    "checked. You can look yourself in System Settings > Privacy & Security."
                ),
            )

        if unreadable:
            findings.append(
                Finding(
                    title="Couldn't read part of the permission list",
                    description=(
                        "This check could not read " + " or ".join(sorted(unreadable))
                        + " (macOS protects it; it needs Full Disk Access). The "
                        "permissions below are only the ones that could be read."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.privacy_permissions_audit.couldnt_check",
                    data={"check": "couldnt_check", "not_read": sorted(unreadable)},
                )
            )

        if not services_data:
            return CheckResult(module_name=self.name, findings=findings)

        # Add INFO findings for each service with apps
        for service, data in services_data.items():
            display_name = data["display_name"]
            apps = data["apps"]
            app_list = ", ".join(apps)
            check_name = self.SERVICE_CODE_SUFFIX.get(service, f"{service.lower()}_access")
            code = None
            if service == "kTCCServiceCamera":
                code = "security.privacy_permissions_audit.camera_access"
            elif service == "kTCCServiceMicrophone":
                code = "security.privacy_permissions_audit.microphone_access"
            elif service == "kTCCServiceScreenCapture":
                code = "security.privacy_permissions_audit.screen_recording_access"
            elif service == "kTCCServiceAccessibility":
                code = "security.privacy_permissions_audit.accessibility_access"
            elif service == "kTCCServiceSystemPolicyAllFiles":
                code = "security.privacy_permissions_audit.full_disk_access"
            elif service == "kTCCServiceAddressBook":
                code = "security.privacy_permissions_audit.contacts_access"
            elif service == "kTCCServiceListenEvent":
                code = "security.privacy_permissions_audit.input_monitoring_access"
            findings.append(
                Finding(
                    title=f"{display_name}: {len(apps)} app(s) allowed",
                    description=(
                        f"{len(apps)} app(s) are allowed {display_name}: "
                        f"{app_list}. "
                        f"Review in System Settings > Privacy & Security to ensure only "
                        f"trusted apps have access."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code=code,
                    data={
                        "check": check_name,
                        "service": service,
                        "display_name": display_name,
                        "apps": apps,
                    },
                )
            )

        # Check for dangerous combinations
        camera_apps = set(services_data.get("kTCCServiceCamera", {}).get("apps", []))
        microphone_apps = set(services_data.get("kTCCServiceMicrophone", {}).get("apps", []))
        screen_apps = set(services_data.get("kTCCServiceScreenCapture", {}).get("apps", []))
        accessibility_apps = set(services_data.get("kTCCServiceAccessibility", {}).get("apps", []))

        # Flag if >10 apps have camera access (surveillance risk)
        if len(camera_apps) > 10:
            findings.append(
                Finding(
                    title=f"Many apps can use your camera ({len(camera_apps)})",
                    description=(
                        f"Your Mac allows {len(camera_apps)} apps to use your camera. "
                        "That is a lot, but it doesn't mean someone is spying "
                        "on you right now. It just means many apps have permission to "
                        "turn on the camera if they want to.\n\n"
                        "What to do: Open System Settings > Privacy & Security > Camera. "
                        "Look at the list and turn off the switch for any app you don't "
                        "use or don't recognize."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.privacy_permissions_audit.excessive_camera",
                    data={
                        "check": "excessive_camera",
                        "apps": sorted(camera_apps),
                        "count": len(camera_apps),
                    },
                )
            )

        # Flag if >10 apps have microphone access
        if len(microphone_apps) > 10:
            findings.append(
                Finding(
                    title=f"Many apps can use your microphone ({len(microphone_apps)})",
                    description=(
                        f"Your Mac allows {len(microphone_apps)} apps to use your microphone. "
                        "That is a lot, but it doesn't mean someone is listening "
                        "to you right now. It just means many apps have permission to "
                        "turn on the microphone if they want to.\n\n"
                        "What to do: Open System Settings > Privacy & Security > Microphone. "
                        "Look at the list and turn off the switch for any app you don't "
                        "use or don't recognize."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.privacy_permissions_audit.excessive_microphone",
                    data={
                        "check": "excessive_microphone",
                        "apps": sorted(microphone_apps),
                        "count": len(microphone_apps),
                    },
                )
            )

        # Identify apps with both camera AND microphone access (surveillance risk)
        both_cam_mic = camera_apps & microphone_apps
        if both_cam_mic:
            findings.append(
                Finding(
                    title=(
                        f"Apps with both camera and microphone access ({len(both_cam_mic)})"
                    ),
                    description=(
                        f"These apps can use both your camera and microphone: {', '.join(sorted(both_cam_mic))}. "
                        "This is common for video call apps like Zoom or FaceTime, but "
                        "it is a powerful combination. If you see an app here that you "
                        "don't recognize, it could be used to watch or listen to you.\n\n"
                        "If you think someone close to you set this up to monitor you, "
                        "removing it can alert them. Talk to an advocate first (US National "
                        "Domestic Violence Hotline: 1-800-799-7233, or text START to "
                        "88788).\n\n"
                        "What to do: Open System Settings > Privacy & Security. Check "
                        "the Camera and Microphone lists. Turn off access for any app "
                        "you don't trust."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.privacy_permissions_audit.camera_microphone_combo",
                    data={
                        "check": "camera_microphone_combo",
                        "apps": sorted(both_cam_mic),
                    },
                )
            )

        # Identify apps with screen recording + accessibility (total control)
        screen_and_accessibility = screen_apps & accessibility_apps
        if screen_and_accessibility:
            findings.append(
                Finding(
                    title=(
                        f"Apps with screen recording and control access ({len(screen_and_accessibility)})"
                    ),
                    description=(
                        "These apps can record your screen and control your mouse and "
                        f"keyboard: {', '.join(sorted(screen_and_accessibility))}. This "
                        "is a very high level of access. It is normal for remote support "
                        "tools, but dangerous if you don't trust the app. An app with "
                        "these permissions can see everything you type and do.\n\n"
                        "If you think someone close to you set this up to monitor you, "
                        "removing it can alert them. Talk to an advocate first (US National "
                        "Domestic Violence Hotline: 1-800-799-7233, or text START to "
                        "88788).\n\n"
                        "What to do: Open System Settings > Privacy & Security. Check "
                        "the Screen Recording and Accessibility lists. Turn off access "
                        "for any app you don't recognize or trust."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.privacy_permissions_audit.screen_accessibility_combo",
                    data={
                        "check": "screen_accessibility_combo",
                        "apps": sorted(screen_and_accessibility),
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        seen_checks = set()

        for finding in findings.findings:
            check = finding.data.get("check")

            # Avoid duplicate actions for the same check type
            if check in seen_checks:
                continue
            seen_checks.add(check)

            if check and check.endswith("_access"):
                display_name = finding.data.get("display_name", "permission")
                apps = finding.data.get("apps", [])
                app_list = ", ".join(sorted(apps))
                actions.append(
                    Action(
                        title=f"Review and manage {display_name} access",
                        description=(
                            f"Apps with {display_name} access: {app_list}.\n"
                            "To manage these permissions, open System Settings > "
                            "Privacy & Security and find the relevant section. Review each app "
                            "and toggle off access for apps you don't trust or don't need."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "excessive_camera":
                count = finding.data.get("count", 0)
                apps = finding.data.get("apps", [])
                app_list = ", ".join(sorted(apps))
                actions.append(
                    Action(
                        title="Reduce excessive camera access",
                        description=(
                            f"{count} app(s) have camera access: {app_list}.\n"
                            "To manage this, open System Settings > Privacy & Security > Camera. "
                            "Review each app and disable camera access for those that don't strictly need it."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "excessive_microphone":
                count = finding.data.get("count", 0)
                apps = finding.data.get("apps", [])
                app_list = ", ".join(sorted(apps))
                actions.append(
                    Action(
                        title="Reduce excessive microphone access",
                        description=(
                            f"{count} app(s) have microphone access: {app_list}.\n"
                            "To manage this, open System Settings > Privacy & Security > Microphone. "
                            "Review each app and disable microphone access for those that don't strictly need it."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "camera_microphone_combo":
                apps = finding.data.get("apps", [])
                app_list = ", ".join(sorted(apps))
                actions.append(
                    Action(
                        title="Review apps with both camera and microphone access",
                        description=(
                            f"Apps with both camera and microphone access: {app_list}.\n"
                            "Review System Settings > Privacy & Security > Camera and Microphone "
                            "to verify these apps are legitimate. Consider revoking access for apps "
                            "you don't fully trust."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "screen_accessibility_combo":
                apps = finding.data.get("apps", [])
                app_list = ", ".join(sorted(apps))
                actions.append(
                    Action(
                        title="URGENT: Review apps with screen recording + accessibility access",
                        description=(
                            f"Apps with both screen recording and accessibility access: {app_list}.\n"
                            "These apps have complete control over your system. Verify they are legitimate: "
                            "Open System Settings > Privacy & Security > Screen Recording and Accessibility. "
                            "Revoke access immediately for any unknown or suspicious apps. Only keep access "
                            "for trusted security software or legitimate system tools."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _query_tcc(self, db_path: str, service: str) -> list[str] | None:
        """Query TCC database for apps with a specific service access.

        Returns the app identifiers, or None when the database couldn't be read
        (permission denied, missing, locked, timeout): "couldn't read" is not "nobody".
        """
        try:
            result = subprocess.run(
                [
                    "sqlite3",
                    f"file:{db_path}?mode=ro",
                    f"SELECT client FROM access WHERE service='{service}' AND auth_value=2",
                ],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        return [line for line in result.stdout.strip().split("\n") if line]
