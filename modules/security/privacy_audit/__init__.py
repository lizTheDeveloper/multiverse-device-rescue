from rescue.command import run as run_command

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
    name = "privacy_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.privacy_audit.location_services",
        "security.privacy_audit.personalized_ads",
        "security.privacy_audit.analytics",
        "security.privacy_audit.significant_locations",
        "security.privacy_audit.siri_suggestions",
        "security.privacy_audit.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        """Audit privacy settings on macOS.

        Checks:
        - Location Services status
        - Personalized Ads (ad tracking)
        - Analytics sharing (diagnostics & usage data)
        - Significant Locations (timeline tracking)
        - Spotlight/Siri Suggestions data sharing
        """
        findings = []
        not_checked: list[str] = [
            "Location Services and Significant Locations (macOS keeps those "
            "settings where programs running as you can't read them)"
        ]
        readable = 0

        # Check Personalized Ads
        personalized_ads = self._read_defaults(
            "com.apple.AdLib", "allowApplePersonalizedAdvertising"
        )
        if personalized_ads is None:
            not_checked.append("Personalized Ads (the setting could not be read)")
        else:
            readable += 1
        if personalized_ads == "1":
            findings.append(
                Finding(
                    title="Personalized Ads is enabled",
                    description=(
                        "Personalized ads are enabled. Apple uses your activity and interests "
                        "to show targeted ads in App Store, Books, and Stocks. Disable to limit "
                        "ad targeting."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.privacy_audit.personalized_ads",
                    data={"check": "personalized_ads"},
                )
            )

        # Check Analytics sharing
        analytics_enabled = self._read_analytics_opt_in()
        if analytics_enabled is None:
            not_checked.append("Analytics sharing (the setting could not be read)")
        else:
            readable += 1
        if analytics_enabled == "true":
            findings.append(
                Finding(
                    title="Diagnostics & Usage Data sharing is enabled",
                    description=(
                        "Analytics sharing is enabled. Apple collects diagnostic and usage data "
                        "about your device. This can be disabled to improve privacy."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.privacy_audit.analytics",
                    data={"check": "analytics"},
                )
            )

        # Check Spotlight Suggestions/Siri Suggestions
        siri_suggestions = self._read_defaults(
            "com.apple.assistant.support", "Siri Data Sharing Opt-In Status"
        )
        if siri_suggestions is None:
            not_checked.append("Siri data sharing (the setting could not be read)")
        else:
            readable += 1
        if siri_suggestions == "1":
            findings.append(
                Finding(
                    title="Siri data sharing with Apple is turned on",
                    description=(
                        "You agreed to share Siri and dictation recordings and "
                        "transcripts with Apple to help improve Siri. You can turn "
                        "this off in System Settings > Privacy & Security > Analytics "
                        "& Improvements."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.privacy_audit.siri_suggestions",
                    data={"check": "siri_suggestions"},
                )
            )

        if readable == 0:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "None of the privacy settings could be read on this Mac, "
                    "so nothing was checked."
                ),
            )
        findings.append(
            Finding(
                title="Some privacy settings couldn't be checked",
                description=(
                    "This check could not read: "
                    + "; ".join(not_checked)
                    + ". Those are not checked, which is not the same as being "
                    "off. You can look at them yourself in System Settings > "
                    "Privacy & Security."
                ),
                severity=Severity.INFO,
                category=self.category,
                code="security.privacy_audit.couldnt_check",
                data={"check": "couldnt_check", "not_checked": not_checked},
            )
        )
        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Provide informational guidance on privacy settings.

        This module is informational only - it does not modify any settings,
        as privacy preferences are user-specific and should be configured
        according to individual needs.
        """
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            # Map check types to their informational messages
            guidance_map = {
                "location_services": (
                    "Disable Location Services",
                    (
                        "To disable Location Services:\n"
                        "1. System Settings > Privacy & Security > Location Services\n"
                        "2. Toggle the switch to OFF\n"
                        "Note: Some features like Find My Mac require Location Services."
                    ),
                ),
                "personalized_ads": (
                    "Disable Personalized Ads",
                    (
                        "To disable Personalized Ads:\n"
                        "1. System Settings > Privacy & Security > Apple Advertising\n"
                        "2. Toggle 'Personalized Ads' to OFF"
                    ),
                ),
                "analytics": (
                    "Disable Diagnostics & Usage Data sharing",
                    (
                        "To disable analytics:\n"
                        "1. System Settings > Privacy & Security > Analytics\n"
                        "2. Uncheck all sharing options"
                    ),
                ),
                "significant_locations": (
                    "Disable Significant Locations",
                    (
                        "To disable Significant Locations:\n"
                        "1. System Settings > Privacy & Security > Location Services\n"
                        "2. System Services at the bottom\n"
                        "3. Toggle 'Significant Locations' to OFF"
                    ),
                ),
                "siri_suggestions": (
                    "Disable Siri Suggestions",
                    (
                        "To disable Siri Suggestions:\n"
                        "1. System Settings > Siri & Spotlight\n"
                        "2. Uncheck suggestion sources as desired"
                    ),
                ),
            }

            if check in guidance_map:
                title, description = guidance_map[check]
                actions.append(
                    Action(
                        title=title,
                        description=description,
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _read_defaults(self, domain: str, key: str) -> str | None:
        """Read a macOS defaults value, or None if it could not be read."""
        result = run_command(["defaults", "read", domain, key], timeout=10)
        if not result.ok:
            return None
        return result.stdout.strip()

    def _read_analytics_opt_in(self) -> str | None:
        """'true'/'false' from the Analytics sharing plist, or None."""
        path = "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist"
        result = run_command(["plutil", "-extract", "AutoSubmit", "raw", "-o", "-", path], timeout=10)
        if not result.ok:
            return None
        value = result.stdout.strip()
        return value if value in ("true", "false") else None
