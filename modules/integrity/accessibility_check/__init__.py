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
    name = "accessibility_check"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Collect accessibility settings
        settings = self._get_accessibility_settings()

        toggles = ("zoom_enabled", "voiceover_enabled", "reduce_motion",
                   "increase_contrast", "sticky_keys", "slow_keys")
        if all(settings.get(k) is None for k in toggles):
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Couldn't read this Mac's accessibility settings, so nothing "
                    "was checked."
                ),
            )

        # Report current settings as INFO
        self._report_accessibility_settings(settings, findings)

        # Suggest features that might help
        self._suggest_accessibility_features(settings, findings)

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Fix is informational only - suggests accessibility settings to consider."""
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "accessibility_info":
                # Provide guidance on enabling accessibility features
                actions.append(
                    Action(
                        title="Review accessibility settings",
                        description=(
                            "Current accessibility settings are displayed in the report above. "
                            "To modify accessibility features, use System Settings > Accessibility "
                            "or System Preferences > Accessibility on older macOS versions."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "suggest_zoom":
                actions.append(
                    Action(
                        title="Consider enabling Display Zoom",
                        description=(
                            "Display Zoom enlarges UI elements throughout the system for easier reading. "
                            "Enable in System Settings > Accessibility > Display > Zoom, "
                            "or use Cmd+Option+8 to toggle."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "suggest_voiceover":
                actions.append(
                    Action(
                        title="Consider enabling VoiceOver",
                        description=(
                            "VoiceOver is a powerful screen reader that describes everything on screen. "
                            "Enable in System Settings > Accessibility > VoiceOver, "
                            "or press Cmd+F5."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "suggest_larger_text":
                actions.append(
                    Action(
                        title="Consider increasing text size",
                        description=(
                            "Larger text is easier to read. Go to System Settings > Accessibility > Display "
                            "and adjust 'Increase Contrast' or use browser zoom (Cmd++ in most apps)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "suggest_reduce_motion":
                actions.append(
                    Action(
                        title="Consider enabling Reduce Motion",
                        description=(
                            "Reduce Motion minimizes animations that can be distracting or cause motion sickness. "
                            "Enable in System Settings > Accessibility > Display > Reduce Motion."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "suggest_increase_contrast":
                actions.append(
                    Action(
                        title="Consider enabling Increase Contrast",
                        description=(
                            "Increase Contrast enhances color contrast for better visibility. "
                            "Enable in System Settings > Accessibility > Display > Increase Contrast."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_accessibility_settings(self) -> dict:
        """Retrieve current accessibility settings.

        Toggles are True / False, or None when macOS wouldn't tell us. A key that
        "does not exist" in `defaults` means the setting was never changed from
        its default (off), which is a real answer; any other failure is not.
        """
        settings = {}

        # Display Zoom (screen magnifier) currently zoomed in
        settings["zoom_enabled"] = self._get_defaults_bool(
            "com.apple.universalaccess", "closeViewZoomedIn"
        )

        # VoiceOver: the defaults key only records the keyboard shortcut, so ask
        # whether VoiceOver is actually running.
        settings["voiceover_enabled"] = self._voiceover_running()

        # Font smoothing
        settings["font_smoothing"] = self._get_defaults_int("-g", "AppleFontSmoothing")

        # Reduce Motion
        settings["reduce_motion"] = self._any_true(
            self._get_defaults_bool("com.apple.Accessibility", "ReduceMotionEnabled"),
            self._get_defaults_bool("com.apple.universalaccess", "reduceMotion"),
        )

        # Increase Contrast
        settings["increase_contrast"] = self._any_true(
            self._get_defaults_bool("com.apple.Accessibility", "DarkenSystemColors"),
            self._get_defaults_bool("com.apple.universalaccess", "increaseContrast"),
        )

        # Sticky Keys
        settings["sticky_keys"] = self._get_defaults_bool(
            "com.apple.universalaccess", "stickyKey"
        )

        # Slow Keys
        settings["slow_keys"] = self._get_defaults_bool(
            "com.apple.universalaccess", "slowKey"
        )

        # Mouse tracking speed
        settings["mouse_tracking_speed"] = self._get_defaults_int(
            "-g", "com.apple.trackpad.scaling"
        )

        # Trackpad double-click speed
        settings["trackpad_double_click"] = self._get_defaults_int(
            "-g", "com.apple.trackpad.doubleClickThreshold"
        )

        # Mouse double-click speed
        settings["mouse_double_click"] = self._get_defaults_int(
            "-g", "com.apple.mouse.doubleClickThreshold"
        )

        return settings

    @staticmethod
    def _any_true(*values: bool | None) -> bool | None:
        if any(v is True for v in values):
            return True
        if any(v is None for v in values):
            return None
        return False

    def _voiceover_running(self) -> bool | None:
        try:
            result = subprocess.run(
                ["pgrep", "-x", "VoiceOver"],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode == 0:
            return True
        if result.returncode == 1:
            return False
        return None

    def _read_default(self, domain: str, key: str) -> str | None:
        """Raw `defaults read` value; "" if the key doesn't exist; None if unreadable."""
        try:
            result = subprocess.run(
                ["defaults", "read", domain, key],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode == 0:
            return result.stdout.strip()
        if "does not exist" in (result.stderr or ""):
            return ""
        return None

    def _get_defaults_bool(self, domain: str, key: str) -> bool | None:
        """Boolean setting: False if never changed from the default, None if unreadable."""
        value = self._read_default(domain, key)
        if value is None:
            return None
        return value.lower() in ("1", "true", "yes")

    def _get_defaults_int(self, domain: str, key: str) -> int | None:
        """Integer setting, or None if not set (default) or unreadable."""
        value = self._read_default(domain, key)
        try:
            return int(value) if value else None
        except ValueError:
            return None

    def _report_accessibility_settings(
        self, settings: dict, findings: list[Finding]
    ) -> None:
        """Report current accessibility settings as INFO findings."""
        report_lines = []

        for label, key in (
            ("Display Zoom", "zoom_enabled"),
            ("VoiceOver", "voiceover_enabled"),
            ("Reduce Motion", "reduce_motion"),
            ("Increase Contrast", "increase_contrast"),
            ("Sticky Keys", "sticky_keys"),
            ("Slow Keys", "slow_keys"),
        ):
            value = settings.get(key)
            if value is None:
                report_lines.append(f"- {label}: couldn't be read")
            else:
                report_lines.append(f"- {label}: {'ENABLED' if value else 'off'}")

        if settings.get("font_smoothing") is not None:
            report_lines.append(f"- Font Smoothing: {settings['font_smoothing']}")

        if settings.get("mouse_tracking_speed") is not None:
            report_lines.append(
                f"- Mouse Tracking Speed: {settings['mouse_tracking_speed']}"
            )

        if settings.get("trackpad_double_click") is not None:
            report_lines.append(
                f"- Trackpad Double-click Speed: {settings['trackpad_double_click']}"
            )

        if settings.get("mouse_double_click") is not None:
            report_lines.append(
                f"- Mouse Double-click Speed: {settings['mouse_double_click']}"
            )

        description = "Current accessibility settings:\n" + "\n".join(report_lines)

        findings.append(
            Finding(
                title="Your accessibility settings",
                description=description,
                severity=Severity.INFO,
                category=self.category,
                data={"check": "accessibility_info", "settings": settings},
            )
        )

    def _suggest_accessibility_features(
        self, settings: dict, findings: list[Finding]
    ) -> None:
        """Suggest accessibility features that might be helpful."""
        suggestions = []

        # Suggest zoom if not enabled
        if settings.get("zoom_enabled") is False:
            suggestions.append("suggest_zoom")
            findings.append(
                Finding(
                    title="Display Zoom is off",
                    description=(
                        "Display Zoom enlarges UI elements throughout the system. "
                        "This can be helpful for users with vision difficulties."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "suggest_zoom"},
                )
            )

        # Suggest VoiceOver if not enabled
        if settings.get("voiceover_enabled") is False:
            suggestions.append("suggest_voiceover")
            findings.append(
                Finding(
                    title="VoiceOver is off",
                    description=(
                        "VoiceOver is a powerful screen reader that describes everything on screen. "
                        "This can help users with vision impairments navigate the system."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "suggest_voiceover"},
                )
            )

        # Suggest Reduce Motion if not enabled
        if settings.get("reduce_motion") is False:
            suggestions.append("suggest_reduce_motion")
            findings.append(
                Finding(
                    title="Reduce Motion is off",
                    description=(
                        "Reduce Motion minimizes animations that can be distracting or cause motion sickness. "
                        "This may be helpful for users sensitive to motion or with vestibular disorders."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "suggest_reduce_motion"},
                )
            )

        # Suggest Increase Contrast if not enabled
        if settings.get("increase_contrast") is False:
            suggestions.append("suggest_increase_contrast")
            findings.append(
                Finding(
                    title="Increase Contrast is off",
                    description=(
                        "Increase Contrast enhances color contrast for better visibility. "
                        "This can help users with low vision or color blindness."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "suggest_increase_contrast"},
                )
            )
