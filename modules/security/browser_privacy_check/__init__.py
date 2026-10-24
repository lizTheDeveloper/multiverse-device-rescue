import json
import re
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
    name = "browser_privacy_check"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.browser_privacy_check.do_not_track_disabled",
        "security.browser_privacy_check.fraud_warning_disabled",
        "security.browser_privacy_check.cookies_always_allow",
        "security.browser_privacy_check.autofilll_passwords_enabled",
        "security.browser_privacy_check.installed_browsers",
        "security.browser_privacy_check.privacy_summary",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check Safari privacy settings
        safari_findings = self._check_safari_privacy()
        findings.extend(safari_findings)

        # Check installed browsers
        browser_findings = self._check_installed_browsers()
        findings.extend(browser_findings)

        # Add info summary if no issues
        if not findings:
            findings.append(
                Finding(
                    title="Browser privacy configuration",
                    description=(
                        "No problem was found in the Safari settings this check can read. "
                        "It cannot see most of Safari's current privacy options (such as "
                        "'Prevent cross-site tracking'), so that is not a full review.\n\n"
                        "What to do: Open Safari > Settings > Privacy to look at them "
                        "yourself. Other browsers' own settings aren't checked."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.browser_privacy_check.privacy_summary",
                    data={"check": "privacy_summary", "status": "nothing_found_in_readable_settings"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "fraud_warning_disabled":
                actions.append(
                    Action(
                        title="Enable Safari fraud warning",
                        description=(
                            "Fraud warnings help protect against phishing sites. "
                            "Open Safari > Settings > Security, and ensure "
                            "'Warn when visiting a fraudulent website' is enabled."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "do_not_track_disabled":
                actions.append(
                    Action(
                        title="Enable Do Not Track in Safari",
                        description=(
                            "Do Not Track (DNT) requests that your browsing not be tracked. "
                            "Open Safari > Settings > Privacy, and check "
                            "'Ask websites not to track me' to enable this feature."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "cookies_always_allow":
                actions.append(
                    Action(
                        title="Restrict cookie blocking policy in Safari",
                        description=(
                            "Allowing all cookies increases tracking risk. "
                            "Open Safari > Settings > Privacy, and change "
                            "'Block all cookies' to a more restrictive setting like "
                            "'Block third-party and advertisers'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "autofilll_passwords_enabled":
                actions.append(
                    Action(
                        title="Review Safari password autofill settings",
                        description=(
                            "Autofill passwords can be a security risk if your keychain is weak. "
                            "Consider opening Safari > Settings > Passwords and reviewing "
                            "whether autofill is necessary for your use case."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "privacy_summary":
                # No action needed for summary
                pass

        return FixResult(module_name=self.name, actions=actions)

    def _check_safari_privacy(self) -> list[Finding]:
        """Check Safari privacy settings via defaults read."""
        findings = []

        try:
            result = subprocess.run(
                ["defaults", "read", "com.apple.Safari"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
            if result.returncode != 0:
                return findings

            output = result.stdout

            # Check Do Not Track HTTP Header
            if "SendDoNotTrackHTTPHeader" in output and "= 0" in output:
                # Extract the specific line to check
                for line in output.split("\n"):
                    if "SendDoNotTrackHTTPHeader" in line and "= 0" in line:
                        findings.append(
                            Finding(
                                title="Safari is not asking websites to stop tracking you",
                                description=(
                                    "Your Safari browser is not sending a 'Do Not Track' "
                                    "signal to websites. This signal asks websites to "
                                    "stop following your browsing habits. Turning this "
                                    "on is a simple way to protect your privacy, though "
                                    "some websites may ignore it.\n\n"
                                    "What to do: Open Safari, go to Settings (or Preferences) "
                                    "> Privacy, and turn on 'Prevent cross-site tracking'."
                                ),
                                severity=Severity.WARNING,
                                category=self.category,
                                code="security.browser_privacy_check.do_not_track_disabled",
                                data={"check": "do_not_track_disabled"},
                            )
                        )
                        break

            # Check Fraud Warning
            if "WarnAboutFraudulentWebsites" in output and "= 0" in output:
                for line in output.split("\n"):
                    if "WarnAboutFraudulentWebsites" in line and "= 0" in line:
                        findings.append(
                            Finding(
                                title="Safari will not warn you about scam websites",
                                description=(
                                    "Safari is currently set to not warn you when you "
                                    "visit a site that looks like a scam or tries to steal "
                                    "your information. This is a safety feature, so it "
                                    "is better to have it on.\n\n"
                                    "What to do: Open Safari, go to Settings (or Preferences) "
                                    "> Privacy, and make sure 'Fraudulent Website Warning' "
                                    "is turned on."
                                ),
                                severity=Severity.WARNING,
                                category=self.category,
                                code="security.browser_privacy_check.fraud_warning_disabled",
                                data={"check": "fraud_warning_disabled"},
                            )
                        )
                        break

            # Check Cookie Policy
            if "BlockStoragePolicy" in output:
                for line in output.split("\n"):
                    if "BlockStoragePolicy" in line and ("Always Allow" in line or "= 0" in line):
                        findings.append(
                            Finding(
                                title="Safari allows all tracking cookies",
                                description=(
                                    "Your Safari browser is set to accept all cookies, "
                                    "including those used by advertisers to track you "
                                    "across different websites. This makes it easier for "
                                    "companies to build a profile of your interests.\n\n"
                                    "What to do: Open Safari, go to Settings > Privacy, and "
                                    "turn on 'Prevent cross-site tracking'."
                                ),
                                severity=Severity.WARNING,
                                category=self.category,
                                code="security.browser_privacy_check.cookies_always_allow",
                                data={"check": "cookies_always_allow"},
                            )
                        )
                        break

            # Check Auto Fill Passwords
            if "AutoFillPasswords" in output:
                for line in output.split("\n"):
                    if "AutoFillPasswords" in line and "= 1" in line:
                        findings.append(
                            Finding(
                                title="Safari password autofill is enabled",
                                description=(
                                    "Safari's password autofill feature is enabled. "
                                    "If your Mac's keychain password is weak, this could be a security risk. "
                                    "Ensure your login password is strong if you use autofill."
                                ),
                                severity=Severity.INFO,
                                category=self.category,
                                code="security.browser_privacy_check.autofilll_passwords_enabled",
                                data={"check": "autofilll_passwords_enabled"},
                            )
                        )
                        break

        except OSError:
            pass
        except Exception:
            pass

        return findings

    # (label, folder under ~/Library/Application Support, kind)
    BROWSER_FOLDERS = [
        ("Google Chrome", "Google/Chrome", "chromium"),
        ("Brave", "BraveSoftware/Brave-Browser", "chromium"),
        ("Microsoft Edge", "Microsoft Edge", "chromium"),
        ("Arc", "Arc/User Data", "chromium"),
        ("Vivaldi", "Vivaldi", "chromium"),
        ("Opera", "com.operasoftware.Opera", "chromium"),
        ("Mozilla Firefox", "Firefox/Profiles", "firefox"),
        ("LibreWolf", "librewolf/Profiles", "firefox"),
    ]

    @staticmethod
    def _count_chromium_profiles(folder: Path) -> int:
        """Profiles in a Chromium browser's data folder.

        The folder also holds many cache and component folders (ShaderCache, Crashpad,
        ...), so count real profiles: the entries in 'Local State' (profile.info_cache),
        or else folders named Default / Profile N.
        """
        try:
            state = json.loads((folder / "Local State").read_text(errors="ignore"))
            cache = state["profile"]["info_cache"]
            if isinstance(cache, dict) and cache:
                return len(cache)
        except Exception:
            pass
        return len([
            d for d in folder.iterdir()
            if d.is_dir() and re.fullmatch(r"Default|Profile \d+", d.name)
        ])

    def _check_installed_browsers(self) -> list[Finding]:
        """List browsers that have data on this Mac, with profile counts."""
        findings = []
        support = Path.home() / "Library/Application Support"
        browsers = []

        for label, rel, kind in self.BROWSER_FOLDERS:
            folder = support / rel
            if not folder.exists():
                continue
            try:
                if kind == "chromium":
                    count = self._count_chromium_profiles(folder)
                else:
                    count = len([d for d in folder.iterdir() if d.is_dir()])
                if count == 0:
                    continue  # a data folder with no profile is not an installed browser
                browsers.append(f"{label} ({count} profile(s))")
            except OSError:
                browsers.append(f"{label} (couldn't read profiles)")

        if browsers:
            findings.append(
                Finding(
                    title=f"Other browsers found: {len(browsers)}",
                    description=(
                        f"These browsers have data on this Mac: {', '.join(browsers)}. "
                        "Safari comes with macOS. This check doesn't look at these "
                        "browsers' privacy settings, so review them in each browser."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.browser_privacy_check.installed_browsers",
                    data={"check": "installed_browsers", "browsers": browsers},
                )
            )

        return findings
