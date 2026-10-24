import subprocess
from datetime import datetime, timedelta
import re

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

# XProtect bundle and related paths
XPROTECT_META_PLIST = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.meta.plist"
XPROTECT_REMEDIATOR_META = "/Library/Apple/System/Library/CoreServices/XProtect Remediator.bundle/Contents/Resources/XProtect Remediator.meta.plist"

# Minimum acceptable XProtect version (major version number).
# This is a baseline and should be periodically updated to reflect current security standards.
# As of 2026, XProtect definitions are updated regularly; a version below 3000 is considered outdated.
MINIMUM_XPROTECT_VERSION = 3000

# Maximum age for XProtect/MRT definitions (in days)
DEFINITIONS_MAX_AGE_DAYS = 30


class Module(ModuleBase):
    name = "xprotect_status"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "3s"

    emits_codes = [
        "security.xprotect_status.gatekeeper_disabled",
        "security.xprotect_status.gatekeeper_status",
        "security.xprotect_status.xprotect_missing",
        "security.xprotect_status.xprotect_version",
        "security.xprotect_status.xprotect_outdated",
        "security.xprotect_status.xprotect_old",
        "security.xprotect_status.mrt_version",
        # Retired, never emitted: Apple stopped updating MRT, so its age is not a problem.
        # Kept declared because a guide lists it: code="security.xprotect_status.mrt_outdated"
        "security.xprotect_status.mrt_outdated",
        "security.xprotect_status.couldnt_check",
    ]
    _xprotect_unreadable = False
    _history_cache = None

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked: list[str] = []

        # Check Gatekeeper status (CRITICAL if disabled)
        gatekeeper_status = self._get_gatekeeper_status()
        if gatekeeper_status is None:
            not_checked.append("whether Gatekeeper (the app safety check) is on")
        if gatekeeper_status == "disabled":
            findings.append(
                Finding(
                    title="Your Mac's app safety check is turned off",
                    description=(
                        "Your Mac has a safety feature called Gatekeeper that checks if "
                        "new apps are safe before they run. Right now, this check is off, "
                        "so your Mac might let in unsafe software without warning you.\n\n"
                        "What to do: Open System Settings > Privacy & Security and, "
                        "under Security, set 'Allow applications from' to App Store & "
                        "Known Developers."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    code="security.xprotect_status.gatekeeper_disabled",
                    data={"check": "gatekeeper_disabled"},
                )
            )
        elif gatekeeper_status:
            findings.append(
                Finding(
                    title=f"App security check: {gatekeeper_status}",
                    description=(
                        f"Gatekeeper is {gatekeeper_status}. Gatekeeper verifies that apps "
                        "are signed and notarized before running them."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.xprotect_status.gatekeeper_status",
                    data={"check": "gatekeeper_status", "status": gatekeeper_status},
                )
            )

        # Check XProtect definitions version
        xprotect_version = self._get_xprotect_version()
        if xprotect_version is None and self._xprotect_unreadable:
            not_checked.append("the XProtect version (the read failed)")
        elif xprotect_version is None:
            # XProtect bundle is missing
            findings.append(
                Finding(
                    title="Your Mac's built-in virus list is missing",
                    description=(
                        "Your Mac uses a built-in list of known bad software to protect "
                        "you. We couldn't read this list, which usually means your system "
                        "files are damaged or the installation is incomplete.\n\n"
                        "What to do: Open System Settings, go to General > Software Update, "
                        "and install any available updates to repair the system."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    code="security.xprotect_status.xprotect_missing",
                    data={"check": "xprotect_missing"},
                )
            )
        else:
            # XProtect bundle is readable - report current version
            findings.append(
                Finding(
                    title=f"Built-in malware protection: version {xprotect_version}",
                    description=(
                        f"XProtect malware definitions are at version {xprotect_version}. "
                        "This provides built-in protection against known macOS malware."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.xprotect_status.xprotect_version",
                    data={"check": "xprotect_version", "version": xprotect_version},
                )
            )

            # Check if version is outdated
            if xprotect_version < MINIMUM_XPROTECT_VERSION:
                findings.append(
                    Finding(
                        title="Your Mac's virus protection list is old",
                        description=(
                            "Your Mac's built-in protection against known bad software "
                            f"is using an old list (version {xprotect_version}). The recommended "
                            f"minimum is version {MINIMUM_XPROTECT_VERSION}. This means "
                            "your Mac might not recognize newer types of bad software.\n\n"
                            "What to do: Open System Settings, go to General > Software "
                            "Update, and install the latest updates."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.xprotect_status.xprotect_outdated",
                        data={"check": "xprotect_outdated", "version": xprotect_version},
                    )
                )

            # Check last update date (one read of the install history serves XProtect and MRT)
            history = self._get_install_history()
            last_update = self._latest_date(history, "XProtectPlistConfigData") if history else None
            if history is None or last_update is None:
                not_checked.append(
                    "when XProtect was last updated (the install history could not be read)"
                )
            if last_update:
                if not self._is_recent(last_update):
                    findings.append(
                        Finding(
                            title="Your Mac's virus protection list is old",
                            description=(
                                "Your Mac's built-in protection against known bad software "
                                f"was last updated on {last_update}. That was more than "
                                f"{DEFINITIONS_MAX_AGE_DAYS} days ago, so it may not recognize "
                                "newer threats.\n\n"
                                "What to do: Open System Settings, go to General > Software "
                                "Update, and install the latest updates."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            code="security.xprotect_status.xprotect_old",
                            data={"check": "xprotect_old", "last_update": last_update},
                        )
                    )

        # MRT (the older Malware Removal Tool) is no longer updated by Apple; its
        # newer replacement ships inside the XProtect updates checked above. So a
        # stale MRT date is normal and is reported as information only.
        mrt_version, mrt_last_update = (
            self._mrt_from_history(self._get_install_history_cached()) if xprotect_version is not None else (None, None)
        )
        if mrt_version:
            findings.append(
                Finding(
                    title=f"Malware removal tool: version {mrt_version}",
                    description=(
                        f"Malware Removal Tool version is {mrt_version}. "
                        + (
                            f"Last update: {mrt_last_update}. "
                            if mrt_last_update
                            else "Its last update date could not be read. "
                        )
                        + "Apple no longer updates this older tool; newer protection "
                        "arrives with the XProtect updates."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.xprotect_status.mrt_version",
                    data={"check": "mrt_version", "version": mrt_version, "last_update": mrt_last_update},
                )
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Couldn't check part of your Mac's built-in protection",
                    description=(
                        "These were not checked, which is not the same as being fine: "
                        + "; ".join(not_checked)
                        + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.xprotect_status.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        added_update_action = False

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "gatekeeper_disabled":
                actions.append(
                    Action(
                        title="Re-enable Gatekeeper",
                        description=(
                            "To re-enable Gatekeeper, open System Settings > Privacy & Security "
                            "and ensure 'Allow applications downloaded from:' is set to either "
                            "'App Store' or 'App Store and identified developers'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check in ("xprotect_outdated", "xprotect_old", "mrt_outdated"):
                # Only add one update action even if multiple things are outdated
                if not added_update_action:
                    actions.append(
                        Action(
                            title="Update XProtect and MRT definitions",
                            description=(
                                "Run 'Software Update' (System Settings > General > Software Update) "
                                "to update XProtect definitions and Malware Removal Tool to the latest versions."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                    added_update_action = True
            elif check == "xprotect_missing":
                actions.append(
                    Action(
                        title="Restore XProtect definitions",
                        description=(
                            "The XProtect bundle may be corrupted. Run 'Software Update' or perform "
                            "a macOS repair/reinstall if the issue persists."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
        return FixResult(module_name=self.name, actions=actions)

    def _get_gatekeeper_status(self) -> str | None:
        """Get Gatekeeper status via spctl.

        Returns: 'enabled', 'disabled', or None if unable to determine
        """
        try:
            result = subprocess.run(
                ["spctl", "--status"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None
            output = result.stdout.strip().lower()
            if "disabled" in output:
                return "disabled"
            elif "enabled" in output:
                return "enabled"
            return None
        except Exception:
            return None

    def _get_xprotect_version(self) -> int | None:
        """XProtect definitions version via defaults read.

        Returns the version, or None. When None, self._xprotect_unreadable says
        whether the read failed (True) or the file is simply not there (False).
        """
        self._xprotect_unreadable = False
        try:
            result = subprocess.run(
                ["defaults", "read", XPROTECT_META_PLIST, "Version"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            self._xprotect_unreadable = True
            return None
        if result.returncode != 0:
            if "does not exist" not in (result.stderr or ""):
                # Failed for some other reason: do not claim the list is missing.
                self._xprotect_unreadable = bool((result.stderr or "").strip())
            return None
        try:
            return int(result.stdout.strip())
        except ValueError:
            self._xprotect_unreadable = True
            return None

    def _get_install_history(self) -> list[dict] | None:
        """Parse `system_profiler SPInstallHistoryDataType` (one run per check).

        Real format (indented blocks, dates are MM/DD/YY, H:MM AM):

            XProtectPlistConfigData:

              Version: 5368
              Source: Apple
              Install Date: 10/21/26, 7:28 PM
        """
        self._history_cache = None
        try:
            result = subprocess.run(
                ["system_profiler", "SPInstallHistoryDataType"],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout:
            return None
        entries = []
        for name, body in re.findall(
            r"^    (\S[^\n]*):\n\n((?:      [^\n]+\n?)+)", result.stdout, re.M
        ):
            d = re.search(r"Install Date: (\d{1,2})/(\d{1,2})/(\d{2,4})", body)
            if not d:
                continue
            mo, dy, yr = (int(x) for x in d.groups())
            yr += 2000 if yr < 100 else 0
            try:
                date = datetime(yr, mo, dy).date()
            except ValueError:
                continue
            v = re.search(r"Version: (\S+)", body)
            entries.append({"name": name, "version": v.group(1) if v else None, "date": date})
        if not entries:
            return None
        self._history_cache = entries
        return entries

    def _get_install_history_cached(self) -> list[dict] | None:
        return self._history_cache

    @staticmethod
    def _latest_date(history: list[dict], name: str) -> str | None:
        dates = [e["date"] for e in history if e["name"] == name]
        return max(dates).strftime("%Y-%m-%d") if dates else None

    @staticmethod
    def _mrt_from_history(history: list[dict] | None) -> tuple[str | None, str | None]:
        if not history:
            return None, None
        mrt = [e for e in history if e["name"] == "MRTConfigData"]
        if not mrt:
            return None, None
        latest = max(mrt, key=lambda e: e["date"])
        return latest["version"], latest["date"].strftime("%Y-%m-%d")

    def _is_recent(self, date_str: str) -> bool:
        """True if a YYYY-MM-DD date is within DEFINITIONS_MAX_AGE_DAYS."""
        date_obj = datetime.strptime(date_str, "%Y-%m-%d").date()
        age = (datetime.now().date() - date_obj).days
        return age <= DEFINITIONS_MAX_AGE_DAYS
