import plistlib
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
    name = "accessibility_permissions"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.accessibility_permissions.accessibility_access",
        "security.accessibility_permissions.suspicious_accessibility",
        "security.accessibility_permissions.excessive_accessibility",
        "security.accessibility_permissions.couldnt_check",
    ]

    # Well-known apps that are commonly granted accessibility access
    WELL_KNOWN_APPS = {
        "com.apple.Finder",
        "com.apple.Spotlight",
        "com.apple.SystemUIServer",
        "com.apple.universalaccess",
        "com.apple.accessibility",
        "com.apple.loginwindow",
        "com.apple.Security",
        "com.apple.Automator",
        "com.apple.dt.Xcode",
        "com.jetbrains.pycharm",
        "com.jetbrains.datagrip",
        "com.jetbrains.webstorm",
        "com.jetbrains.intellij",
        "com.sublimetext.3",
        "com.microsoft.VSCode",
        "org.vim.MacVim",
        "com.apple.Terminal",
        "com.googlecode.iterm2",
        "org.alacritty",
        "io.wezfurlong.wezterm",
        "com.apple.Script Editor",
        "org.hammerspoon.Hammerspoon",
        "org.gnu.emacs",
        "com.alfredapp.Alfred",
        "com.getdropbox.dropbox",
        "com.google.drive",
        "com.apple.iCloud.sync",
    }

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Query both system and user TCC databases
        system_db = "/Library/Application Support/com.apple.TCC/TCC.db"
        user_db = str(Path.home() / "Library/Application Support/com.apple.TCC/TCC.db")

        system_rows = self._query_tcc(system_db)
        user_rows = self._query_tcc(user_db)

        if system_rows is None and user_rows is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "The Mac's privacy permission database could not be read "
                    "(macOS needs Full Disk Access for that), so nothing was checked."
                ),
            )
        unreadable = [
            name for name, rows in (("the system-wide list", system_rows), ("your own list", user_rows))
            if rows is None
        ]

        # Combine and deduplicate apps with accessibility access
        all_apps = []
        seen = set()
        for rows in [system_rows or [], user_rows or []]:
            for app in rows:
                if app not in seen:
                    all_apps.append(app)
                    seen.add(app)

        if not all_apps:
            findings = []
            if unreadable:
                findings.append(self._couldnt_check(unreadable))
            return CheckResult(module_name=self.name, findings=findings)

        # Separate well-known apps from ones that need a look. An app that is
        # installed here and carries a valid developer signature is listed but
        # not flagged: the person put it there (Zoom, OBS, Claude, ...).
        installed = self._installed_apps()
        well_known = []
        suspicious = []
        installed_signed = []
        leftover = []
        for app in sorted(all_apps):
            if app in self.WELL_KNOWN_APPS or app.startswith("com.apple."):
                well_known.append(app)
            elif app in installed and self._is_developer_signed(installed[app]):
                installed_signed.append(app)
            elif app not in installed and not self._exists_anywhere(app):
                leftover.append(app)
            else:
                suspicious.append(app)

        def label(bundle_id: str) -> str:
            path = installed.get(bundle_id)
            return f"{Path(path).stem} ({bundle_id})" if path else bundle_id

        # Always add INFO finding listing all apps with accessibility access
        app_list = ", ".join(label(a) for a in sorted(all_apps))
        findings.append(
            Finding(
                title=f"Apps with accessibility access: {len(all_apps)}",
                description=(
                    f"{len(all_apps)} app(s) have been granted Accessibility access: "
                    f"{app_list}. "
                    "Accessibility access is a powerful permission that allows "
                    "apps to control your system. Review to ensure only trusted "
                    "apps have this access."
                ),
                severity=Severity.INFO,
                category=self.category,
                code="security.accessibility_permissions.accessibility_access",
                data={"check": "accessibility_access", "apps": sorted(all_apps)},
            )
        )

        # Flag WARNING if suspicious apps have accessibility access
        if suspicious:
            findings.append(
                Finding(
                    title=(
                        f"Apps you may not recognize can control your Mac ({len(suspicious)})"
                    ),
                    description=(
                        f"These apps have permission to control your Mac and this check could not match them to a signed app installed here: {', '.join(label(a) for a in suspicious)}. "
                        "This permission lets apps see what you type and click. It is "
                        "often used by screen readers or remote support tools, but it "
                        "can also be used to spy on you. If you do not recognize these "
                        "names, they might be software someone else installed.\n\n"
                        "If you think someone close to you set this up to monitor you, "
                        "removing it can alert them. Talk to an advocate first (US National "
                        "Domestic Violence Hotline: 1-800-799-7233, or text START to "
                        "88788).\n\n"
                        "What to do: Open System Settings > Privacy & Security > Accessibility. "
                        "Turn off the switch for any app you do not recognize or do not "
                        "need."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.accessibility_permissions.suspicious_accessibility",
                    data={"check": "suspicious_accessibility", "apps": suspicious},
                )
            )

        if leftover:
            findings.append(
                Finding(
                    title=f"Leftover Accessibility permissions for apps no longer installed ({len(leftover)})",
                    description=(
                        "These entries have Accessibility permission but no app with "
                        "that ID was found anywhere on this Mac: "
                        + ", ".join(leftover)
                        + ". They are usually left behind by apps that were removed or "
                        "renamed, and can't do anything without a program. You can "
                        "remove them in System Settings > Privacy & Security > "
                        "Accessibility."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.accessibility_permissions.accessibility_access",
                    data={"check": "leftover_accessibility", "apps": leftover},
                )
            )

        # Flag WARNING if excessive number of apps have accessibility access
        if len(all_apps) > 10:
            findings.append(
                Finding(
                    title=f"Many apps can control your Mac ({len(all_apps)})",
                    description=(
                        f"{len(all_apps)} apps have permission to control your Mac. This "
                        "permission is very powerful because it allows apps to see what "
                        "you type and click. Having many apps with this access makes "
                        "your device less secure, even if the apps are trusted. It is "
                        "best to keep this list short.\n\n"
                        "What to do: Open System Settings > Privacy & Security > Accessibility. "
                        "Turn off the switch for any app that does not strictly need "
                        "to control your Mac."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.accessibility_permissions.excessive_accessibility",
                    data={"check": "excessive_accessibility", "count": len(all_apps)},
                )
            )

        if unreadable:
            findings.append(self._couldnt_check(unreadable))

        return CheckResult(module_name=self.name, findings=findings)

    def _couldnt_check(self, unreadable: list[str]) -> Finding:
        return Finding(
            title="Part of the Accessibility list couldn't be read",
            description=(
                "This check could not read " + " or ".join(unreadable)
                + " of apps with Accessibility access (macOS needs Full Disk Access "
                "for that). Apps in the part that wasn't read are not shown, which "
                "is not the same as there being none."
            ),
            severity=Severity.INFO,
            category=self.category,
            code="security.accessibility_permissions.couldnt_check",
            data={"check": "couldnt_check", "unreadable": unreadable},
        )

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "accessibility_access":
                apps = finding.data.get("apps", [])
                app_list = ", ".join(sorted(apps))
                actions.append(
                    Action(
                        title="Review and manage Accessibility access",
                        description=(
                            f"Apps with Accessibility access: {app_list}.\n"
                            "To manage Accessibility permissions, open System Settings > "
                            "Privacy & Security > Accessibility. Review each app and "
                            "toggle off access for apps you don't trust or don't need."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "suspicious_accessibility":
                apps = finding.data.get("apps", [])
                app_list = ", ".join(sorted(apps))
                actions.append(
                    Action(
                        title="Revoke Accessibility access from suspicious apps",
                        description=(
                            f"Suspicious apps with Accessibility access: {app_list}.\n"
                            "To revoke access, open System Settings > Privacy & Security > "
                            "Accessibility and remove these apps from the list. If you "
                            "installed any of these apps, consider uninstalling them."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "excessive_accessibility":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title="Reduce number of apps with Accessibility access",
                        description=(
                            f"{count} app(s) currently have Accessibility access. "
                            "To reduce this number, open System Settings > Privacy & Security > "
                            "Accessibility and audit each app. Remove access for applications "
                            "that don't require it, especially ones you rarely use."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _query_tcc(self, db_path: str) -> "list[str] | None":
        """Apps with Accessibility access in one TCC database.

        Returns None if the database could not be read (no Full Disk Access,
        missing file, locked); [] means it was read and nobody has access.
        """
        try:
            result = subprocess.run(
                [
                    "sqlite3",
                    db_path,
                    "SELECT client FROM access WHERE service='kTCCServiceAccessibility' AND auth_value=2",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        return [line for line in result.stdout.strip().split("\n") if line]

    APP_DIRS = (
        "/Applications",
        "/Applications/Utilities",
        "/System/Applications",
        "/System/Applications/Utilities",
    )

    def _installed_apps(self) -> dict:
        """Bundle id -> app path for apps in the standard Applications folders."""
        found: dict = {}
        dirs = [Path(d) for d in self.APP_DIRS] + [Path.home() / "Applications"]
        for d in dirs:
            try:
                apps = sorted(d.glob("*.app"))
            except OSError:
                continue
            for app in apps:
                try:
                    with open(app / "Contents" / "Info.plist", "rb") as fh:
                        bid = plistlib.load(fh).get("CFBundleIdentifier")
                except Exception:
                    continue
                if bid and bid not in found:
                    found[bid] = str(app)
        return found

    def _exists_anywhere(self, bundle_id: str) -> bool:
        """Does Spotlight know of any app bundle with this ID? Unknown -> True
        (keep the cautious answer if we can't tell)."""
        if not re.fullmatch(r"[A-Za-z0-9._-]+", bundle_id):
            return True
        try:
            r = subprocess.run(
                ["mdfind", f"kMDItemCFBundleIdentifier == '{bundle_id}'"],
                capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return True
        if r.returncode != 0:
            return True
        return bool(r.stdout.strip())

    def _is_developer_signed(self, app_path: str) -> bool:
        """True if the app's signature verifies and names a developer team."""
        try:
            verify = subprocess.run(
                ["codesign", "--verify", app_path],
                capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL,
            )
            if verify.returncode != 0:
                return False
            info = subprocess.run(
                ["codesign", "-dv", "--verbose=2", app_path],
                capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        m = re.search(r"TeamIdentifier=(\S+)", (info.stderr or "") + (info.stdout or ""))
        return bool(m) and m.group(1) != "not"
