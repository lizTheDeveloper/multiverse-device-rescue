import json
import os
import plistlib
import subprocess
from datetime import datetime, timedelta, timezone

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
    name = "software_inventory"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "30s"

    # system_profiler lists Apple's own apps but, on some Macs, none of the apps
    # the person installed, so these folders are read directly as well.
    application_dirs = [
        "/Applications",
        "/Applications/Utilities",
        os.path.expanduser("~/Applications"),
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        profiler_apps = self._get_applications_data()
        folder_apps = self._scan_application_folders()
        if profiler_apps is None and not folder_apps:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "The list of installed apps couldn't be read (the system "
                    "report failed or timed out and the Applications folders "
                    "were empty or unreadable), so no apps were checked."
                ),
            )
        apps_data = list(profiler_apps or [])
        known_paths = {a.get("path") for a in apps_data if a.get("path")}
        apps_data.extend(a for a in folder_apps if a.get("path") not in known_paths)

        old_1year_apps = []
        old_2year_apps = []

        now = datetime.now().astimezone()
        one_year_ago = now - timedelta(days=365)
        two_years_ago = now - timedelta(days=730)

        for app in apps_data:
            app_name = app.get("_name") or "An app with no name"
            app_version = app.get("version") or ""
            last_modified = _parse_date(app.get("lastModified"))

            if last_modified:
                if last_modified < two_years_ago:
                    old_2year_apps.append((app_name, app_version, last_modified))
                elif last_modified < one_year_ago:
                    old_1year_apps.append((app_name, app_version, last_modified))

        # Create findings for old apps (2+ years)
        if old_2year_apps:
            app_names = [_label(name, version) for name, version, _ in old_2year_apps]
            findings.append(
                Finding(
                    title=(
                        f"{len(old_2year_apps)} app(s) haven't been updated in over 2 years"
                    ),
                    description=(
                        f"We found {len(old_2year_apps)} apps whose files haven't changed "
                        "in more than two years. That is only a rough sign (some apps update "
                        "themselves somewhere else). Older apps often miss important security "
                        f"fixes that protect your device. These are the apps: {_short_list(app_names)}.\n\n"
                        "What to do: Open each app listed above and check for updates. "
                        "If an app has an update available, install it. If an app is "
                        "no longer supported by its developer, consider replacing it "
                        "with a current alternative."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "old_2year_apps",
                        "apps": app_names,
                        "count": len(old_2year_apps),
                    },
                )
            )

        # Create findings for old apps (1+ year)
        if old_1year_apps:
            app_names = [_label(name, version) for name, version, _ in old_1year_apps]
            findings.append(
                Finding(
                    title=f"{len(old_1year_apps)} app(s) haven't been updated in over a year",
                    description=(
                        f"We found {len(old_1year_apps)} apps that haven't been updated "
                        "in more than a year (judged by when their files last changed). Keeping apps current helps ensure they "
                        "work properly and include the latest security protections. These "
                        f"are the apps: {_short_list(app_names)}.\n\n"
                        "What to do: Open each app listed above and check for updates. "
                        "If an update is available, install it to keep your software "
                        "secure."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "old_1year_apps",
                        "apps": app_names,
                        "count": len(old_1year_apps),
                    },
                )
            )

        # Add info finding with summary
        findings.append(
            Finding(
                title=f"Apps on your Mac: {len(apps_data)} installed",
                description=f"Total: {len(apps_data)} apps. Old (2+ years): {len(old_2year_apps)}. "
                f"Old (1+ year): {len(old_1year_apps)}.",
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "software_summary",
                    "total_apps": len(apps_data),
                    "old_2year_count": len(old_2year_apps),
                    "old_1year_count": len(old_1year_apps),
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "old_2year_apps":
                actions.append(
                    Action(
                        title="Update or remove 2+ year old applications",
                        description="Apps older than 2 years may have unpatched security "
                        "vulnerabilities. Consider updating them or removing them if no longer "
                        "needed. Check the App Store or vendors' websites for updates.",
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "old_1year_apps":
                actions.append(
                    Action(
                        title="Update applications not updated in 1+ year",
                        description="Apps not updated for over a year should be checked for "
                        "security updates. Visit the App Store or vendor websites to update them.",
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "software_summary":
                actions.append(
                    Action(
                        title="Software inventory summary",
                        description=f"Total applications: {finding.data.get('total_apps', 0)}. "
                        f"See detailed findings above for applications needing attention.",
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_applications_data(self) -> list[dict] | None:
        """Apps from `system_profiler SPApplicationsDataType -json`, or None if it failed."""
        try:
            result = subprocess.run(
                ["system_profiler", "SPApplicationsDataType", "-json"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=35,
            )
            if result.returncode != 0:
                return None
            data = json.loads(result.stdout)
            apps = data.get("SPApplicationsDataType", [])
            return apps if isinstance(apps, list) else None
        except (subprocess.SubprocessError, ValueError, OSError):
            return None

    def _scan_application_folders(self) -> list[dict]:
        """Read each .app bundle's Info.plist in the Applications folders."""
        apps = []
        for folder in self.application_dirs:
            try:
                entries = sorted(os.scandir(folder), key=lambda e: e.name)
            except OSError:
                continue
            for entry in entries:
                if not entry.name.endswith(".app") or not entry.is_dir():
                    continue
                info = {}
                mtime = None
                try:
                    # The bundle folder's own date is useless (self-updating apps
                    # replace files inside it, and some bundles are dated 1979);
                    # Info.plist is rewritten whenever the app changes version.
                    plist_path = os.path.join(entry.path, "Contents", "Info.plist")
                    mtime = os.stat(plist_path).st_mtime
                    with open(plist_path, "rb") as fh:
                        info = plistlib.load(fh)
                except Exception:  # unreadable or malformed plist (expat errors aren't ValueError)
                    # Not a normal Mac app bundle (or unreadable): still counted by name.
                    info = info or {}
                newest = _newest_bundle_date(entry.path, info, mtime)
                apps.append({
                    "_name": info.get("CFBundleDisplayName") or info.get("CFBundleName") or entry.name[:-4],
                    "version": info.get("CFBundleShortVersionString") or "",
                    "lastModified": (
                        datetime.fromtimestamp(newest, timezone.utc).isoformat() if newest else None
                    ),
                    "path": entry.path,
                })
        return apps


def _label(name: str, version: str) -> str:
    return f"{name} ({version})" if version else name


def _short_list(names: list[str], limit: int = 15) -> str:
    if len(names) <= limit:
        return ", ".join(names)
    return ", ".join(names[:limit]) + f", and {len(names) - limit} more"


def _parse_date(date_str) -> datetime | None:
    """Parse ISO datetimes (with or without 'Z'/offset) into an aware datetime."""
    if not date_str or not isinstance(date_str, str):
        return None
    try:
        parsed = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.astimezone()


_EARLIEST_PLAUSIBLE = 978307200  # 2001-01-01; reproducible builds stamp files 1980/1970


def _newest_bundle_date(app_path: str, info: dict, plist_mtime):
    """Newest believable date among Info.plist, the bundle folder and its program."""
    candidates = [plist_mtime]
    exe = info.get("CFBundleExecutable")
    paths = [app_path]
    if exe:
        paths.append(os.path.join(app_path, "Contents", "MacOS", str(exe)))
    for path in paths:
        try:
            candidates.append(os.stat(path).st_mtime)
        except OSError:
            pass
    good = [c for c in candidates if c and c >= _EARLIEST_PLAUSIBLE]
    return max(good) if good else None  # None = unknown: no "not updated" claim
