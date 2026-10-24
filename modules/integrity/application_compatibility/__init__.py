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
    name = "application_compatibility"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 40
    depends_on = []
    estimated_duration = "10s"

    # system_profiler lists Apple's own apps but, on some Macs, none of the apps
    # the person installed, so these folders are read directly as well.
    application_dirs = [
        "/Applications",
        "/Applications/Utilities",
        os.path.expanduser("~/Applications"),
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        profiler_apps = self._get_profiler_apps()
        folder_apps = self._scan_application_folders()
        if profiler_apps is None and not folder_apps:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "The list of installed apps couldn't be read (the system "
                    "report failed or timed out and the Applications folders "
                    "were empty or unreadable), so app compatibility was not checked."
                ),
            )
        apps_list = list(profiler_apps or [])
        known_paths = {a.get("path") for a in apps_list if a.get("path")}
        apps_list.extend(a for a in folder_apps if a.get("path") not in known_paths)

        # Categorize applications by architecture
        bit_32_apps = [app for app in apps_list if app.get("kind") == "Intel (32-bit)"]
        intel_apps = [app for app in apps_list if app.get("kind") == "Intel"]
        arm_apps = [app for app in apps_list if app.get("kind") == "Apple Silicon"]
        universal_apps = [app for app in apps_list if app.get("kind") == "Universal"]

        # Flag 32-bit apps (WARNING: won't run on Catalina+)
        if bit_32_apps:
            app_names = [app.get("name", "Unknown") for app in bit_32_apps]
            findings.append(
                Finding(
                    title=f"Found {len(bit_32_apps)} 32-bit application(s)",
                    description=(
                        f"Your Mac has {len(bit_32_apps)} older apps that won't run on "
                        f"modern macOS versions: {', '.join(app_names[:5])}{'...' if len(app_names) > 5 else ''}. "
                        "These apps simply cannot open.\n\n"
                        "What to do: Look for updated versions of these apps in the App "
                        "Store or on the developer's website. If no update exists, you "
                        "may need to find a replacement."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "32bit_apps", "apps": app_names},
                )
            )

        # Check for Intel apps on Apple Silicon without Rosetta 2
        if profile.architecture == "arm64" and intel_apps:
            rosetta_installed = self._check_rosetta_installed()
            if rosetta_installed is None:
                findings.append(
                    Finding(
                        title="Couldn't check for Rosetta 2",
                        description=(
                            f"This Mac has {len(intel_apps)} Intel-only app(s), but the "
                            "check for Rosetta 2 (the translator that lets them run) "
                            "didn't finish, so it is not known whether they will open."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "rosetta_unknown", "apps": [a.get("name") for a in intel_apps][:10]},
                    )
                )
            elif not rosetta_installed:
                app_names = [app.get("name", "Unknown") for app in intel_apps]
                findings.append(
                    Finding(
                        title="Intel-only apps found without Rosetta 2",
                        description=(
                            f"Your Mac has {len(intel_apps)} apps designed for older Intel "
                            "chips, but the translator needed to run them (Rosetta 2) "
                            "is missing. These apps will not open.\n\n"
                            "What to do: Open one of these apps. macOS offers to install "
                            "Rosetta; click Install."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"check": "intel_without_rosetta", "apps": app_names[:10]},
                    )
                )
            else:
                # Just info: Intel apps present but Rosetta is available
                app_names = [app.get("name", "Unknown") for app in intel_apps]
                findings.append(
                    Finding(
                        title=f"{len(intel_apps)} Intel apps on Apple Silicon",
                        description=(
                            f"This Apple Silicon Mac has {len(intel_apps)} Intel-only application(s). "
                            f"These apps run via Rosetta 2 translation, which may impact performance. "
                            f"Consider upgrading to native Apple Silicon versions when available."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "intel_with_rosetta", "apps": app_names[:10]},
                    )
                )

        # Check for outdated applications (>2 years without update)
        outdated_apps = []
        cutoff_date = datetime.now().astimezone() - timedelta(days=365*2)
        for app in apps_list:
            last_modified = _parse_date(app.get("last_modified"))
            if last_modified and last_modified < cutoff_date:
                outdated_apps.append({
                    "name": app.get("name", "Unknown"),
                    "last_modified": last_modified
                })

        if outdated_apps and len(outdated_apps) > 0:
            # Only flag as INFO for now, as old doesn't always mean broken
            app_names = [app["name"] for app in outdated_apps[:5]]
            findings.append(
                Finding(
                    title=f"{len(outdated_apps)} apps not updated in 2+ years",
                    description=(
                        f"These {len(outdated_apps)} application(s) haven't been updated in over 2 years: "
                        f"{', '.join(app_names)}{'...' if len(outdated_apps) > 5 else ''}. "
                        f"While they may still work, consider updating or replacing them for "
                        f"security and compatibility reasons."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "outdated_apps", "apps": app_names, "total_count": len(outdated_apps)},
                )
            )

        # Provide architecture breakdown as INFO
        findings.append(
            Finding(
                title="Your app types",
                description=(
                    f"Installed applications: {len(apps_list)} total. "
                    f"Architecture breakdown: {len(universal_apps)} Universal, "
                    f"{len(arm_apps)} Apple Silicon native, "
                    f"{len(intel_apps)} Intel-only, "
                    f"{len(bit_32_apps)} 32-bit"
                    + (f"; {len(apps_list) - len(bit_32_apps) - len(intel_apps) - len(arm_apps) - len(universal_apps)} "
                       "whose type couldn't be told (for example iPhone/iPad apps or scripts)."
                       if len(apps_list) != len(bit_32_apps) + len(intel_apps) + len(arm_apps) + len(universal_apps)
                       else ".")
                ),
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "architecture_breakdown",
                    "total": len(apps_list),
                    "universal": len(universal_apps),
                    "apple_silicon": len(arm_apps),
                    "intel": len(intel_apps),
                    "32bit": len(bit_32_apps),
                    "unknown_type": len(apps_list) - len(bit_32_apps) - len(intel_apps) - len(arm_apps) - len(universal_apps),
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "rosetta_unknown":
                continue

            elif check == "32bit_apps":
                apps = finding.data.get("apps", [])
                actions.append(
                    Action(
                        title="Update or remove 32-bit applications",
                        description=(
                            f"The following 32-bit application(s) will not run on macOS Catalina or later: "
                            f"{', '.join(apps)}. "
                            f"Visit the developer's website or App Store to download 64-bit versions. "
                            f"If no 64-bit version is available, consider uninstalling the app or finding an alternative."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "intel_without_rosetta":
                apps = finding.data.get("apps", [])
                actions.append(
                    Action(
                        title="Install Rosetta 2 for Intel app compatibility",
                        description=(
                            f"This Apple Silicon Mac has Intel-only app(s) that require Rosetta 2: "
                            f"{', '.join(apps)}. "
                            "Open one of these apps; macOS then offers to install Rosetta 2, "
                            "and you click Install. Or, in Terminal, run: "
                            "softwareupdate --install-rosetta --agree-to-license"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "intel_with_rosetta":
                apps = finding.data.get("apps", [])
                actions.append(
                    Action(
                        title="Consider upgrading Intel apps to Apple Silicon versions",
                        description=(
                            f"These Intel-only application(s) on Apple Silicon Mac run via Rosetta 2 emulation: "
                            f"{', '.join(apps)}. "
                            f"For best performance, check the developer's website for native Apple Silicon versions "
                            f"and upgrade when available. Native apps will run faster with better battery life."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "outdated_apps":
                apps = finding.data.get("apps", [])
                total = finding.data.get("total_count", len(apps))
                actions.append(
                    Action(
                        title="Update outdated applications",
                        description=(
                            f"Found {total} application(s) not updated in >2 years: {', '.join(apps)}. "
                            f"Visit the App Store or developer websites to check for updates. "
                            f"Outdated software may have security vulnerabilities or compatibility issues. "
                            f"To check app version: App > About [App Name]. To check for updates: App Store > Updates."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "architecture_breakdown":
                breakdown = finding.data
                actions.append(
                    Action(
                        title="Application architecture summary",
                        description=(
                            f"Total applications: {breakdown.get('total')}. "
                            f"Universal (native on both architectures): {breakdown.get('universal')}. "
                            f"Apple Silicon native: {breakdown.get('apple_silicon')}. "
                            f"Intel (requires Rosetta 2 on Apple Silicon): {breakdown.get('intel')}. "
                            f"32-bit (deprecated, will not run on Catalina+): {breakdown.get('32bit')}."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_profiler_apps(self) -> list[dict] | None:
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
            raw = json.loads(result.stdout).get("SPApplicationsDataType", [])
            if not isinstance(raw, list):
                return None
        except (subprocess.SubprocessError, ValueError, OSError):
            return None
        apps = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            apps.append({
                "name": item.get("_name") or "An app with no name",
                "kind": _PROFILER_KINDS.get(item.get("arch_kind")),
                "version": item.get("version") or "",
                "last_modified": item.get("lastModified"),
                "path": item.get("path"),
            })
        return apps

    def _scan_application_folders(self) -> list[dict]:
        """Read each .app bundle's Info.plist and the architecture of its program."""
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
                    # Info.plist's date, not the folder's: self-updating apps replace
                    # files inside the bundle and some bundles are dated 1979.
                    plist_path = os.path.join(entry.path, "Contents", "Info.plist")
                    mtime = os.stat(plist_path).st_mtime
                    with open(plist_path, "rb") as fh:
                        info = plistlib.load(fh)
                except Exception:  # unreadable or malformed plist
                    info = info or {}
                executable = info.get("CFBundleExecutable")
                kind = None
                if executable:
                    kind = self._kind_of_program(
                        os.path.join(entry.path, "Contents", "MacOS", str(executable))
                    )
                newest = _newest_bundle_date(entry.path, info, mtime)
                apps.append({
                    "name": info.get("CFBundleDisplayName") or info.get("CFBundleName") or entry.name[:-4],
                    "kind": kind,
                    "version": info.get("CFBundleShortVersionString") or "",
                    "last_modified": (
                        datetime.fromtimestamp(newest, timezone.utc).isoformat() if newest else None
                    ),
                    "path": entry.path,
                })
        return apps

    def _kind_of_program(self, path: str) -> str | None:
        """Architecture of a program from `file -b`, or None if it can't be told."""
        try:
            result = subprocess.run(
                ["file", "-b", path],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return _kind_from_file_output(result.stdout) if result.returncode == 0 else None

    def _check_rosetta_installed(self) -> bool | None:
        """True/False if `arch -x86_64 /usr/bin/true` ran; None if it couldn't be tried."""
        try:
            result = subprocess.run(
                ["arch", "-x86_64", "/usr/bin/true"],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return None


# system_profiler -json "arch_kind" values
_PROFILER_KINDS = {
    "arch_arm_i64": "Universal",
    "arch_arm": "Apple Silicon",
    "arch_i64": "Intel",
}


def _kind_from_file_output(text: str) -> str | None:
    """Classify `file -b` output for a Mach-O program."""
    has_x86 = "x86_64" in text
    has_arm = "arm64" in text
    if has_x86 and has_arm:
        return "Universal"
    if has_arm:
        return "Apple Silicon"
    if has_x86:
        return "Intel"
    if "i386" in text:
        return "Intel (32-bit)"
    return None


def _parse_date(value) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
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
