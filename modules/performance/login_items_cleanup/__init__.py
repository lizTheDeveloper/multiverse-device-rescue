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

# Known resource-heavy apps that slow down boot when in login items
RESOURCE_HEAVY_APPS = {
    "Dropbox",
    "Google Drive",
    "OneDrive",
    "Creative Cloud",
    "Steam",
    "Spotify",
    "Slack",
    "Discord",
    "Adobe",
    "Zoom",
    "Microsoft Teams",
}


class Module(ModuleBase):
    name = "login_items_cleanup"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked: list[str] = []

        items = self._get_login_items()
        agents = self._get_loaded_launch_agents()
        if items is None and agents is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "Your Mac's list of startup items could not be read, so "
                    "nothing was checked."
                ),
            )
        if items is None:
            not_checked.append(
                "the list of apps that open at login (macOS did not let this "
                "check read it)"
            )
            items = []
        if agents is None:
            not_checked.append("which background tasks are running from your LaunchAgents folder")
            agents = []

        names = [i["name"] for i in items]
        item_count = len(items)
        broken_items = [i["name"] for i in items if not Path(i["path"]).exists()]
        resource_heavy = self._identify_resource_heavy(names)

        if items or agents:
            desc = f"{item_count} app(s) open when you log in"
            if names:
                desc += f": {', '.join(names)}"
            desc += ". "
            if agents:
                desc += (
                    f"{len(agents)} background task(s) from your own LaunchAgents "
                    f"folder are also running: {', '.join(agents)}. "
                )
            desc += "Each startup app adds to boot time and memory use."
            findings.append(
                Finding(
                    title=f"Programs that start at login: {item_count}",
                    description=desc,
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "login_items_list",
                        "count": item_count,
                        "items": names,
                        "launch_agents": agents,
                    },
                )
            )

        # Flag WARNING if more than 8 apps open at login
        if item_count > 8:
            findings.insert(
                0,
                Finding(
                    title=f"Many apps start automatically ({item_count})",
                    description=(
                        f"Your Mac is set to open {item_count} apps every time you log in. "
                        "Having this many apps start at once can make your computer "
                        "feel slower while it boots up.\n\n"
                        "What to do: Open System Settings > General > Login Items & Extensions. Look "
                        "for apps you don't use every day and click the minus button "
                        "to stop them from starting automatically."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "excessive_login_items",
                        "count": item_count,
                    },
                ),
            )

        # Known-to-be-big apps. This is a name list, not a measurement.
        if resource_heavy:
            findings.insert(
                0,
                Finding(
                    title=f"Some startup apps are known to be heavy ({len(resource_heavy)})",
                    description=(
                        f"{', '.join(resource_heavy)} open when you log in. Apps like "
                        "these are often big on memory or processing power, though we "
                        "haven't measured how much they use on your Mac.\n\n"
                        "What to do: Open System Settings > General > Login Items & Extensions. If "
                        "you don't need these apps to start immediately, click the minus "
                        "button to disable them. You can still open them manually later."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "resource_heavy_items",
                        "items": resource_heavy,
                        "count": len(resource_heavy),
                    },
                ),
            )

        if broken_items:
            findings.insert(
                0,
                Finding(
                    title=f"Old startup entries for missing apps ({len(broken_items)})",
                    description=(
                        f"Your Mac is trying to start {', '.join(broken_items)}, but "
                        "the files they point to are no longer there. These leftover "
                        "entries don't cause harm, but they can clutter your startup "
                        "list.\n\n"
                        "What to do: Open System Settings > General > Login Items & Extensions. Find "
                        "these names in the list and click the minus button to remove "
                        "them. This is safe and cleans up your settings."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "broken_login_items",
                        "items": broken_items,
                        "count": len(broken_items),
                    },
                ),
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Part of the startup list couldn't be checked",
                    description=(
                        "This check could not read: "
                        + "; ".join(not_checked)
                        + ". That part is not checked, which is not the same as "
                        "having nothing there."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.login_items_cleanup.couldnt_check",
                    data={"type": "couldnt_check", "not_checked": not_checked},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            finding_type = finding.data.get("type", "unknown")

            if finding_type == "login_items_list":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"Login items count: {count}",
                        description=(
                            f"System has {count} login item(s). To manage login items:\n"
                            f"1. Open System Settings > General > Login Items\n"
                            f"2. Review each item and disable unnecessary ones\n"
                            f"3. Remove items by selecting and clicking the minus (-) button"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "excessive_login_items":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"Excessive login items ({count})",
                        description=(
                            f"You have {count} login items. Recommended maximum is 8. To reduce:\n"
                            f"1. Open System Settings > General > Login Items\n"
                            f"2. Identify which apps you actually need at startup\n"
                            f"3. Remove unnecessary items by selecting and clicking the minus (-) button\n"
                            f"4. Consider cloud services (Dropbox, OneDrive, Google Drive) as non-essential\n"
                            f"5. Disable communication apps (Slack, Discord, Teams) if not required at boot"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "resource_heavy_items":
                items = finding.data.get("items", [])
                actions.append(
                    Action(
                        title=f"Resource-heavy login items: {', '.join(items)}",
                        description=(
                            f"The following resource-intensive apps are in login items:\n"
                            f"{', '.join(items)}\n\n"
                            f"To disable them:\n"
                            f"1. Open System Settings > General > Login Items\n"
                            f"2. Find each app and remove by clicking the minus (-) button\n"
                            f"3. You can still launch them manually when needed"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "broken_login_items":
                items = finding.data.get("items", [])
                actions.append(
                    Action(
                        title=f"Broken login items: {', '.join(items)}",
                        description=(
                            f"The following login items reference uninstalled apps:\n"
                            f"{', '.join(items)}\n\n"
                            f"To remove them:\n"
                            f"1. Open System Settings > General > Login Items\n"
                            f"2. Select each broken item and click the minus (-) button"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_login_items(self) -> "list[dict] | None":
        """Apps that open at login, as {"name", "path"} (None if unreadable).

        System Events lists login items by path; the same app can appear twice,
        and an app extension (e.g. Speedify's PacketTunnelMac.appex) is listed
        by its real location, so we judge "missing" by the path, not the name.
        """
        try:
            result = subprocess.run(
                [
                    "osascript",
                    "-e",
                    'tell application "System Events" to get the path of every login item',
                ],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.SubprocessError, OSError):
            return None
        if result.returncode != 0:
            return None
        out = result.stdout.strip()
        items: list[dict] = []
        seen: set[str] = set()
        for path in re.split(r",\s+(?=/)", out) if out else []:
            path = path.strip()
            if not path.startswith("/") or path in seen:
                continue
            seen.add(path)
            name = Path(path).name
            for ext in (".app", ".appex"):
                if name.endswith(ext):
                    name = name[: -len(ext)]
            items.append({"name": name, "path": path})
        return items

    def _get_loaded_launch_agents(self) -> "list[str] | None":
        """Labels of ~/Library/LaunchAgents plists that are loaded right now."""
        agents_dir = Path.home() / "Library" / "LaunchAgents"
        try:
            result = subprocess.run(
                ["launchctl", "list"],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.SubprocessError, OSError):
            return None
        if result.returncode != 0:
            return None
        loaded = set()
        for line in result.stdout.splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) == 3:
                loaded.add(parts[2].strip())
        labels = []
        if agents_dir.exists():
            try:
                for plist_file in sorted(agents_dir.glob("*.plist")):
                    label = plist_file.stem
                    try:
                        with open(plist_file, "rb") as fh:
                            label = str(plistlib.load(fh).get("Label") or label)
                    except Exception:
                        pass
                    if label in loaded:
                        labels.append(label)
            except OSError:
                return None
        return labels

    def _identify_resource_heavy(self, items: list[str]) -> list[str]:
        """Identify known resource-heavy apps in login items."""
        heavy = []

        for item in items:
            for heavy_app in RESOURCE_HEAVY_APPS:
                if heavy_app.lower() in item.lower():
                    heavy.append(item)
                    break

        return heavy
