import json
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
from rescue.runtime import content_file

DATA_FILE = content_file("modules/bloatware/login_items/data/known_bloatware.json")


class Module(ModuleBase):
    name = "login_items"
    category = "bloatware"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "3s"

    def check(self, profile: SystemProfile) -> CheckResult:
        login_items = self._get_login_items()
        if login_items is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Couldn't ask macOS for your login items (System Events didn't "
                    "answer, or this app isn't allowed to ask), so they weren't checked."
                ),
            )
        known_bloatware = _load_known_bloatware()

        findings = []

        # Flag each login item as INFO
        for item in login_items:
            entry = _match_bloatware(item, known_bloatware)
            if entry is not None:
                # Matched bloatware - flag as WARNING
                findings.append(
                    Finding(
                        title=(
                            f"Known extra software starts at login: {entry['name']}"
                        ),
                        description=(
                            f"Your Mac automatically launches {entry['name']} every time "
                            "you start up. This is a known piece of extra software (often "
                            "called 'bloatware') that comes with some apps. It isn't "
                            "harmful, but it can slow down your computer.\n\n"
                            "What to do: Open System Settings > General > Login Items & Extensions. "
                            f"Find {entry['name']} in the list and click the minus button "
                            "to stop it from starting automatically."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"item_name": item, "bloatware_name": entry["name"]},
                    )
                )
            else:
                # Unmatched login item - flag as INFO
                findings.append(
                    Finding(
                        title=f"Login item: {item}",
                        description=(
                            "An app in your 'Open at Login' list, which launches when you "
                            "log in. Apps that start background helpers on their own are "
                            "listed separately in System Settings > General > Login Items "
                            "& Extensions, under 'Allow in the Background', and are not "
                            "included here."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"item_name": item},
                    )
                )

        # Flag WARNING if too many login items
        if len(login_items) > 10:
            findings.append(
                Finding(
                    title=(
                        f"Many apps start automatically when your Mac boots ({len(login_items)})"
                    ),
                    description=(
                        f"Your Mac has {len(login_items)} apps set to launch every time "
                        "you turn it on. When many apps start at once, your computer "
                        "takes longer to be ready to use.\n\n"
                        "What to do: Open System Settings > General > Login Items & Extensions. Look "
                        "at the list of apps that start at login. Turn off any you don't "
                        "use often by clicking the minus button."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"count": len(login_items)},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if "item_name" in finding.data:
                item_name = finding.data["item_name"]
                actions.append(
                    Action(
                        title=f"Remove login item: {item_name}",
                        description=(
                            f"To remove '{item_name}' from login items, open System Settings > "
                            f"General > Login Items and remove it from the 'Open at Login' list."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif "count" in finding.data:
                # This is the "too many items" finding - provide general guidance
                actions.append(
                    Action(
                        title="Review and reduce login items",
                        description=(
                            "Open System Settings > General > Login Items and review your login items. "
                            "Remove any items you don't need to launch at startup, especially background helpers and auto-updaters."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_login_items(self) -> list[str] | None:
        """Login items from System Events, or None if they couldn't be read.

        This is the 'Open at Login' list only. Background items that apps register
        for themselves are in the background task database (`sfltool dumpbtm`),
        which needs administrator rights to read, so it is not used here.
        """
        try:
            result = subprocess.run(
                [
                    "osascript",
                    "-e",
                    "tell application \"System Events\" to get the name of every login item",
                ],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        if not result.stdout.strip():
            return []
        # Output is comma-space separated on a single line. The same app can be
        # listed twice (e.g. added twice), so show each name once.
        items: list[str] = []
        for item in result.stdout.strip().split(", "):
            item = item.strip()
            if item and item not in items:
                items.append(item)
        return items


def _load_known_bloatware() -> list[dict]:
    with open(DATA_FILE) as f:
        return json.load(f)


def _match_bloatware(item_name: str, known_bloatware: list[dict]) -> dict | None:
    item_lower = item_name.lower()
    for entry in known_bloatware:
        if entry["name_pattern"].lower() in item_lower:
            return entry
    return None
