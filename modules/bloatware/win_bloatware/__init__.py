import json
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
from rescue.runtime import content_file

DATA_FILE = content_file("modules/bloatware/win_bloatware/data/known_bloatware.json")


class Module(ModuleBase):
    name = "win_bloatware"
    category = "bloatware"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        installed_apps = self._get_installed_apps()
        if installed_apps is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows would not list the installed Store apps, so they were not "
                    "checked. That is not the same as having no extra apps."
                ),
            )
        known_bloatware = _load_known_bloatware()

        findings = []
        bloatware_found = []

        # Check each installed app against known bloatware
        for app_name, publisher in installed_apps:
            entry = _match_bloatware(app_name, publisher, known_bloatware)
            if entry is not None:
                bloatware_found.append(entry)
                findings.append(
                    Finding(
                        title=f"Pre-installed app found: {entry['name']}",
                        description=(
                            f"Your computer comes with {entry['name']} installed. {entry['description']} "
                            f"Removing it could free up {entry['estimated_resource_savings']}.\n\n"
                            "It is optional software, not a problem on its own.\n\n"
                            "What to do: If you do not use this app, you can uninstall "
                            "it to improve performance. Go to Settings > Apps > Installed "
                            f"apps, find {entry['name']}, and select Uninstall."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "app_name": app_name,
                            "bloatware_name": entry["name"],
                            "publisher": publisher,
                            "resource_savings": entry["estimated_resource_savings"],
                        },
                    )
                )

        # Add INFO finding with summary
        total_count = len(installed_apps)
        bloatware_count = len(bloatware_found)
        findings.append(
            Finding(
                title=f"Your apps: {total_count} installed, {bloatware_count} known extra software",
                description=(
                    f"Your system has {total_count} installed Store apps. "
                    f"{bloatware_count} of them are on the list of optional pre-installed apps. "
                    f"Removing apps you don't use frees some disk space."
                ),
                severity=Severity.INFO,
                category=self.category,
                data={
                    "total_apps": total_count,
                    "bloatware_count": bloatware_count,
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if "bloatware_name" in finding.data:
                # Individual bloatware app removal instruction
                app_name = finding.data.get("app_name", "unknown")
                bloatware_name = finding.data.get("bloatware_name", "unknown")
                actions.append(
                    Action(
                        title=f"Remove bloatware: {bloatware_name}",
                        description=(
                            f"To remove '{app_name}' from your system:\n"
                            f"1. Open Settings (Win + I)\n"
                            f"2. Go to Apps > Installed apps\n"
                            f"3. Search for '{app_name}' in the list\n"
                            f"4. Click on it and select 'Uninstall'\n"
                            f"5. Follow the prompts to complete removal"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif "total_apps" in finding.data:
                # Summary action with general guidance
                total = finding.data.get("total_apps", 0)
                bloatware = finding.data.get("bloatware_count", 0)
                actions.append(
                    Action(
                        title=f"Review and remove bloatware ({bloatware} found)",
                        description=(
                            f"Your system has {total} installed Store apps, with {bloatware} on the optional pre-installed list. "
                            f"Review the apps above and use the removal instructions to uninstall the ones you don't need. "
                            f"Removing bloatware can free up disk space and improve system performance, especially on older machines."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_installed_apps(self) -> list[tuple[str, str]] | None:
        """
        Get installed UWP/Store apps using PowerShell Get-AppxPackage.
        Returns list of (Name, Publisher) tuples, or None if they could not be listed
        (the CSV always has a header row, so empty output is a failure).
        """
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-AppxPackage | Select-Object Name, Publisher | ConvertTo-Csv -NoTypeInformation",
                ],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, FileNotFoundError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        apps = []
        lines = result.stdout.strip().split("\n")
        # Skip header line
        for line in lines[1:]:
            if line.strip():
                parts = _parse_csv_line(line)
                if len(parts) >= 2:
                    apps.append((parts[0].strip('"'), parts[1].strip('"')))
        return apps


def _load_known_bloatware() -> list[dict]:
    """Load known bloatware list from JSON data file."""
    with open(DATA_FILE) as f:
        return json.load(f)


def _match_bloatware(
    app_name: str, publisher: str, known_bloatware: list[dict]
) -> dict | None:
    """Check if app matches any known bloatware entry."""
    app_name_lower = app_name.lower()
    publisher_lower = publisher.lower()

    for entry in known_bloatware:
        publisher_pattern = entry["publisher_pattern"].lower()
        app_pattern = entry.get("app_pattern", "").lower()

        # Match by both publisher AND app pattern
        if publisher_pattern in publisher_lower and app_pattern in app_name_lower:
            return entry

    return None


def _parse_csv_line(line: str) -> list[str]:
    """Simple CSV parser for quoted fields."""
    parts = []
    current = ""
    in_quotes = False

    for char in line:
        if char == '"':
            in_quotes = not in_quotes
        elif char == "," and not in_quotes:
            parts.append(current)
            current = ""
            continue
        current += char

    if current:
        parts.append(current)

    return parts
