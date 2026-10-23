import re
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
    name = "display_config"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "3s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        system_profiler_output = self._run_system_profiler()
        if system_profiler_output is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "Couldn't get the display report from your Mac (it failed or timed out), "
                    "so displays were not checked."
                ),
            )
        displays = _parse_system_profiler(system_profiler_output)

        # The report worked but lists no displays (for example a Mac with no screen attached)
        if not displays:
            findings.append(
                Finding(
                    title="No display information available",
                    description=(
                        "Your Mac's display report did not list any screens, "
                        "so there is nothing to check."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "no_display_info"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # List all displays
        display_summary = ", ".join(
            [f"{d['name']} ({d.get('resolution', 'resolution not shown')})" for d in displays]
        )
        findings.append(
            Finding(
                title="Your connected displays",
                description=f"Connected displays: {display_summary}.",
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "display_list",
                    "displays": displays,
                    "count": len(displays),
                },
            )
        )

        # A Retina screen set to a non-default "looks like" size is drawn at a
        # fractional scale, which can look slightly softer. Not a fault.
        for display in displays:
            if display.get("is_scaled"):
                findings.append(
                    Finding(
                        title=f"Display '{display['name']}' uses a scaled setting",
                        description=(
                            f"Your screen '{display['name']}' has {display['resolution']} "
                            f"but is set to look like {display['ui_looks_like']}. "
                            "Scaled settings can make text look slightly softer. This is a "
                            "choice, not a fault.\n\n"
                            "What to do (optional): Open System Settings > Displays and pick "
                            "the 'Default' option if text looks soft to you."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "scaled_resolution",
                            "display": display["name"],
                            "resolution": display["resolution"],
                        },
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "display_list":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title="Display configuration documented",
                        description=(
                            f"System has {count} connected display(s). "
                            "Monitor displays for connectivity and resolution issues. "
                            "In System Settings > Displays, verify that each display is "
                            "running at its native (recommended) resolution for optimal "
                            "sharpness and color accuracy."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_display_info":
                actions.append(
                    Action(
                        title="Display information unavailable",
                        description=(
                            "Unable to retrieve display configuration. This may occur on "
                            "systems with display issues or in remote sessions. "
                            "Visit System Settings > Displays to manually verify your "
                            "display configuration."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "scaled_resolution":
                display_name = finding.data.get("display", "Unknown")
                actions.append(
                    Action(
                        title=f"Adjust '{display_name}' resolution",
                        description=(
                            f"Display '{display_name}' is currently running at a scaled "
                            "resolution. For crisp text and images, open System Settings > "
                            "Displays and select the 'native' or 'recommended' resolution. "
                            "Note: Lower resolutions may increase text size, but provide "
                            "better sharpness. Scaled resolutions use software scaling which "
                            "can reduce performance and image quality."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )


        return FixResult(module_name=self.name, actions=actions)

    def _run_system_profiler(self) -> str | None:
        """Run system_profiler SPDisplaysDataType; None if it could not run."""
        try:
            result = subprocess.run(
                ["system_profiler", "SPDisplaysDataType"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        return result.stdout


def _parse_system_profiler(output: str) -> list[dict]:
    """Extract displays from `system_profiler SPDisplaysDataType`.

    Real layout: under each GPU, a "Displays:" line, then one heading per display
    ("Color LCD:") with its properties indented two more spaces.
    """
    displays: list[dict] = []
    current = None
    displays_indent = None
    for raw in output.split("\n"):
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if line == "Displays:":
            displays_indent = indent
            current = None
            continue
        if displays_indent is None:
            continue
        if indent <= displays_indent:
            displays_indent = None  # left the Displays section
            current = None
            continue
        if indent == displays_indent + 2 and line.endswith(":"):
            current = {"name": line[:-1]}
            displays.append(current)
        elif current is not None and ":" in line:
            key, value = (x.strip() for x in line.split(":", 1))
            if key == "Resolution":
                current["resolution"] = value
            elif key == "UI Looks like":
                current["ui_looks_like"] = value
            elif key == "Connection Type":
                current["connection"] = value
            elif key == "Display Type":
                current["display_type"] = value

    for d in displays:
        d["is_scaled"] = _is_scaled(d)
    return displays


def _is_scaled(display: dict) -> bool:
    res = re.match(r"(\d+) x (\d+)", display.get("resolution", ""))
    ui = re.match(r"(\d+) x (\d+)", display.get("ui_looks_like", ""))
    if not res or not ui or "Retina" not in display.get("resolution", ""):
        return False
    return int(res.group(1)) != int(ui.group(1)) * 2
