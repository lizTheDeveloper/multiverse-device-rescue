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
    name = "display_issues"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "3s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get display info from system_profiler
        system_profiler_output = self._run_system_profiler()
        displays = _parse_system_profiler(system_profiler_output)

        # Check if any displays are found
        if not displays:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "macOS didn't list any displays, so display settings weren't checked."
                ),
            )

        # Report display configuration as INFO
        display_summary = ", ".join(
            [f"{d['name']} ({d.get('resolution') or 'resolution not shown'})" for d in displays]
        )
        findings.append(
            Finding(
                title="Display configuration",
                description=f"Connected displays: {display_summary}",
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "display_config",
                    "displays": displays,
                    "count": len(displays),
                },
            )
        )

        # Scaled (non-integer) resolution on a non-Retina screen can look soft.
        for display in displays:
            if display.get("is_scaled") and not display.get("is_retina"):
                findings.append(
                    Finding(
                        title=f"Display '{display['name']}' may look soft",
                        description=(
                            f"Your screen '{display['name']}' is 'looks like' "
                            f"{display['ui_resolution']}, but its own resolution is "
                            f"{display['resolution']}. When these differ by a fraction "
                            "the picture is stretched to fit, which can make text look "
                            "a little fuzzy.\n\n"
                            "What to do: Open System Settings, click Displays, and choose "
                            "the 'Default' resolution for this screen if the text looks "
                            "fuzzy to you."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "scaled_non_retina",
                            "display": display["name"],
                            "resolution": display["resolution"],
                        },
                    )
                )

        # Check for display mirroring (the "Mirror: On" line in each display's block)
        mirrored = [d["name"] for d in displays if d.get("mirror")]
        if mirrored:
            findings.append(
                Finding(
                    title="A screen is mirroring another display",
                    description=(
                        "Your Mac is showing the same picture on more than one screen "
                        f"({', '.join(mirrored)}). That is fine if you meant it, for "
                        "example for a TV or projector.\n\n"
                        "What to do: If you didn't mean to, open System Settings, click "
                        "Displays, and look for the 'Mirror' option."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "mirroring_enabled", "mirrored_displays": mirrored},
                )
            )

        # External monitors: anything that isn't the built-in screen
        for ext_display in [d for d in displays if d.get("external")]:
            refresh_rate = ext_display.get("refresh_rate") or "not shown"
            connection = ext_display.get("connection") or "a connection macOS doesn't name"
            findings.append(
                Finding(
                    title=f"External monitor: {ext_display['name']}",
                    description=(
                        f"External monitor connected via {connection}. "
                        f"Resolution: {ext_display.get('resolution') or 'not shown'}, "
                        f"Refresh rate: {refresh_rate}. "
                        "Verify the monitor is running at the correct refresh rate and resolution "
                        "for your use case. External displays sometimes default to lower refresh rates."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "external_monitor",
                        "display": ext_display["name"],
                        "connection": ext_display.get("connection"),
                        "resolution": ext_display.get("resolution"),
                        "refresh_rate": ext_display.get("refresh_rate"),
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "display_config":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title="Display configuration documented",
                        description=(
                            f"System has {count} connected display(s). "
                            "For optimal display performance and image quality, verify that each "
                            "display is running at its native (recommended) resolution. "
                            "Go to System Settings > Displays to check and adjust resolution settings."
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
                            "Unable to retrieve display configuration from system_profiler. "
                            "Manually check your display settings in System Settings > Displays "
                            "to verify proper configuration and resolution."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "scaled_non_retina":
                display_name = finding.data.get("display", "Unknown")
                actions.append(
                    Action(
                        title=f"Fix blurry text on '{display_name}'",
                        description=(
                            f"Display '{display_name}' is using scaled resolution on a non-Retina "
                            "display, causing blurry text. To fix: "
                            "1. Go to System Settings > Displays "
                            "2. Select the display "
                            "3. Choose the 'native' or 'recommended' resolution (usually marked) "
                            "4. Click 'Confirm' if prompted. "
                            "The display may look smaller, but text will be sharp and crisp. "
                            "Non-Retina displays cannot scale cleanly, so native resolution is best."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "non_native_resolution":
                display_name = finding.data.get("display", "Unknown")
                actions.append(
                    Action(
                        title=f"Switch '{display_name}' to native resolution",
                        description=(
                            f"Display '{display_name}' is not running at its native resolution. "
                            "This causes performance degradation due to software scaling. To fix: "
                            "1. Go to System Settings > Displays "
                            "2. Select the display "
                            "3. Choose the native (marked as 'recommended') resolution "
                            "4. Apply the change. "
                            "Your display will perform better and images will be sharper."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "mirroring_enabled":
                actions.append(
                    Action(
                        title="Disable accidental display mirroring",
                        description=(
                            "Display mirroring is currently enabled. If this was accidental, disable it: "
                            "1. Go to System Settings > Displays "
                            "2. Look for the 'Mirror Displays' or 'AirPlay' section "
                            "3. Uncheck 'Mirror Displays' or set AirPlay to 'Off'. "
                            "Disabling mirroring when you have multiple displays allows you to "
                            "use each display independently for more screen space."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "night_shift":
                actions.append(
                    Action(
                        title="Night Shift feature available",
                        description=(
                            "Night Shift is supported on this Mac. To adjust settings: "
                            "1. Go to System Settings > Displays > Night Shift "
                            "2. Enable/disable as desired "
                            "3. Set custom schedule if preferred. "
                            "Night Shift reduces blue light in the evening to reduce eye strain."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "true_tone":
                actions.append(
                    Action(
                        title="True Tone feature available",
                        description=(
                            "True Tone is supported on this Mac. To adjust settings: "
                            "1. Go to System Settings > Displays > True Tone "
                            "2. Enable/disable as desired. "
                            "True Tone automatically adjusts colors based on ambient light "
                            "for more natural-looking colors."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "external_monitor":
                display_name = finding.data.get("display", "Unknown")
                actions.append(
                    Action(
                        title=f"Verify external monitor settings: {display_name}",
                        description=(
                            f"External monitor '{display_name}' is connected. "
                            "Verify it's configured correctly: "
                            "1. Go to System Settings > Displays "
                            "2. Check that the resolution and refresh rate match the monitor's capabilities. "
                            "3. For best performance, use the monitor's native resolution. "
                            "External monitors sometimes default to lower refresh rates; "
                            "increasing to the monitor's max refresh rate can improve responsiveness."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_system_profiler(self) -> str:
        """Run system_profiler SPDisplaysDataType and return output."""
        try:
            result = subprocess.run(
                ["system_profiler", "SPDisplaysDataType"],
                capture_output=True,
                text=True,
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=30,
            )
            if result.returncode != 0:
                return ""
            return result.stdout
        except (OSError, subprocess.SubprocessError):
            return ""

def _parse_system_profiler(output: str) -> list[dict]:
    """Extract displays from system_profiler SPDisplaysDataType output.

    Real layout (macOS 12+): under each GPU a "Displays:" heading, then one
    "<name>:" block per display:

        Displays:
          Color LCD:
            Display Type: Built-in Liquid Retina XDR Display
            Resolution: 3024 x 1964 Retina
            Mirror: Off
            Connection Type: Internal
          LG ULTRAGEAR:
            Resolution: 2560 x 1440 (QHD/WQHD - Wide Quad High Definition)
            UI Looks like: 2560 x 1440 @ 120.00Hz
    """
    displays = []
    if not output:
        return displays

    heading_indent = None
    current = None

    def finish():
        nonlocal current
        if current is None:
            return
        native = _dims(current.get("resolution", ""))
        ui = _dims(current.get("ui_resolution", ""))
        current["is_scaled"] = bool(
            native and ui and ui != native
            # exactly half is the normal 2x HiDPI mode, not stretching
            and not (native[0] == ui[0] * 2 and native[1] == ui[1] * 2)
            and ui[0] < native[0]
        )
        internal = (
            current.get("connection") == "Internal"
            or current.get("display_type", "").startswith("Built-in")
        )
        current["external"] = not internal
        displays.append(current)
        current = None

    for line in output.split("\n"):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        text = line.strip()

        if text == "Displays:":
            finish()
            heading_indent = indent
            continue
        if heading_indent is None:
            continue
        if indent <= heading_indent:  # left the Displays: section
            finish()
            heading_indent = None
            continue

        if indent == heading_indent + 2 and text.endswith(":"):
            finish()
            current = {"name": text[:-1].strip(), "is_retina": False, "mirror": False}
            continue
        if current is None:
            continue
        key, _, value = text.partition(":")
        value = value.strip()
        if key == "Resolution":
            current["resolution"] = value
            if "retina" in value.lower():
                current["is_retina"] = True
        elif key == "UI Looks like":
            current["ui_resolution"] = value.split("@")[0].strip()
            hz = re.search(r"@\s*([\d.]+)\s*Hz", value)
            if hz:
                current["refresh_rate"] = f"{hz.group(1)} Hz"
        elif key == "Display Type":
            current["display_type"] = value
        elif key == "Connection Type":
            current["connection"] = value
        elif key == "Mirror":
            current["mirror"] = value.lower() == "on"
    finish()
    return displays


def _dims(text: str):
    m = re.match(r"\s*(\d+)\s*x\s*(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else None
