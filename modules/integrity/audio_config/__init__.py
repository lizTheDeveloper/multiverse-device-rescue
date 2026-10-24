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
    name = "audio_config"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 45
    depends_on = []
    estimated_duration = "3s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get audio devices from system_profiler
        profiler_output = self._run_system_profiler()
        devices = _parse_audio_devices(profiler_output)

        if not devices:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "macOS didn't give a list of audio devices, so sound settings "
                    "weren't checked."
                ),
            )

        # Log all available devices as INFO
        device_list = _format_device_list(devices)
        findings.append(
            Finding(
                title=f"Your audio devices ({len(devices)} total)",
                description=f"Available audio input/output devices:\n{device_list}",
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "devices_info",
                    "device_count": len(devices),
                    "devices": devices,
                },
            )
        )

        # Volume and mute come from one AppleScript call:
        #   output volume:75, input volume:76, alert volume:100, output muted:false
        volume_level, mute_status = self._get_volume_and_mute()

        # Check for muted output (very common user issue)
        if mute_status is not None and mute_status:
            findings.append(
                Finding(
                    title="Your Mac's sound is turned off (muted)",
                    description=(
                        "Your computer is currently muted, which is why you might not "
                        "be hearing any audio.\n\n"
                        "What to do: Press the mute key on your keyboard (often F6 or "
                        "F7) or click the speaker icon in the menu bar to unmute. You "
                        "can also check System Settings > Sound."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "audio_muted"},
                )
            )

        # Check for low volume
        if volume_level is not None and volume_level < 10:
            findings.append(
                Finding(
                    title=f"Your volume is set very low ({volume_level}%)",
                    description=(
                        f"Your system volume is currently at {volume_level}%, which is "
                        "quite quiet.\n\n"
                        "What to do: Press the volume-up key on your keyboard or drag "
                        "the volume slider up in System Settings > Sound."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "volume_low", "volume_percent": volume_level},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "no_devices_found":
                actions.append(
                    Action(
                        title="Troubleshoot missing audio devices",
                        description=(
                            "Unable to detect audio devices. Try: (1) Check System Preferences > Sound "
                            "to verify a device is selected; (2) Restart CoreAudio: 'sudo launchctl stop "
                            "com.apple.audio.system.sound_presentation_assistant && sudo launchctl start "
                            "com.apple.audio.system.sound_presentation_assistant'; (3) If the issue persists, "
                            "restart your Mac or reset SMC (Intel: Shift+Ctrl+Option+Power; Apple Silicon: "
                            "press and hold the power button for 10 seconds)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "devices_info":
                actions.append(
                    Action(
                        title="Audio devices available",
                        description=(
                            "Audio devices are properly detected. This is informational; "
                            "check the device listing above to verify your speakers or headphones "
                            "are connected and enabled."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "audio_muted":
                actions.append(
                    Action(
                        title="Unmute system audio",
                        description=(
                            "Your system audio is muted. To unmute: (1) Press the mute key (F10 or "
                            "equivalent on your Mac); (2) Or open System Settings > Sound and toggle "
                            "the mute switch off; (3) Increase volume with the volume up key (F12). "
                            "After unmuting, test a video or audio file to confirm sound is working."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "volume_low":
                volume = finding.data.get("volume_percent", 0)
                actions.append(
                    Action(
                        title="Increase system volume",
                        description=(
                            f"System volume is very low ({volume}%). To increase volume: (1) Press the "
                            "volume up key (F12) multiple times; (2) Or click the volume icon in the menu "
                            "bar and drag to increase; (3) Or open System Settings > Sound and use the "
                            "volume slider. Try incrementally raising to 50-70% and test with audio/video."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "device_not_connected":
                current = finding.data.get("current_device", "unknown")
                actions.append(
                    Action(
                        title="Switch audio output device",
                        description=(
                            f"Audio is routing to '{current}', which is not connected. To fix: (1) Click "
                            "the volume icon in the menu bar; (2) Select a different device from the "
                            "'Output Device' list; (3) Or open System Settings > Sound > Output and choose "
                            "a connected device (e.g., 'Internal Speakers', 'Headphones', or 'External USB "
                            "Device'). Then test audio again."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_system_profiler(self) -> str:
        """Run system_profiler SPAudioDataType and return output ("" on failure)."""
        try:
            result = subprocess.run(
                ["system_profiler", "SPAudioDataType"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=30,
            )
            if result.returncode != 0:
                return ""
            return result.stdout
        except (OSError, subprocess.SubprocessError):
            return ""

    def _get_volume_and_mute(self) -> tuple[int | None, bool | None]:
        """Read output volume (0-100) and mute state; None for whatever couldn't be read."""
        try:
            result = subprocess.run(
                ["osascript", "-e", "get volume settings"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            return None, None
        if result.returncode != 0:
            return None, None
        text = result.stdout
        vol = re.search(r"output volume:\s*(\d+)", text)
        muted = re.search(r"output muted:\s*(true|false)", text)
        return (
            int(vol.group(1)) if vol else None,
            (muted.group(1) == "true") if muted else None,
        )


def _parse_audio_devices(output: str) -> list[dict]:
    """Parse system_profiler SPAudioDataType output.

    Real layout (macOS 12+):
        Audio:

            Devices:

                MacBook Pro Speakers:

                  Default Output Device: Yes
                  Output Channels: 2
    A device header is the "<name>:" line one level below "Devices:"; the
    "Devices:" line itself is a heading, not a device.
    """
    devices = []
    current = None
    header_indent = None

    for line in output.split("\n"):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        text = line.strip()

        if text == "Devices:":
            current = None
            header_indent = indent + 4
            continue

        if header_indent is None:
            continue

        if indent == header_indent and text.endswith(":"):
            current = {
                "name": text[:-1].strip(),
                "type": "unknown",
                "connected": True,
                "default_output": False,
            }
            devices.append(current)
        elif current is not None and indent > header_indent:
            if text.startswith("Input Channels:"):
                current["type"] = "both" if current["type"] == "output" else "input"
            elif text.startswith("Output Channels:"):
                current["type"] = "both" if current["type"] == "input" else "output"
            elif text == "Default Output Device: Yes":
                current["default_output"] = True

    return devices


def _format_device_list(devices: list[dict]) -> str:
    """Format device list for display in findings."""
    if not devices:
        return "  (no devices detected)"

    lines = []
    inputs = [d for d in devices if d.get("type") in ("input", "both")]
    outputs = [d for d in devices if d.get("type") in ("output", "both")]
    other = [d for d in devices if d.get("type") not in ("input", "output", "both")]

    if inputs:
        lines.append("  Input devices:")
        for dev in inputs:
            lines.append(f"    - {dev.get('name', 'Unknown')}")

    if outputs:
        lines.append("  Output devices:")
        for dev in outputs:
            lines.append(f"    - {dev.get('name', 'Unknown')}")

    if other:
        lines.append("  Other devices:")
        for dev in other:
            lines.append(f"    - {dev.get('name', 'Unknown')}")

    return "\n".join(lines)
