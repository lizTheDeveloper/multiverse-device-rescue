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
    name = "coreaudio_reset"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 44
    depends_on = []
    estimated_duration = "4s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check if coreaudiod process is running
        coreaudiod_running = self._check_coreaudiod_running()
        if not coreaudiod_running:
            findings.append(
                Finding(
                    title="Your Mac's background audio process is not running",
                    description=(
                        "The background process that manages your Mac's sound is not running. "
                        "This usually means the audio system crashed or froze.\n\n"
                        "What to do: Restart your Mac. This is the safest and most effective "
                        "way to restart the audio system."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "coreaudiod_not_running"},
                )
            )

        # Get audio devices from system_profiler
        profiler_output = self._run_system_profiler()
        devices = _parse_audio_devices(profiler_output) if profiler_output else []

        if not devices:
            # Empty output means system_profiler failed or timed out, or printed
            # a format we can't read. That is "couldn't check", never "no speakers".
            findings.append(
                Finding(
                    title="Couldn't check your sound devices",
                    description=(
                        "Reclaim City couldn't get the list of sound devices from your Mac "
                        "(the system report timed out or came back empty), so it did not "
                        "check whether speakers or headphones are detected."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "couldnt_check_devices"},
                    code="integrity.coreaudio_reset.couldnt_check",
                )
            )

        output_devices = [d for d in devices if d.get("has_output")]
        if devices and not output_devices:
            findings.append(
                Finding(
                    title="Your Mac does not see any speakers or headphones",
                    description=(
                        "Your Mac is not detecting any devices to play sound through, "
                        "such as built-in speakers or connected headphones.\n\n"
                        "What to do: Check that your headphones or speakers are plugged "
                        "in securely. If they are, try restarting your Mac."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "no_output_devices"},
                )
            )

        # Check CoreAudio preferences file
        coreaudio_plist = self._check_coreaudio_plist()
        if coreaudio_plist:
            findings.append(
                Finding(
                    title="Your audio settings file",
                    description=(
                        "CoreAudio preferences file exists at ~/Library/Preferences/com.apple.coreaudio.plist. "
                        "This file can be corrupted and cause audio issues."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "coreaudio_plist_exists", "plist_path": coreaudio_plist},
                )
            )

        # Check for multiple output devices (can cause confusion)
        if len(output_devices) > 2:
            findings.append(
                Finding(
                    title=f"Multiple audio outputs found ({len(output_devices)})",
                    description=(
                        f"The system has {len(output_devices)} audio output devices connected. "
                        "Multiple devices can sometimes cause routing confusion. Verify that the "
                        "correct device is selected as the default output in System Settings > Sound."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "multiple_output_devices",
                        "device_count": len(output_devices),
                        "devices": [d.get("name", "Unknown") for d in output_devices],
                    },
                )
            )

        # Log all available devices as INFO
        if devices:
            device_list = _format_device_list(devices)
            findings.append(
                Finding(
                    title=f"Audio devices found ({len(devices)} total)",
                    description=f"Available audio devices:\n{device_list}",
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "devices_info",
                        "device_count": len(devices),
                        "devices": devices,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "coreaudiod_not_running":
                actions.append(
                    Action(
                        title="Restart CoreAudio daemon",
                        description=(
                            "CoreAudio daemon has crashed or stopped. To restart it: (1) Open Terminal; "
                            "(2) Run: 'sudo launchctl stop com.apple.audio.audio_daemon_server && sudo launchctl start "
                            "com.apple.audio.audio_daemon_server'; (3) Or restart your Mac for a complete reset; "
                            "(4) If audio still doesn't work after restart, the audio subsystem may need deeper troubleshooting."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_output_devices":
                actions.append(
                    Action(
                        title="Troubleshoot missing audio output devices",
                        description=(
                            "No audio output devices detected. Try: (1) Check System Settings > Sound to verify "
                            "a device is listed; (2) Unplug and replug any USB audio devices; (3) Restart CoreAudio: "
                            "in Terminal, run 'sudo launchctl stop com.apple.audio.audio_daemon_server && sudo launchctl start "
                            "com.apple.audio.audio_daemon_server'; (4) If the issue persists, restart your Mac; "
                            "(5) As a last resort, reset CoreAudio preferences by backing up and removing "
                            "~/Library/Preferences/com.apple.coreaudio.plist, then restart."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "coreaudio_plist_exists":
                plist_path = finding.data.get("plist_path")
                actions.append(
                    Action(
                        title="CoreAudio preferences available for reset",
                        description=(
                            f"CoreAudio preferences file found at {plist_path}. If audio issues persist "
                            "after other troubleshooting: (1) Backup the file: 'cp "
                            f"{plist_path} {plist_path}.backup'; (2) Remove it: 'rm {plist_path}'; "
                            "(3) Restart your Mac. macOS will regenerate the file with default settings. "
                            "This can resolve corruption-related audio problems."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "multiple_output_devices":
                device_count = finding.data.get("device_count", 0)
                actions.append(
                    Action(
                        title="Verify correct audio output device is selected",
                        description=(
                            f"You have {device_count} audio output devices connected. To ensure sound works: "
                            "(1) Click the volume icon in the menu bar and check which device is selected; "
                            "(2) Select the device where you want audio to play (e.g., 'Internal Speakers', "
                            "'Headphones', or an external USB device); (3) Test audio playback; (4) If audio "
                            "still doesn't work, check that cables are connected and the device is powered on."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "devices_info":
                actions.append(
                    Action(
                        title="Audio devices are available",
                        description=(
                            "Audio devices are properly detected by the system. This is informational. "
                            "If you're not hearing sound, check: (1) Is the correct output device selected? "
                            "(2) Is audio muted? (3) Is volume set to a reasonable level? (4) Check the "
                            "audio_config module for mute and volume diagnostics."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _check_coreaudiod_running(self) -> bool:
        """Check if coreaudiod process is running via pgrep."""
        try:
            result = subprocess.run(
                ["pgrep", "-x", "coreaudiod"],
                capture_output=True,
                text=True,
            )
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def _run_system_profiler(self) -> str:
        """Run system_profiler SPAudioDataType and return output."""
        try:
            result = subprocess.run(
                ["system_profiler", "SPAudioDataType"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return ""
            return result.stdout
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return ""

    def _check_coreaudio_plist(self) -> str | None:
        """Check if CoreAudio preferences plist exists."""
        plist_path = Path.home() / "Library" / "Preferences" / "com.apple.coreaudio.plist"
        if plist_path.exists():
            return str(plist_path)
        return None


def _parse_audio_devices(output: str) -> list[dict]:
    """Parse `system_profiler SPAudioDataType`.

    Real format: "Audio:" / "    Devices:" / then each device is a heading with
    8 spaces of indent ending in ":", with its properties at 10 spaces.
    """
    devices: list[dict] = []
    current = None
    for line in output.split("\n"):
        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 8 and stripped.endswith(":"):
            current = {
                "name": stripped[:-1],
                "type": "unknown",
                "has_input": False,
                "has_output": False,
                "default_output": False,
                "connected": True,
            }
            devices.append(current)
        elif current is not None and indent >= 10:
            if stripped.startswith("Input Channels:"):
                current["has_input"] = True
            elif stripped.startswith("Output Channels:"):
                current["has_output"] = True
            elif stripped == "Default Output Device: Yes":
                current["default_output"] = True
            current["type"] = (
                "output" if current["has_output"] else "input" if current["has_input"] else "unknown"
            )
    return devices


def _format_device_list(devices: list[dict]) -> str:
    """Format device list for display in findings."""
    if not devices:
        return "  (no devices detected)"

    lines = []
    inputs = [d for d in devices if d.get("has_input")]
    outputs = [d for d in devices if d.get("has_output")]
    other = [d for d in devices if not d.get("has_input") and not d.get("has_output")]

    for label, group in (("Input devices", inputs), ("Output devices", outputs), ("Other devices", other)):
        if group:
            lines.append(f"  {label}:")
            for dev in group:
                lines.append(f"    - {dev.get('name', 'Unknown')}")
    return "\n".join(lines)
