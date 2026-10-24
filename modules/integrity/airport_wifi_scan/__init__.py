import re
import subprocess
from typing import Optional
from collections import Counter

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
    name = "airport_wifi_scan"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    # Channels that don't overlap each other, per band, to suggest from.
    # (The old `airport` tool was removed in macOS 14.4; system_profiler is used instead.)
    CLEAN_CHANNELS = {
        "2GHz": [1, 6, 11],
        "5GHz": [36, 40, 44, 48, 149, 153, 157, 161],
    }

    # SNR threshold (Signal-to-Noise Ratio in dB)
    SNR_POOR_THRESHOLD = 25  # Below this is considered poor

    # Channel congestion threshold
    CONGESTION_THRESHOLD = 5  # More than this many networks on a channel is congested

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        profiler = self._read_profiler()
        if profiler is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Couldn't read this Mac's Wi-Fi details (system_profiler gave "
                    "no answer), so Wi-Fi wasn't checked."
                ),
            )
        wifi = self._parse_profiler(profiler)
        if wifi["status"] is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason="This Mac has no Wi-Fi adapter to check.",
            )

        current_wifi = wifi["current"]
        if wifi["status"] != "Connected":
            findings.append(
                Finding(
                    title="Wi-Fi not connected",
                    description="Wi-Fi is not connected. Cannot scan for channel congestion.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "wifi_not_connected"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        if current_wifi is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Wi-Fi is connected, but macOS didn't list the details of the "
                    "network, so channel and signal weren't checked."
                ),
            )

        nearby_networks = wifi["others"]
        if nearby_networks is None:
            findings.append(
                Finding(
                    title="Could not scan nearby Wi-Fi networks",
                    description=(
                        "macOS didn't list the Wi-Fi networks around you, so channel "
                        "crowding wasn't checked. Signal strength below still was.\n\n"
                        "What to do: Nothing. If your internet is working normally you "
                        "can ignore this."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "scan_failed"},
                )
            )
            nearby_networks = []

        # Extract current channel
        current_channel = current_wifi.get("channel")
        current_band = current_wifi.get("band")

        # Count networks per channel (channel numbers repeat across bands)
        channel_counts = Counter()
        for network in nearby_networks:
            if network.get("channel"):
                channel_counts[(network.get("band"), network["channel"])] += 1

        # Other networks (the one we are on is listed separately) on our channel
        other_networks_count = sum(
            1 for n in nearby_networks
            if n.get("channel") == current_channel and n.get("band") == current_band
        )

        # Check SNR (Signal-to-Noise Ratio)
        snr = current_wifi.get("snr")

        # Build findings
        # Check for channel congestion
        if other_networks_count > self.CONGESTION_THRESHOLD:
            findings.append(
                Finding(
                    title=(
                        f"Your Wi-Fi channel is busy ({other_networks_count} other networks)"
                    ),
                    description=(
                        f"Your Wi-Fi is on channel {current_channel} ({current_band}), and there are {other_networks_count} "
                        "other networks using that same channel nearby. When too many "
                        "networks share a channel, they can interfere with each other, "
                        "which might make your internet feel slower or less stable.\n\n"
                        "What to do: Only worth acting on if your internet is slow. The "
                        "channel is chosen by your router, not your Mac: ask whoever "
                        "manages it to pick a less crowded channel in the router's "
                        "settings, or set it to Auto."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "channel_congestion",
                        "current_channel": current_channel,
                        "networks_on_channel": other_networks_count,
                    },
                )
            )

        # Check SNR
        if snr is not None and snr < self.SNR_POOR_THRESHOLD:
            findings.append(
                Finding(
                    title=f"Weak Wi-Fi signal ({snr} dB)",
                    description=(
                        f"Your Wi-Fi signal strength is low ({snr} dB). This usually means "
                        "you are far from your router or there are walls in the way. "
                        "This can cause slow speeds or dropped connections.\n\n"
                        "What to do: Move closer to your Wi-Fi router, or remove obstacles "
                        "between your device and the router. If that doesn't help, you "
                        "might consider adding a Wi-Fi extender."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "poor_snr", "snr": snr},
                )
            )

        # Generate channel congestion map and recommendations
        if channel_counts:
            congestion_map = ", ".join(
                f"{band} ch{ch}: {count}"
                for (band, ch), count in sorted(channel_counts.items(), key=lambda x: (str(x[0][0]), x[0][1]))
            )

            # Suggest the quietest non-overlapping channels in our own band
            candidates = self.CLEAN_CHANNELS.get(current_band, [])
            ranked = sorted(
                ((ch, channel_counts.get((current_band, ch), 0)) for ch in candidates),
                key=lambda x: x[1],
            )[:3]
            recommendations = ", ".join(
                f"channel {ch} ({count} other network{'s' if count != 1 else ''} seen)"
                for ch, count in ranked
            )

            description = (
                f"Current channel: {current_channel} ({current_band})\n"
                f"Other networks seen, by channel: {congestion_map}"
            )
            if recommendations:
                description += f"\nQuietest channels in your band: {recommendations}"
            findings.append(
                Finding(
                    title="Wi-Fi channel congestion map",
                    description=description,
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "channel_map",
                        "current_channel": current_channel,
                        "channel_counts": {f"{b} ch{c}": n for (b, c), n in channel_counts.items()},
                        "recommendations": [ch for ch, _ in ranked],
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check_type = finding.data.get("check")

            if check_type == "wifi_not_connected":
                actions.append(
                    Action(
                        title="Connect to Wi-Fi network",
                        description=(
                            "Your Mac is not connected to any Wi-Fi network. "
                            "Click the Wi-Fi icon in the menu bar and select your network to connect."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check_type == "scan_failed":
                actions.append(
                    Action(
                        title="Nearby networks could not be listed",
                        description=(
                            "macOS did not list nearby networks. This is not something "
                            "you can fix. If Wi-Fi is working normally, you can ignore it."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check_type == "channel_congestion":
                current_channel = finding.data.get("current_channel")
                recommendations = finding.data.get("recommendations", [])
                if recommendations:
                    rec_str = ", ".join(str(ch) for ch in recommendations[:3])
                else:
                    rec_str = "a less congested channel"

                actions.append(
                    Action(
                        title=f"Switch from channel {current_channel} to reduce congestion",
                        description=(
                            f"Your current channel ({current_channel}) has many other networks nearby. "
                            f"A Mac can't choose its Wi-Fi channel; the router does. If your "
                            f"internet is slow, open your router's settings and set the channel "
                            f"to Auto or pick a quieter one (for example: {rec_str}). "
                            f"Not all routers allow choosing a channel."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check_type == "poor_snr":
                actions.append(
                    Action(
                        title="Improve signal-to-noise ratio",
                        description=(
                            "Your signal-to-noise ratio is poor, indicating weak signal or high noise. "
                            "To improve: "
                            "1. Move closer to your router "
                            "2. Remove obstacles (walls, metal) between your Mac and router "
                            "3. Reduce interference from other devices (microwaves, cordless phones) "
                            "4. Try moving your router to a more central location "
                            "5. If available, switch to a 5GHz or Wi-Fi 6 network which may have better SNR"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _read_profiler(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["system_profiler", "SPAirPortDataType"],
                capture_output=True,
                text=True,
                timeout=45,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.SubprocessError, OSError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        return result.stdout

    @staticmethod
    def _split_channel(value: str) -> tuple[Optional[int], Optional[str]]:
        """'149 (5GHz, 80MHz)' -> (149, '5GHz')."""
        m = re.match(r"\s*(\d+)\s*(?:\(\s*([0-9.]+GHz))?", value)
        if not m:
            return None, None
        return int(m.group(1)), m.group(2)

    def _parse_profiler(self, output: str) -> dict:
        """Parse `system_profiler SPAirPortDataType` for the first Wi-Fi interface.

        Returns {"status": str|None, "current": dict|None, "others": list|None}.
        Network names are shown as <redacted> by macOS, so they aren't used.
        """
        lines = output.split("\n")

        def indent(line: str) -> int:
            return len(line) - len(line.lstrip())

        def section(title: str) -> Optional[list[tuple[str, dict]]]:
            for i, line in enumerate(lines):
                if line.strip() == title:
                    base = indent(line)
                    entries: list[tuple[str, dict]] = []
                    for ln in lines[i + 1:]:
                        if not ln.strip():
                            continue
                        if indent(ln) <= base:
                            break
                        text = ln.strip()
                        if text.endswith(":") and indent(ln) == base + 2:
                            entries.append((text[:-1], {}))
                        elif ": " in text and entries:
                            k, v = text.split(": ", 1)
                            entries[-1][1][k.strip()] = v.strip()
                    return entries
            return None

        status = None
        for line in lines:
            if line.strip().startswith("Status:"):
                status = line.split(":", 1)[1].strip()
                break

        def network(props: dict) -> dict:
            ch, band = self._split_channel(props.get("Channel", ""))
            net = {"channel": ch, "band": band}
            m = re.match(r"(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm", props.get("Signal / Noise", ""))
            if m:
                net["rssi"], net["noise"] = int(m.group(1)), int(m.group(2))
                net["snr"] = net["rssi"] - net["noise"]
            return net

        cur = section("Current Network Information:")
        current = network(cur[0][1]) if cur else None
        if current is not None and current.get("channel") is None:
            current = None
        others_raw = section("Other Local Wi-Fi Networks:")
        others = None
        if others_raw is not None:
            others = [n for n in (network(p) for _, p in others_raw) if n.get("channel")]
        return {"status": status, "current": current, "others": others}
