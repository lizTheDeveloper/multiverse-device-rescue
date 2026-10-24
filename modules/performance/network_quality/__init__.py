import json
import re
import subprocess
from typing import Optional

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
    name = "network_quality"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "30s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Try networkQuality first (macOS 12+)
        speed_info = self._run_network_quality()
        full_test = bool(speed_info)

        # Fall back to ping if networkQuality failed
        if not speed_info:
            speed_info = self._run_ping_test()

        if not speed_info:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "Couldn't measure your internet connection: Apple's speed test "
                    "didn't run and a short ping test failed. This usually means you are "
                    "offline or the network blocks the test. Nothing was measured."
                ),
            )

        download_mbps = speed_info.get("download_mbps")
        upload_mbps = speed_info.get("upload_mbps")
        rpm = speed_info.get("rpm")
        latency_ms = speed_info.get("latency_ms")

        parts = []
        if download_mbps is not None:
            parts.append(f"Download: {download_mbps:.1f} Mbps")
        if upload_mbps is not None:
            parts.append(f"Upload: {upload_mbps:.1f} Mbps")
        if rpm is not None:
            parts.append(f"Responsiveness (RPM): {rpm:.0f}")
        if latency_ms is not None:
            parts.append(f"Latency: {latency_ms:.1f} ms")
        speed_desc = ", ".join(parts)
        if full_test:
            speed_desc += (
                ". Measured with Apple's networkQuality test, which talks to an Apple server."
            )
        else:
            speed_desc += (
                ". Apple's full speed test did not run, so only the delay was measured, by "
                "pinging Google's public DNS server (8.8.8.8). Speed and responsiveness "
                "were not measured."
            )
        findings.append(
            Finding(
                title="Network quality measured" if full_test else "Network delay measured",
                description=speed_desc,
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "network_speed",
                    "download_mbps": download_mbps,
                    "upload_mbps": upload_mbps,
                    "rpm": rpm,
                    "latency_ms": latency_ms,
                    "full_test": full_test,
                },
            )
        )

        # WARNING: Download speed below 10 Mbps
        if download_mbps is not None and download_mbps < 10:
            findings.append(
                Finding(
                    title="Your internet download speed is slow",
                    description=(
                        f"Your download speed is {download_mbps:.1f} Mbps. For smooth "
                        "video calls and quick updates, most people need at least 10 "
                        "Mbps.\n\n"
                        "It just means your internet connection is slower than usual, "
                        "which might make videos buffer or files take longer to download.\n\n"
                        "What to do: Try restarting your router. If the speed stays low, "
                        "contact your internet provider to check if there is a problem "
                        "with your plan or local lines."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "low_download_speed",
                        "download_mbps": download_mbps,
                    },
                )
            )

        # WARNING: Poor responsiveness (RPM below 50)
        if rpm is not None and rpm < 50:
            findings.append(
                Finding(
                    title="Your internet connection feels laggy",
                    description=(
                        f"Your network responsiveness score is {rpm:.0f} (higher is "
                        "better; Apple rates under 200 as low, and this is well below that). "
                        "It measures how quickly your connection answers while it's busy.\n\n"
                        "It usually means your connection is busy or unstable. You might "
                        "notice delays in video calls or online games.\n\n"
                        "What to do: Restart your router. If the lag continues, try connecting "
                        "to a different Wi-Fi network or using a wired connection if "
                        "possible to see if the speed improves."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "poor_responsiveness",
                        "rpm": rpm,
                    },
                )
            )

        # WARNING: High latency (if we got it from ping test)
        if latency_ms is not None and latency_ms > 150:
            findings.append(
                Finding(
                    title="Your internet connection has high delay",
                    description=(
                        f"Your network latency is {latency_ms:.0f} milliseconds. Latency "
                        "is the time it takes for data to travel between your device "
                        "and the internet. Under 50ms is ideal. If you use a VPN, this "
                        "includes the VPN's detour, which is often the cause.\n\n"
                        "It just means your connection is slow to react. You might notice "
                        "delays when typing in chat apps, playing online games, or using "
                        "video calls.\n\n"
                        "What to do: Restart your router. If the delay stays high, check "
                        "if other devices on your Wi-Fi are using a lot of data, or contact "
                        "your internet provider."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "high_latency",
                        "latency_ms": latency_ms,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "low_download_speed":
                actions.append(
                    Action(
                        title="Improve download speed",
                        description=(
                            "Your download speed is below recommended levels. Try:\n"
                            "1. Move closer to your Wi-Fi router\n"
                            "2. Switch to a 5GHz Wi-Fi band if available\n"
                            "3. Check for interference from other devices\n"
                            "4. Restart your router and modem\n"
                            "5. Contact your ISP to check service quality\n"
                            "6. Consider upgrading your internet plan"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "poor_responsiveness":
                actions.append(
                    Action(
                        title="Improve network responsiveness",
                        description=(
                            "Your network responsiveness is poor. Try:\n"
                            "1. Reduce interference: move closer to router, change Wi-Fi channel\n"
                            "2. Reduce network load: close other devices/applications using internet\n"
                            "3. Use Ethernet cable for critical applications\n"
                            "4. Check for background applications consuming bandwidth\n"
                            "5. Restart your router\n"
                            "6. Update router firmware"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "high_latency":
                actions.append(
                    Action(
                        title="Reduce network latency",
                        description=(
                            "Your network latency is high. Try:\n"
                            "1. Check your internet connection stability\n"
                            "2. Close applications consuming bandwidth\n"
                            "3. Use a wired Ethernet connection if possible\n"
                            "4. Check if your router is overloaded\n"
                            "5. Restart your router and modem\n"
                            "6. Contact your ISP about latency issues"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "network_speed":
                # Informational only
                actions.append(
                    Action(
                        title="Network speed information",
                        description=(
                            "Your network speed has been measured. Good speeds are:\n"
                            "- Download: 10+ Mbps (minimum for streaming)\n"
                            "- Upload: 1+ Mbps (minimum for video calls)\n"
                            "- Responsiveness (RPM): 50+ (higher is better)\n"
                            "Run this check periodically to monitor your network quality."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_network_quality(self) -> Optional[dict]:
        """Run macOS networkQuality (macOS 12+) and read its JSON (-c) output."""
        try:
            result = subprocess.run(
                ["networkQuality", "-c", "-s", "-M", "20"],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None
            data = json.loads(result.stdout)
            info = {}
            # Throughputs are in bits per second; responsiveness is in RPM.
            if data.get("dl_throughput"):
                info["download_mbps"] = float(data["dl_throughput"]) / 1e6
            if data.get("ul_throughput"):
                info["upload_mbps"] = float(data["ul_throughput"]) / 1e6
            rpms = [float(data[k]) for k in ("dl_responsiveness", "ul_responsiveness") if data.get(k)]
            if rpms:
                info["rpm"] = min(rpms)
            if data.get("base_rtt"):
                info["latency_ms"] = float(data["base_rtt"])
            return info if info else None
        except (subprocess.SubprocessError, OSError, ValueError, TypeError, AttributeError):
            return None

    def _run_ping_test(self) -> Optional[dict]:
        """Fall back to a ping of 8.8.8.8; measures delay only."""
        try:
            result = subprocess.run(
                ["ping", "-c", "4", "-W", "2000", "8.8.8.8"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None
            # "round-trip min/avg/max/stddev = 10.234/15.432/20.123/3.456 ms"
            match = re.search(
                r"min/avg/max/(?:stddev|std)\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)",
                result.stdout,
            )
            if match:
                return {"latency_ms": float(match.group(2))}
            return None
        except (subprocess.SubprocessError, OSError):
            return None
