import os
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
    name = "vpn_config"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "3s"

    emits_codes = [
        "security.vpn_config.no_vpn",
        "security.vpn_config.pptp_detected",
        "security.vpn_config.vpn_list",
        "security.vpn_config.third_party_vpns",
        "security.vpn_config.couldnt_check",
    ]

    # Where VPN apps live, and the names to look for (case-insensitive).
    APP_DIRS = ("/Applications", "~/Applications")
    DAEMON_DIRS = ("/Library/LaunchDaemons", "/Library/LaunchAgents")
    VPN_KEYWORDS = (
        "vpn", "wireguard", "tailscale", "cloudflare warp", "tunnelblick", "speedify",
        "surfshark", "windscribe", "private internet access", "zerotier", "mullvad",
        "openvpn", "protonvpn", "nordlayer", "ivpn",
    )

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # List all VPN configurations
        vpn_configs = self._list_vpn_configs()
        third_party_vpns = self._check_third_party_vpns()

        if vpn_configs is None:
            findings.append(
                Finding(
                    title="Couldn't read your Mac's VPN settings",
                    description=(
                        "macOS did not answer when asked for the list of network "
                        "connections, so VPN settings were not checked. That is not the "
                        "same as having no VPN."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.vpn_config.couldnt_check",
                    data={"check": "couldnt_check"},
                )
            )
        elif not vpn_configs and not third_party_vpns:
            # Nothing found by either route
            findings.append(
                Finding(
                    title="No VPN configured",
                    description=(
                        "No VPN settings are set up in macOS's network settings and no "
                        "VPN apps were found in the Applications folders. "
                        "For enhanced privacy and security, especially on public Wi-Fi networks, "
                        "consider configuring a VPN. VPNs encrypt your traffic and mask your IP address."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.vpn_config.no_vpn",
                    data={"check": "no_vpn"},
                )
            )
        elif vpn_configs:
            # Analyze each VPN configuration
            has_pptp = False
            vpn_list = []

            for vpn_name, vpn_type in vpn_configs.items():
                status = self._nc_status.get(vpn_name) or self._check_vpn_status(vpn_name)
                vpn_list.append({
                    "name": vpn_name,
                    "type": vpn_type,
                    "status": status,
                })

                # Flag PPTP as deprecated and insecure
                if vpn_type.upper() == "PPTP":
                    has_pptp = True
                    findings.append(
                        Finding(
                            title=(
                                f"Your VPN '{vpn_name}' uses an outdated, insecure protocol"
                            ),
                            description=(
                                f"Your Mac has a VPN named '{vpn_name}' set up to use "
                                "PPTP. PPTP is an old technology that no longer protects "
                                "your data well. It is easy for others to read the traffic "
                                "sent through it, so it is not safe for banking, email, "
                                "or any private activity.\n\n"
                                "What to do: Ask whoever provides the VPN for an IKEv2 or "
                                "WireGuard setup, then remove this one in System Settings "
                                "> VPN. If you didn't set it up, someone else may have."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            code="security.vpn_config.pptp_detected",
                            data={
                                "check": "pptp_detected",
                                "vpn_name": vpn_name,
                                "vpn_type": vpn_type,
                            },
                        )
                    )

            # Add informational finding with all VPN configurations
            findings.append(
                Finding(
                    title=f"Your VPN settings ({len(vpn_configs)} found)",
                    description=(
                        f"Found {len(vpn_configs)} VPN configuration(s) on this Mac:\n" +
                        "\n".join([
                            f"  - {v['name']}: {v['type']} ({v['status']})"
                            for v in vpn_list
                        ])
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.vpn_config.vpn_list",
                    data={
                        "check": "vpn_list",
                        "vpn_count": len(vpn_configs),
                        "vpn_list": vpn_list,
                    },
                )
            )

        # Third-party VPN apps
        if third_party_vpns:
            findings.append(
                Finding(
                    title=f"Third-party VPN apps ({len(third_party_vpns)} found)",
                    description=(
                        f"Found {len(third_party_vpns)} VPN app(s) or background service(s) "
                        "installed (installed, not necessarily running):\n" +
                        "\n".join([f"  - {app}" for app in third_party_vpns])
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.vpn_config.third_party_vpns",
                    data={
                        "check": "third_party_vpns",
                        "app_count": len(third_party_vpns),
                        "apps": third_party_vpns,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Provide informational guidance on VPN setup (never modifies settings)."""
        actions = []

        for finding in findings.findings:
            check_type = finding.data.get("check")

            if check_type == "no_vpn":
                title = "Set up a VPN"
                description = (
                    "To set up a VPN on macOS:\n"
                    "1. Open System Preferences > Network\n"
                    "2. Click the '+' button at the bottom left to add a new network service\n"
                    "3. Select the VPN type from the dropdown (IKEv2, L2TP, or PPP)\n"
                    "4. Give it a descriptive name\n"
                    "5. Enter the VPN server details provided by your VPN service\n"
                    "6. Configure authentication credentials\n"
                    "7. Click 'Create' and then 'Connect' to establish the VPN connection\n"
                    "\n"
                    "Alternatively, many third-party VPN providers offer dedicated macOS apps "
                    "that are easier to set up and use (e.g., Mullvad, Proton VPN, ExpressVPN)."
                )

            elif check_type == "pptp_detected":
                vpn_name = finding.data.get("vpn_name")
                title = f"Replace PPTP VPN: {vpn_name}"
                description = (
                    f"PPTP is insecure and should be replaced. To remove the PPTP VPN '{vpn_name}':\n"
                    f"1. Open System Preferences > Network\n"
                    f"2. Select the VPN service in the left panel\n"
                    f"3. Click the '-' button to remove it\n"
                    f"\n"
                    f"Then set up a more secure VPN (IKEv2, L2TP/IPSec, or a modern provider app)."
                )

            elif check_type == "vpn_list":
                vpn_list = finding.data.get("vpn_list", [])
                title = f"Review configured VPNs ({len(vpn_list)})"
                description = (
                    "Review your VPN configurations to ensure they are:\n"
                    "- Using secure protocols (IKEv2, L2TP/IPSec, or OpenVPN)\n"
                    "- Properly configured with correct server addresses\n"
                    "- Connecting successfully when needed\n"
                    "- Not accumulating unused or duplicate entries\n"
                    "\n"
                    "Current VPN configurations:\n" +
                    "\n".join([
                        f"  - {v['name']}: {v['type']} ({v['status']})"
                        for v in vpn_list
                    ])
                )

            elif check_type == "third_party_vpns":
                apps = finding.data.get("apps", [])
                title = f"Verify third-party VPN app(s) ({len(apps)})"
                description = (
                    "Third-party VPN apps are installed with network extensions. "
                    "Verify that these are trusted applications:\n" +
                    "\n".join([f"  - {app}" for app in apps]) +
                    "\n\n"
                    "To remove or manage these apps:\n"
                    "1. Open System Preferences > Security & Privacy > Extensions\n"
                    "2. Review network extensions from unknown or untrusted developers\n"
                    "3. If an app is unwanted, remove it from Applications and uninstall its extensions"
                )

            else:
                continue

            actions.append(
                Action(
                    title=title,
                    description=description,
                    risk_level=RiskLevel.SAFE,
                    success=True,
                    error=None,
                )
            )

        return FixResult(module_name=self.name, actions=actions)

    _nc_status: dict = {}

    def _list_vpn_configs(self) -> dict[str, str] | None:
        """List all VPN configurations using scutil. None if scutil could not be read."""
        vpn_configs = {}
        self._nc_status = {}
        try:
            result = subprocess.run(
                ["scutil", "--nc", "list"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None

            # Real lines (macOS 26) look like:
            #   * (Disconnected)   <UUID> VPN (com.connectify.Speedify) "Speedify"  [VPN:com.connectify.Speedify]
            #   * (Disconnected)   <UUID> IPSec "Office"                            [IPSec]
            # The leading "*" marks an enabled service. Skipping every line that
            # starts with "*" skipped every service, and the bracketed type is
            # where the VPN kind is, so a Mac with a VPN set up was told
            # "No VPN configured".
            for line in result.stdout.split("\n"):
                parsed = self._parse_nc_line(line)
                if parsed:
                    vpn_name, vpn_type = parsed
                    vpn_configs[vpn_name] = vpn_type
                    st = re.match(r"^\s*\*?\s*\(([^)]*)\)", line)
                    if st:
                        self._nc_status[vpn_name] = st.group(1)
                    continue
                # Older "N. Name : Type" layout
                stripped = line.strip()
                if stripped and not stripped.startswith("*") and any(
                    t in stripped for t in ("IKEv2", "L2TP", "PPTP", "OpenVPN")
                ):
                    vpn_name = self._extract_vpn_name(stripped)
                    vpn_type = self._extract_vpn_type(stripped)
                    if vpn_name and vpn_type:
                        vpn_configs[vpn_name] = vpn_type

            return vpn_configs
        except (OSError, subprocess.SubprocessError):
            return None

    @staticmethod
    def _parse_nc_line(line: str) -> tuple[str, str] | None:
        """(name, type) for a VPN line of `scutil --nc list`, else None."""
        match = re.match(
            r'^\s*\*?\s*\([^)]*\)\s+[0-9A-Fa-f-]{36}\s+.*?"(?P<name>[^"]+)"\s*\[(?P<type>[^\]]+)\]',
            line,
        )
        if not match:
            return None
        kind = match.group("type")
        upper = kind.upper()
        if upper.startswith("VPN:"):
            return match.group("name"), kind.split(":", 1)[1]
        for known in ("IKEV2", "IPSEC", "L2TP", "PPTP", "OPENVPN"):
            if known in upper:
                return match.group("name"), {"IKEV2": "IKEv2", "IPSEC": "IPSec",
                                             "OPENVPN": "OpenVPN"}.get(known, known)
        return None

    def _extract_vpn_name(self, line: str) -> str | None:
        """Extract VPN name from a scutil line."""
        # Format: "x. ServiceName : ..."
        if ":" not in line:
            return None
        parts = line.split(":")
        if not parts or not parts[0]:
            return None
        # Remove numbering if present
        name_part = parts[0].strip()
        # Remove leading number and dot
        if name_part and name_part[0].isdigit():
            name_part = name_part[1:].lstrip(". ")
        return name_part.strip() if name_part else None

    def _extract_vpn_type(self, line: str) -> str | None:
        """Extract VPN type from a scutil line."""
        if "IKEv2" in line:
            return "IKEv2"
        elif "L2TP" in line:
            return "L2TP"
        elif "PPTP" in line:
            return "PPTP"
        elif "OpenVPN" in line:
            return "OpenVPN"
        return None

    def _check_vpn_status(self, vpn_name: str) -> str:
        """Whether a VPN is connected, from the first line of `scutil --nc status`
        ("Connected", "Disconnected", "Connecting"). Matching the word anywhere
        called "Disconnected" connected."""
        try:
            result = subprocess.run(
                ["scutil", "--nc", "status", vpn_name],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return "status not readable"
        if result.returncode != 0:
            return "status not readable"
        lines = (result.stdout or "").strip().splitlines()
        first = lines[0].strip().lower() if lines else ""
        if first in ("connected", "connecting", "disconnected", "disconnecting"):
            return first.capitalize()
        return "status not readable"

    def _check_third_party_vpns(self) -> list[str]:
        """Find VPN apps by: system network extensions, apps in the Applications
        folders, and background services in /Library/LaunchDaemons. Mullvad, for
        example, is none of a scutil service or a system extension, only an app
        plus a LaunchDaemon."""
        found: dict[str, set] = {}

        def note(label: str, how: str) -> None:
            found.setdefault(label, set()).add(how)

        # 1. System extensions (rows are tab separated; see systemextensionsctl_list)
        try:
            result = subprocess.run(
                ["systemextensionsctl", "list"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                for line in result.stdout.split("\n"):
                    fields = line.split("\t")
                    if len(fields) >= 6 and "[" in fields[-1]:
                        bundle = fields[-3].split(" (")[0]
                        display = fields[-2].strip() or bundle
                        text = f"{bundle} {display}".lower()
                        if any(k in text for k in self.VPN_KEYWORDS):
                            note(display, "network extension")
        except (OSError, subprocess.SubprocessError):
            pass

        # 2. Apps
        for d in self.APP_DIRS:
            try:
                for entry in os.listdir(os.path.expanduser(d)):
                    if entry.endswith(".app") and any(k in entry.lower() for k in self.VPN_KEYWORDS):
                        note(entry[:-4], "app")
            except OSError:
                continue

        # 3. Background services
        for d in self.DAEMON_DIRS:
            try:
                for entry in os.listdir(d):
                    low = entry.lower()
                    if entry.endswith(".plist") and any(k in low for k in self.VPN_KEYWORDS):
                        label = entry[:-6]
                        # Skip a service when we already found its app by name.
                        if not any(
                            k in low and k in a.lower() for a in found for k in self.VPN_KEYWORDS
                        ):
                            note(label, "background service")
            except OSError:
                continue

        return [
            f"{label} ({', '.join(sorted(how))})" for label, how in sorted(found.items())
        ]
