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
    name = "vpn_leak_check"
    category = "network"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"
    emits_codes = [
        "network.vpn_leak_check.no_vpns_configured",
        "network.vpn_leak_check.vpn_config_summary",
        "network.vpn_leak_check.dns_leak",
        "network.vpn_leak_check.split_tunneling",
        "network.vpn_leak_check.vpn_not_connected",
        "network.vpn_leak_check.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get list of all VPN configurations
        vpn_list = self._get_vpn_list()
        if vpn_list is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Couldn't read this Mac's network service list (scutil gave no "
                    "answer), so VPNs weren't checked."
                ),
            )

        unparsed = self._unparsed_rows
        if not vpn_list and unparsed:
            return CheckResult(
                module_name=self.name,
                findings=[self._couldnt_check(["vpn_rows"])],
            )
        if not vpn_list:
            # No VPNs configured - this is normal for most users
            findings.append(
                Finding(
                    title="No VPN settings found",
                    description="No VPN services are configured on this system.",
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.vpn_leak_check.no_vpns_configured",
                    data={"check": "no_vpns_configured"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Check each VPN's connection status
        vpn_details = {}
        vpn_connected = None

        for vpn in vpn_list:
            vpn_name = vpn["name"]
            status = self._get_vpn_status(vpn["uuid"])
            vpn_details[vpn_name] = {"connected": status, "type": vpn["type"]}

            if status:
                vpn_connected = vpn_name

        # Add INFO finding with VPN configuration summary
        vpn_summary = []
        for vpn_name, details in vpn_details.items():
            if details["connected"] is None:
                status_str = "Couldn't read its state"
            else:
                status_str = "Connected" if details["connected"] else "Not connected"
            vpn_summary.append(f"{vpn_name}: {status_str} ({details['type']})")

        findings.append(
            Finding(
                title="Your VPN settings",
                description=(
                    "The following VPN configurations are available:\n" +
                    "\n".join(vpn_summary)
                ),
                severity=Severity.INFO,
                category=self.category,
                code="network.vpn_leak_check.vpn_config_summary",
                data={
                    "check": "vpn_config_summary",
                    "vpn_configs": list(vpn_details.keys()),
                    "vpn_connected": vpn_connected,
                },
            )
        )

        # If a VPN is connected, perform leak checks
        unchecked = ["vpn_rows"] if unparsed else []
        if vpn_connected:
            dns_leak_status = self._check_dns_leak(vpn_connected)
            split_tunnel_status = self._check_split_tunneling(vpn_connected)
            if dns_leak_status is None:
                unchecked.append("dns")
            if split_tunnel_status is None:
                unchecked.append("route")
            split = bool(split_tunnel_status and split_tunnel_status["has_split_tunnel"])
            full_tunnel = split_tunnel_status is not None and not split

            if dns_leak_status and dns_leak_status["has_leak"]:
                servers = ', '.join(dns_leak_status['non_vpn_servers'])
                if full_tunnel:
                    severity = Severity.WARNING
                    title = f"Your VPN '{vpn_connected}' may not be hiding your web searches"
                    description = (
                        f"Your VPN '{vpn_connected}' is connected, but your device "
                        "is still sending its main web lookups (DNS) to servers outside "
                        f"the VPN: {servers}. "
                        "This means the websites you visit might be visible to your "
                        "internet provider, even though the rest of your traffic "
                        "is hidden.\n\n"
                        "What to do: Open your VPN app and look for a setting called "
                        "'DNS Leak Protection' (or similar) and turn it on."
                    )
                else:
                    severity = Severity.INFO
                    title = f"Your VPN '{vpn_connected}' leaves web lookups outside the VPN"
                    if split:
                        description = (
                            f"Your VPN '{vpn_connected}' is connected, but your Mac's main "
                            "web lookups (DNS) go to servers outside the VPN: "
                            f"{servers}. Your main route to the internet also stays "
                            "outside the VPN, so this fits a split setup. Many work "
                            "VPNs are set up this way on purpose.\n\n"
                            "What to do: If you want everything to go through the VPN, "
                            "look in your VPN app for a 'Route all traffic' or DNS "
                            "setting. If it was set up this way on purpose, leave it."
                        )
                    else:
                        description = (
                            f"Your VPN '{vpn_connected}' is connected, but your Mac's main "
                            "web lookups (DNS) go to servers outside the VPN: "
                            f"{servers}. We couldn't read your Mac's main route, so we "
                            "can't tell whether the VPN is meant to work this way."
                        )
                findings.append(
                    Finding(
                        title=title,
                        description=description,
                        severity=severity,
                        category=self.category,
                        code="network.vpn_leak_check.dns_leak",
                        data={
                            "check": "dns_leak",
                            "vpn_name": vpn_connected,
                            "non_vpn_servers": dns_leak_status['non_vpn_servers'],
                            "all_servers": dns_leak_status['all_servers'],
                        },
                    )
                )

            if split:
                findings.append(
                    Finding(
                        title=f"Your VPN '{vpn_connected}' is not carrying all your traffic",
                        description=(
                            f"Your VPN '{vpn_connected}' is connected, but your Mac's main "
                            "route to the internet goes through "
                            f"{', '.join(split_tunnel_status['default_routes'])} instead of "
                            "the VPN. Some of your traffic may bypass the VPN. Some VPNs "
                            "(for example work VPNs) are set up this way on purpose.\n\n"
                            "What to do: If you want everything to go through the VPN, "
                            "open your VPN app and look for a 'Split Tunneling' or "
                            "'Bypass' setting. If it was set up this way on purpose, "
                            "leave it."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="network.vpn_leak_check.split_tunneling",
                        data={
                            "check": "split_tunneling",
                            "vpn_name": vpn_connected,
                            "default_routes": split_tunnel_status['default_routes'],
                        },
                    )
                )
        elif all(d["connected"] is False for d in vpn_details.values()):
            # VPN is configured but not connected
            findings.append(
                Finding(
                    title="Your VPN is set up but not currently connected",
                    description=(
                        "We found a VPN set up on your device, but it is not connected "
                        "right now. That is normal if you only use it sometimes. If you "
                        "expected it to be on, your traffic is not going through it.\n\n"
                        "What to do: If you meant it to be on, open your VPN app and "
                        "connect. Otherwise there is nothing to do."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.vpn_leak_check.vpn_not_connected",
                    data={
                        "check": "vpn_not_connected",
                        "vpn_configs": list(vpn_details.keys()),
                    },
                )
            )

        if unchecked:
            findings.append(self._couldnt_check(unchecked))

        return CheckResult(module_name=self.name, findings=findings)

    _PART_WORDS = {
        "dns": "which servers answer your web lookups (DNS)",
        "route": "where your Mac's main route to the internet goes",
        "vpn_rows": "one or more entries in your network service list",
    }

    def _couldnt_check(self, parts: list[str]) -> Finding:
        what = "; ".join(self._PART_WORDS[p] for p in parts)
        return Finding(
            title="Part of the VPN check couldn't run",
            description=(
                f"We couldn't read {what}, so that part wasn't checked. "
                "This does not mean the VPN is leaking or that it isn't."
            ),
            severity=Severity.INFO,
            category=self.category,
            code="network.vpn_leak_check.couldnt_check",
            data={"check": "couldnt_check", "parts": list(parts)},
        )

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Provide informational guidance on VPN configuration and DNS leak protection."""
        actions = []

        for finding in findings.findings:
            check_type = finding.data.get("check")

            if check_type == "dns_leak":
                vpn_name = finding.data.get("vpn_name")
                title = f"Enable DNS leak protection in {vpn_name}"
                description = (
                    f"To enable DNS leak protection for {vpn_name}:\n"
                    f"1. Open System Settings > Network\n"
                    f"2. Select {vpn_name} and click 'Details...'\n"
                    f"3. Look for DNS or Privacy settings\n"
                    f"4. Verify that DNS leak protection is enabled\n"
                    f"5. Some VPN providers offer custom DNS servers that route through the VPN tunnel\n"
                    f"\n"
                    f"If your VPN provider doesn't have built-in DNS leak protection, consider:\n"
                    f"- Switching to a VPN provider with strong privacy features\n"
                    f"- Manually configuring DNS to use the VPN provider's DNS servers\n"
                    f"- Testing for DNS leaks at tools like dnsleaktest.com"
                )

            elif check_type == "split_tunneling":
                vpn_name = finding.data.get("vpn_name")
                title = f"Disable split tunneling in {vpn_name}"
                description = (
                    f"To disable split tunneling for {vpn_name}:\n"
                    f"1. Open System Settings > Network\n"
                    f"2. Select {vpn_name} and click 'Details...'\n"
                    f"3. Look for 'Split tunneling' or 'Route all traffic' options\n"
                    f"4. Ensure 'Route all traffic through VPN' is enabled\n"
                    f"5. Disable any selective routing or split tunneling settings\n"
                    f"\n"
                    f"Note: Some applications or network requirements may necessitate split tunneling. "
                    f"Only disable if not required for your workflow."
                )

            elif check_type == "vpn_not_connected":
                title = "Connect to VPN for privacy"
                description = (
                    "To connect to a VPN:\n"
                    "1. Open System Settings > Network\n"
                    "2. Locate your VPN configuration in the list\n"
                    "3. Click the VPN and select 'Connect'\n"
                    "4. Verify the VPN status shows 'Connected'\n"
                    "\n"
                    "Note: VPNs are valuable for privacy, especially on public networks. "
                    "Ensure you trust the VPN provider, as they can see all your network traffic."
                )

            elif check_type in ("vpn_config_summary", "no_vpns_configured"):
                # No action needed for informational findings
                continue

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

    _NC_ROW = re.compile(
        r'^\*?\s*\((?P<state>[^)]*)\)\s+(?P<uuid>[0-9A-Fa-f-]{36})\s+'
        r'(?P<kind>.*?)\s+"(?P<name>.*)"\s+\[(?P<tag>[^\]]*)\]\s*$'
    )
    _UUID_IN_ROW = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
    _unparsed_rows = 0
    _VPN_PPP = {"L2TP", "PPTP"}
    _TUNNEL_PREFIXES = ("utun", "ppp", "ipsec", "tun", "tap", "wg")

    def _get_vpn_list(self) -> list[dict] | None:
        """VPN services from `scutil --nc list`, or None if it couldn't be read.

        Real rows look like:
        * (Connected)  <UUID> VPN (com.example.App) "Name"  [VPN:com.example.App]
        Modem and serial ports (`[PPP:Modem]`) are not VPNs and are skipped.
        """
        try:
            result = subprocess.run(
                ["scutil", "--nc", "list"],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None

        vpns = []
        self._unparsed_rows = 0
        for line in result.stdout.split("\n"):
            m = self._NC_ROW.match(line.strip())
            if not m:
                if self._UUID_IN_ROW.search(line):
                    self._unparsed_rows += 1
                continue
            tag = m.group("tag")
            kind, _, sub = tag.partition(":")
            if kind == "VPN":
                vpn_type = f"VPN app, {sub}" if sub else "VPN"
            elif kind == "IPSec":
                vpn_type = "IPSec"
            elif kind == "PPP" and sub in self._VPN_PPP:
                vpn_type = sub
            else:
                continue
            vpns.append({"name": m.group("name"), "uuid": m.group("uuid"), "type": vpn_type})
        return vpns

    def _get_vpn_status(self, uuid: str) -> bool | None:
        """True if connected, False if not, None if it couldn't be read."""
        try:
            result = subprocess.run(
                ["scutil", "--nc", "status", uuid],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        # The first line is the state: Connected, Disconnected, Connecting, ...
        return result.stdout.strip().split("\n")[0].strip() == "Connected"

    @classmethod
    def _is_tunnel(cls, iface: str) -> bool:
        return iface.startswith(cls._TUNNEL_PREFIXES)

    def _check_dns_leak(self, vpn_name: str) -> dict | None:
        """With a VPN connected, are the Mac's general DNS servers outside the tunnel?

        Only the general (unscoped, no `domain`) resolvers matter. Scoped
        resolvers are per-interface lists that macOS always keeps, so they are
        not a leak. None if the lookups' servers or interfaces can't be read.
        """
        try:
            result = subprocess.run(
                ["scutil", "--dns"],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None

        general = result.stdout.split("DNS configuration (for scoped queries)")[0]
        all_servers: list[str] = []
        outside: list[str] = []
        unreadable_block = False
        readable = False
        for block in re.split(r"\n\s*resolver #\d+\s*\n", "\n" + general)[1:]:
            if re.search(r"^\s*domain\s*:", block, re.M):
                continue
            servers = re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", block)
            iface = re.search(r"if_index\s*:\s*\d+\s*\((\S+)\)", block)
            for sv in servers:
                if sv not in all_servers:
                    all_servers.append(sv)
            if servers and not iface:
                unreadable_block = True
            if servers and iface:
                readable = True
            if servers and iface and not self._is_tunnel(iface.group(1)):
                for sv in servers:
                    label = f"{sv} (via {iface.group(1)})"
                    if label not in outside:
                        outside.append(label)
        if not outside and (unreadable_block or not readable):
            return None
        return {
            "has_leak": bool(outside),
            "non_vpn_servers": outside,
            "all_servers": all_servers,
        }

    def _check_split_tunneling(self, vpn_name: str) -> dict | None:
        """With a VPN connected, does the Mac's main IPv4 default route bypass it?

        Interface-scoped default routes (flag I) always exist alongside a VPN and
        are ignored; the unscoped default route is the one traffic actually uses.
        """
        try:
            result = subprocess.run(
                ["netstat", "-rn", "-f", "inet"],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None

        main_ifaces = []
        for line in result.stdout.split("\n"):
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "default" and "I" not in parts[2]:
                main_ifaces.append(parts[3])
        if not main_ifaces:
            return None
        bypass = [i for i in main_ifaces if not self._is_tunnel(i)]
        return {
            "has_split_tunnel": bool(bypass) and not any(self._is_tunnel(i) for i in main_ifaces),
            "default_routes": bypass,
        }
