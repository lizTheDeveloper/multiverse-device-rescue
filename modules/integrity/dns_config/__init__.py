import ipaddress
import re
import socket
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
    name = "dns_config"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    # Well-known DNS providers
    WELL_KNOWN_DNS = {
        "8.8.8.8": "Google DNS",
        "8.8.4.4": "Google DNS",
        "1.1.1.1": "Cloudflare DNS",
        "1.0.0.1": "Cloudflare DNS",
        "208.67.222.222": "OpenDNS",
        "208.67.220.220": "OpenDNS",
        "9.9.9.9": "Quad9 DNS",
        "149.112.112.112": "Quad9 DNS",
        "1.1.1.2": "Cloudflare DNS",
        "1.0.0.2": "Cloudflare DNS",
        "1.1.1.3": "Cloudflare DNS",
        "1.0.0.3": "Cloudflare DNS",
        "94.140.14.14": "AdGuard DNS",
        "94.140.15.15": "AdGuard DNS",
        "185.228.168.9": "CleanBrowsing",
        "185.228.169.9": "CleanBrowsing",
        "76.76.2.0": "Control D",
        "76.76.10.0": "Control D",
    }

    # Address blocks of well-known privacy/filtering DNS services.
    WELL_KNOWN_PREFIXES = {
        "45.90.28.": "NextDNS",
        "45.90.30.": "NextDNS",
        "76.76.2.": "Control D",
        "76.76.10.": "Control D",
    }

    @classmethod
    def _provider_for(cls, server: str) -> Optional[str]:
        if server in cls.WELL_KNOWN_DNS:
            return cls.WELL_KNOWN_DNS[server]
        for prefix, name in cls.WELL_KNOWN_PREFIXES.items():
            if server.startswith(prefix):
                return name
        return None

    @staticmethod
    def _is_local_resolver(server: str) -> bool:
        """Router, VPN tunnel or this computer: private, loopback or link-local."""
        try:
            ip = ipaddress.ip_address(server.split("%")[0])
        except ValueError:
            return False
        # 100.64.0.0/10 is shared address space used by Tailscale and carrier NAT.
        if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
            return True
        return ip.is_private or ip.is_loopback or ip.is_link_local

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        self.__dict__["_gateways_unknown"] = False

        # Get DNS servers from scutil
        dns_servers = self._get_dns_servers()
        if dns_servers is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "macOS didn't report its DNS settings, so DNS wasn't checked."
                ),
            )

        # Get per-interface DNS
        interface_dns = self._get_interface_dns()

        # A private resolver that is neither the router nor behind a VPN tunnel
        unexpected, gateways_known = self._check_private_resolvers()
        if unexpected:
            findings.append(unexpected)

        # Check for suspicious DNS
        suspicious = self._check_suspicious_dns(dns_servers)
        if suspicious:
            findings.extend(suspicious)

        # Info finding with current DNS servers
        dns_info = self._create_dns_info_finding(dns_servers, interface_dns)
        if dns_info:
            findings.append(dns_info)

        # Check DNS server reachability
        unreachable = self._check_dns_reachability(dns_servers)
        if unreachable:
            findings.append(unreachable)

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check_type = finding.data.get("check_type")
            if check_type == "suspicious_dns":
                actions.append(
                    Action(
                        title="Suspicious DNS servers detected",
                        description=(
                            "Your system is using DNS servers that are not from well-known providers. "
                            "This could indicate DNS hijacking or misconfiguration. "
                            "To change DNS settings: Go to System Settings > Network > Wi-Fi (or Ethernet) > Details > DNS. "
                            "Consider using public DNS: "
                            "Google (8.8.8.8, 8.8.4.4), "
                            "Cloudflare (1.1.1.1, 1.0.0.1), "
                            "OpenDNS (208.67.222.222, 208.67.220.220), or "
                            "Quad9 (9.9.9.9)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check_type == "dns_info":
                actions.append(
                    Action(
                        title="Current DNS configuration",
                        description=(
                            "Your system is using the DNS servers shown above. "
                            "If you experience issues resolving websites, try changing to a public DNS server "
                            "or restarting your network interface."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check_type == "unreachable_dns":
                actions.append(
                    Action(
                        title="DNS servers are unreachable",
                        description=(
                            "The configured DNS servers are not responding to queries. "
                            "Check your internet connection and network settings. "
                            "Try: (1) restarting your router, "
                            "(2) toggling Wi-Fi off and on, "
                            "(3) changing to a public DNS server, "
                            "(4) checking if your ISP is having issues."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
        return FixResult(module_name=self.name, actions=actions)

    def _get_dns_servers(self) -> Optional[list[str]]:
        """Get current DNS servers via scutil --dns."""
        try:
            result = subprocess.run(
                ["scutil", "--dns"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode != 0:
                return None

            dns_servers = []
            for line in result.stdout.split("\n"):
                if "nameserver" in line.lower():
                    # Extract IP from lines like "nameserver[0] : 192.168.1.1"
                    parts = line.split(":")
                    if len(parts) > 1:
                        ip = parts[1].strip()
                        if ip and ip not in dns_servers:
                            dns_servers.append(ip)

            return dns_servers
        except (subprocess.TimeoutExpired, OSError):
            return None

    @staticmethod
    def _is_ip(text: str) -> bool:
        try:
            ipaddress.ip_address(text.split("%")[0])
            return True
        except ValueError:
            return False

    _TUNNEL_IFACE = re.compile(r"^(utun|ppp|ipsec|tun|tap|wg|tailscale|gif|stf)\d*", re.I)

    def _get_resolvers(self) -> list[tuple[str, str]]:
        """(nameserver, interface) pairs from `scutil --dns` ('' if no interface shown)."""
        try:
            result = subprocess.run(
                ["scutil", "--dns"], capture_output=True, text=True, timeout=5,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.TimeoutExpired, OSError):
            return []
        if result.returncode != 0 or not isinstance(result.stdout, str):
            return []
        pairs: list[tuple[str, str]] = []
        servers: list[str] = []
        iface = ""
        for line in result.stdout.split("\n") + ["resolver #end"]:
            stripped = line.strip()
            if stripped.startswith("resolver #"):
                pairs.extend((srv, iface) for srv in servers)
                servers, iface = [], ""
            elif stripped.startswith("nameserver["):
                ip = stripped.split(":", 1)[-1].strip()
                if ip:
                    servers.append(ip)
            elif stripped.startswith("if_index"):
                m = re.search(r"\(([^)]+)\)", stripped)
                iface = m.group(1) if m else ""
        return pairs

    def _get_default_gateways(self) -> Optional[set[str]]:
        """Gateways of every default route (`netstat -rn`), or None if unreadable."""
        try:
            result = subprocess.run(
                ["netstat", "-rn"], capture_output=True, text=True, timeout=5,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.TimeoutExpired, OSError):
            return None
        if result.returncode != 0 or not isinstance(result.stdout, str):
            return None
        gateways: set[str] = set()
        for line in result.stdout.split("\n"):
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "default" and self._is_ip(parts[1]):
                gateways.add(parts[1].split("%")[0])
        return gateways or None

    def _check_private_resolvers(self):
        """Warn when a resolver on the local network is not the router and not on a
        VPN/tunnel interface: a DHCP-pushed DNS from another device is how someone on
        the network redirects lookups. Returns (finding or None, gateways_known)."""
        resolvers = [(s, i) for s, i in self._get_resolvers()
                     if self._is_local_resolver(s)]
        candidates = []
        for server, iface in resolvers:
            bare = server.split("%")[0]
            try:
                ip = ipaddress.ip_address(bare)
            except ValueError:
                continue
            if ip.is_loopback:
                continue  # a local app on this computer
            if iface and self._TUNNEL_IFACE.match(iface):
                continue  # the VPN's own resolver
            if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
                continue
            candidates.append(bare)
        if not candidates:
            return None, True
        gateways = self._get_default_gateways()
        if gateways is None:
            self.__dict__["_gateways_unknown"] = True
            return None, False
        odd = sorted({c for c in candidates if c not in gateways})
        if not odd:
            return None, True
        return Finding(
            title="Your computer is asking an unexpected device on your network to look up websites",
            description=(
                "Your computer is asking an unexpected device on your network to look up "
                "websites (DNS): " + ", ".join(odd) + ". That device is on "
                "your own network that is not your router and not a VPN. That can be a "
                "deliberate setup, such as a Pi-hole or a work server, but it is also how "
                "another device on the Wi-Fi can redirect where you go online.\n\n"
                "What to do: If you don't recognise that address, open System Settings > "
                "Network, choose your connection, click Details > DNS and see what is set, "
                "and check your router's connected-devices list for that address."
            ),
            severity=Severity.WARNING,
            category=self.category,
            data={"check_type": "unexpected_private_dns", "servers": odd},
        ), True

    def _get_interface_dns(self) -> dict[str, list[str]]:
        """Get per-interface DNS configuration."""
        interface_dns = {}
        interfaces = ["Wi-Fi", "Ethernet"]

        for interface in interfaces:
            try:
                result = subprocess.run(
                    ["networksetup", "-getdnsservers", interface],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    stdin=subprocess.DEVNULL,
                )
                if result.returncode == 0:
                    dns_list = []
                    for line in result.stdout.split("\n"):
                        line = line.strip()
                        # With none set it prints "There aren't any DNS Servers set on X."
                        if line and self._is_ip(line):
                            dns_list.append(line)
                    if dns_list:
                        interface_dns[interface] = dns_list
            except (subprocess.TimeoutExpired, OSError):
                pass

        return interface_dns

    def _check_suspicious_dns(self, dns_servers: list[str]) -> list[Finding]:
        """Check if DNS servers are from suspicious/unknown sources."""
        findings = []
        suspicious = []

        for server in dns_servers:
            if self._provider_for(server) is None and not self._is_local_resolver(server):
                suspicious.append(server)

        if suspicious:
            findings.append(
                Finding(
                    title=(
                        f"Your Mac is using DNS servers we don't recognize: {', '.join(suspicious)}"
                    ),
                    description=(
                        "DNS is the phone book for the internet, translating website "
                        f"names into addresses. Your Mac is currently using servers ({', '.join(suspicious)}) "
                        "outside your own network that this tool doesn't recognize as a "
                        "well-known provider.\n\n"
                        "This is often just your internet service provider's default "
                        "setting, which is usually fine. However, if you did not set "
                        "this up, it could mean someone changed your network settings "
                        "to redirect your web traffic.\n\n"
                        "What to do: Open System Settings > Network, select your active "
                        "connection (like Wi-Fi), and check the DNS section. If you don't "
                        "recognize the addresses, you can switch to a public provider "
                        "like 1.1.1.1 or 8.8.8.8 to verify if the issue persists."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check_type": "suspicious_dns",
                        "servers": suspicious,
                    },
                )
            )

        return findings

    def _create_dns_info_finding(
        self, dns_servers: list[str], interface_dns: dict[str, list[str]]
    ) -> Optional[Finding]:
        """Create an info finding with current DNS configuration."""
        if not dns_servers and not interface_dns:
            return None

        # Build description
        lines = []
        if dns_servers:
            lines.append(f"System DNS servers: {', '.join(dns_servers)}")
        for interface, servers in interface_dns.items():
            lines.append(f"{interface} DNS: {', '.join(servers)}")

        # Check if using well-known DNS
        well_known = [s for s in dns_servers if self._provider_for(s)]
        if well_known:
            names = sorted({self._provider_for(s) for s in well_known})
            lines.append(f"Using well-known providers: {', '.join(names)}")
        local = [s for s in dns_servers if self._is_local_resolver(s)]
        if local:
            lines.append(
                f"On your own network or this computer (router, VPN or local app): {', '.join(local)}"
            )
            if self.__dict__.get("_gateways_unknown"):
                lines.append(
                    "This check couldn't confirm whether these are your router, because "
                    "the routing table couldn't be read."
                )

        return Finding(
            title="DNS configuration",
            description="\n".join(lines),
            severity=Severity.INFO,
            category=self.category,
            data={
                "check_type": "dns_info",
                "dns_servers": dns_servers,
                "interface_dns": interface_dns,
            },
        )

    def _check_dns_reachability(self, dns_servers: list[str]) -> Optional[Finding]:
        """Check if DNS servers are reachable by resolving a known domain."""
        if not dns_servers:
            return None

        try:
            # Try to resolve a known domain
            socket.getaddrinfo("google.com", 80)
            return None  # DNS works
        except (socket.gaierror, OSError):
            # DNS resolution failed
            return Finding(
                title=f"Your Mac cannot reach its DNS servers: {', '.join(dns_servers)}",
                description=(
                    f"Your Mac is trying to use DNS servers ({', '.join(dns_servers)}) "
                    "to look up website addresses, but it can't connect to them. We tested "
                    "this by trying to find google.com and it failed.\n\n"
                    "This usually means your internet connection is having trouble, or "
                    "the specific DNS servers listed are offline.\n\n"
                    "What to do: Restart your router or modem. If that doesn't help, "
                    "open System Settings > Network, select your connection, and try "
                    "changing the DNS servers to a public option like 1.1.1.1 or 8.8.8.8."
                ),
                severity=Severity.WARNING,
                category=self.category,
                data={
                    "check_type": "unreachable_dns",
                    "servers": dns_servers,
                },
            )
