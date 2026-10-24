import ipaddress
import subprocess
import re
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
    name = "network_interfaces_check"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    # DNS servers that are potentially problematic or censoring
    PROBLEMATIC_DNS = [
        "0.0.0.0",
        "127.0.0.1",
        "127.0.0.53",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get all network services
        services = self._get_network_services()
        if not services:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "This check couldn't read the list of network connections from macOS, "
                    "so it did not check your network settings."
                ),
            )

        # Get service order
        service_order = self._get_service_order()
        devices = self._get_service_devices()

        # Check each service's configuration
        self_assigned_ips = []
        vpn_interfaces = []
        ipv6_disabled = []
        non_standard_mtu = []
        problematic_dns_found = []
        all_interfaces_info = []

        for service in services:
            config = self._get_service_config(service)
            if not config:
                continue
            if not config.get("interface"):
                config["interface"] = devices.get(service)
            config["type"] = self._service_type(service, config.get("interface"))

            interface_info = {
                "service": service,
                "interface": config.get("interface"),
                "ipv4": config.get("ipv4"),
                "ipv6": config.get("ipv6"),
                "dhcp": config.get("dhcp", False),
                "dns": config.get("dns", []),
                "gateway": config.get("gateway"),
                "mtu": config.get("mtu"),
                "type": config.get("type"),
            }
            all_interfaces_info.append(interface_info)

            # Check for self-assigned IP (DHCP failure)
            if config.get("ipv4") and self._is_self_assigned_ip(config.get("ipv4")):
                self_assigned_ips.append(service)

            # Check for VPN interface
            if self._is_vpn_interface(service, config):
                vpn_interfaces.append(service)

            # Check IPv6 status
            if config.get("ipv6") is False:
                ipv6_disabled.append(service)

            # Check for non-standard MTU
            mtu = config.get("mtu")
            if mtu and mtu != 1500:
                non_standard_mtu.append((service, mtu))

            # Check for problematic DNS
            dns_servers = config.get("dns", [])
            for dns in dns_servers:
                if dns in self.PROBLEMATIC_DNS:
                    problematic_dns_found.append((service, dns))

        # Create findings based on issues found

        # CRITICAL: Self-assigned IPs indicate DHCP failure
        if self_assigned_ips:
            findings.append(
                Finding(
                    title=f"Couldn't get a network address on: {', '.join(self_assigned_ips)}",
                    description=(
                        "Your Mac gave itself a placeholder address (169.254.x.x) instead of "
                        f"getting one from a router, for: {', '.join(self_assigned_ips)}. "
                        "This usually means nothing is plugged in or the router didn't "
                        "answer. It is common on an unused cable, adapter or Thunderbolt "
                        "bridge and isn't a sign of an attack.\n\n"
                        "What to do: Check that your router is powered on and your cable "
                        "is plugged in. If you use Wi-Fi, try moving closer to the router "
                        "or restarting it."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "self_assigned_ip", "services": self_assigned_ips},
                )
            )

        # WARNING: Problematic DNS
        if problematic_dns_found:
            dns_text = ", ".join([f"{s}: {d}" for s, d in problematic_dns_found])
            findings.append(
                Finding(
                    title="Website lookups are sent to this computer itself or nowhere",
                    description=(
                        "These connections use an unusual DNS server, the service that "
                        f"turns website names into addresses: {dns_text}. 127.0.0.1 means "
                        "a program on this computer answers the lookups; 0.0.0.0 means "
                        "nothing does. Ad blockers, VPNs and privacy apps often set this "
                        "up, but unwanted software can use it to watch or redirect where "
                        "you go online.\n\n"
                        "What to do: If you use an ad blocker, VPN or privacy app, this "
                        "is probably it. If not, open System Settings > Network, choose "
                        "the connection, click Details > DNS, and remove the entry so "
                        "your router's DNS is used."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "problematic_dns",
                        "problematic_dns": problematic_dns_found,
                    },
                )
            )

        # WARNING: VPN interfaces that might be routing all traffic when VPN is down
        if vpn_interfaces:
            findings.append(
                Finding(
                    title=f"VPN interfaces found: {', '.join(vpn_interfaces)}",
                    description=(
                        f"We found VPN interfaces on your Mac: {', '.join(vpn_interfaces)}. "
                        "This is normal if you use a VPN. If you don't "
                        "use one, check whether an app installed it.\n\n"
                        "What to do: If you don't recognize these, check if you have "
                        "any work or school apps installed. If you do use a VPN, no action "
                        "is needed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "vpn_interface", "services": vpn_interfaces},
                )
            )

        # INFO: Non-standard MTU
        if non_standard_mtu:
            mtu_text = ", ".join([f"{s}: {m}" for s, m in non_standard_mtu])
            findings.append(
                Finding(
                    title="Unusual network packet size (MTU) settings",
                    description=(
                        f"The following services have non-standard MTU settings: {mtu_text}. "
                        f"Standard MTU is 1500 bytes. Non-standard values may cause connectivity issues."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "non_standard_mtu",
                        "mtu_settings": non_standard_mtu,
                    },
                )
            )

        # INFO: IPv6 disabled
        if ipv6_disabled:
            findings.append(
                Finding(
                    title="IPv6 is turned off on some connections",
                    description=(
                        f"IPv6 is disabled on the following services: {', '.join(ipv6_disabled)}. "
                        f"This is informational; IPv6 may be intentionally disabled."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "ipv6_disabled", "services": ipv6_disabled},
                )
            )

        # INFO: List all interfaces with their configuration
        if all_interfaces_info:
            interface_summary = self._format_interface_summary(all_interfaces_info)
            findings.append(
                Finding(
                    title="Your network connection settings",
                    description=interface_summary,
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "interface_summary",
                        "interfaces": all_interfaces_info,
                    },
                )
            )

        # If no issues found, still provide informational summary
        if not findings and all_interfaces_info:
            interface_summary = self._format_interface_summary(all_interfaces_info)
            findings.append(
                Finding(
                    title="Your network connection settings",
                    description=interface_summary,
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "interface_summary",
                        "interfaces": all_interfaces_info,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check_type = finding.data.get("check")

            if check_type == "self_assigned_ip":
                services = finding.data.get("services", [])
                for service in services:
                    actions.append(
                        Action(
                            title=f"Renew DHCP for {service}",
                            description=(
                                f"The {service} service has a self-assigned IP address, indicating DHCP has failed. "
                                f"To fix this: (1) Open System Settings > Network > {service}, "
                                f"(2) Click 'Advanced...' and select the TCP/IP tab, "
                                f"(3) Click 'Renew DHCP Lease', "
                                f"(4) If the issue persists, try 'Remove Configuration' and reconnect, "
                                f"(5) Restart your Mac if the problem continues."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check_type == "problematic_dns":
                problematic_dns = finding.data.get("problematic_dns", [])
                for service, dns in problematic_dns:
                    actions.append(
                        Action(
                            title=f"Fix DNS configuration for {service}",
                            description=(
                                f"The {service} service is using DNS server {dns}, which is problematic. "
                                f"To fix this: (1) Open System Settings > Network > {service} > Advanced, "
                                f"(2) Select the DNS tab, (3) Remove {dns} from the DNS servers list, "
                                f"(4) Add a reliable DNS server like 8.8.8.8 (Google) or 1.1.1.1 (Cloudflare), "
                                f"(5) Click OK and apply the changes."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check_type == "vpn_interface":
                services = finding.data.get("services", [])
                actions.append(
                    Action(
                        title="Check VPN configuration",
                        description=(
                            f"VPN interface(s) detected: {', '.join(services)}. "
                            f"To troubleshoot: (1) Check if the VPN is currently connected in System Settings > Network, "
                            f"(2) If the VPN is down but configured to route all traffic, disable 'Send all traffic over VPN' in VPN settings, "
                            f"(3) Restart the VPN connection, "
                            f"(4) If you no longer use the VPN, remove it from Network settings."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check_type == "non_standard_mtu":
                mtu_settings = finding.data.get("mtu_settings", [])
                for service, mtu in mtu_settings:
                    actions.append(
                        Action(
                            title=f"Reset MTU for {service} to standard 1500",
                            description=(
                                f"The {service} service has non-standard MTU setting of {mtu}. "
                                f"To fix this: (1) Open Terminal, "
                                f"(2) Run: networksetup -setMTU {service} 1500, "
                                f"(3) Verify with: networksetup -getMTU {service}, "
                                f"(4) Restart the network service or your Mac."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check_type == "ipv6_disabled":
                actions.append(
                    Action(
                        title="IPv6 disabled on some interfaces",
                        description=(
                            "IPv6 is disabled on some network interfaces. This is informational and may be intentional. "
                            "If you want to enable IPv6: (1) Open System Settings > Network > Advanced, "
                            "(2) Select the TCP/IP tab, (3) Change 'Configure IPv6' from 'Off' to 'Automatic', "
                            "(4) Click OK and apply the changes."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check_type == "interface_summary":
                actions.append(
                    Action(
                        title="Network interfaces are configured",
                        description="Network interfaces have been analyzed. Review the interface summary for current configuration details.",
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_network_services(self) -> list[str]:
        """Get list of all network services.

        Returns list of service names like: Wi-Fi, Ethernet, VPN, etc.
        """
        try:
            result = subprocess.run(
                ["networksetup", "-listallnetworkservices"],
                capture_output=True,
                text=True,
                timeout=5,
            )

            if result.returncode != 0:
                return []

            services = []
            for line in result.stdout.strip().split("\n"):
                line = line.strip()
                # Skip the "An asterisk (*) denotes ..." header and disabled ("*") services.
                if line and not line.startswith("*") and not line.startswith("An asterisk"):
                    services.append(line)

            return services

        except (subprocess.TimeoutExpired, OSError, FileNotFoundError):
            return []

    def _get_service_order(self) -> list[str]:
        """Get the order of network services.

        Returns list of service names in priority order.
        """
        try:
            result = subprocess.run(
                ["networksetup", "-listnetworkserviceorder"],
                capture_output=True,
                text=True,
                timeout=5,
            )

            if result.returncode != 0:
                return []

            services = []
            for line in result.stdout.strip().split("\n"):
                # Format is: (1) Service Name (Interface Name)
                match = re.match(r"\(\d+\)\s+([^(]+)\s+\(", line)
                if match:
                    service = match.group(1).strip()
                    services.append(service)

            return services

        except (subprocess.TimeoutExpired, OSError, FileNotFoundError):
            return []

    def _get_service_devices(self) -> dict:
        """Map service name -> device (en0...) from -listnetworkserviceorder.

        Real format:
            (1) Wi-Fi
            (Hardware Port: Wi-Fi, Device: en0)
        """
        devices: dict = {}
        try:
            result = subprocess.run(
                ["networksetup", "-listnetworkserviceorder"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.TimeoutExpired, OSError, FileNotFoundError):
            return devices
        if result.returncode != 0:
            return devices
        current = None
        for line in result.stdout.split("\n"):
            line = line.strip()
            m = re.match(r"\(\*?\d+\)\s+(.+?)(?:\s+\(([^()]+)\))?$", line)
            if m and not line.startswith("(Hardware"):
                current = m.group(1).strip()
                if m.group(2) and not m.group(2).startswith("Hardware Port"):
                    devices[current] = m.group(2)  # old one-line format: (1) Wi-Fi (en0)
                continue
            m = re.search(r"Device:\s*([^,)]+)", line)
            if m and current:
                devices[current] = m.group(1).strip()
        return devices

    @staticmethod
    def _service_type(service: str, interface) -> Optional[str]:
        """Kind of connection from its name and device; None when neither says."""
        name = service.lower()
        dev = (interface or "").lower()
        if re.search(r"wi-?fi|airport", name):
            return "Wi-Fi"
        if "vpn" in name or dev.startswith(("utun", "ipsec", "tun", "tap")):
            return "VPN"
        if dev.startswith("ppp"):
            return "PPP"
        if "bridge" in name or dev.startswith("bridge"):
            return "Bridge"
        if "iphone" in name or "ipad" in name:
            return "iPhone USB"
        if re.search(r"ethernet|\blan\b", name):
            return "Ethernet"
        return None

    def _get_service_config(self, service: str) -> Optional[dict]:
        """Get configuration for a specific network service.

        Returns dict with: interface, ipv4, ipv6, dhcp, dns, gateway, mtu, type
        """
        config = {
            "interface": None,
            "ipv4": None,
            "ipv6": None,
            "dhcp": False,
            "dns": [],
            "gateway": None,
            "mtu": None,
            "type": None,
        }

        try:
            # Get interface name
            result = subprocess.run(
                ["networksetup", "-getinfo", service],
                capture_output=True,
                text=True,
                timeout=5,
            )

            if result.returncode == 0:
                output = result.stdout
                for line in output.split("\n"):
                    key, sep, value = line.partition(":")
                    key = key.strip().lower()
                    value = value.strip()
                    if not sep:
                        if key == "dhcp configuration":
                            config["dhcp"] = True
                        continue
                    if key == "ip address":
                        if _is_ip(value):
                            config["ipv4"] = value
                    elif key == "ipv6 ip address":
                        if _is_ip(value):
                            config["ipv6"] = value
                    elif key == "dhcp configuration":
                        config["dhcp"] = value.lower() == "enabled"
                    elif key == "router":
                        if _is_ip(value):
                            config["gateway"] = value
                    elif key == "interface name":
                        if value:
                            config["interface"] = value

            # Get DNS servers
            try:
                result = subprocess.run(
                    ["networksetup", "-getdnsservers", service],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if result.returncode == 0 and result.stdout.strip():
                    # With none set it prints "There aren't any DNS Servers set on X."
                    dns_list = result.stdout.strip().split("\n")
                    config["dns"] = [d.strip() for d in dns_list if _is_ip(d.strip())]
            except (subprocess.TimeoutExpired, OSError, FileNotFoundError):
                pass

            # Get IPv6 configuration
            try:
                result = subprocess.run(
                    ["networksetup", "-getipv6", service],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if result.returncode == 0:
                    first = result.stdout.strip().split("\n")[0].strip().lower()
                    if first in ("off", "ipv6: off"):
                        config["ipv6"] = False
            except (subprocess.TimeoutExpired, OSError, FileNotFoundError):
                pass

            # Get MTU. Real output: "Active MTU: 1500 (Current Setting: 1500)"; an
            # unconnected service shows "Active MTU: 0", which is not a setting.
            try:
                result = subprocess.run(
                    ["networksetup", "-getMTU", service],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    stdin=subprocess.DEVNULL,
                )
                m = re.search(r"Active MTU:\s*(\d+)", result.stdout or "")
                if result.returncode == 0 and m and int(m.group(1)) > 0:
                    config["mtu"] = int(m.group(1))
            except (subprocess.TimeoutExpired, OSError, FileNotFoundError):
                pass

            return config

        except (subprocess.TimeoutExpired, OSError, FileNotFoundError):
            return None

    def _is_self_assigned_ip(self, ip: str) -> bool:
        """Check if IP is a self-assigned address (169.254.x.x)."""
        try:
            parts = ip.split(".")
            if len(parts) == 4:
                return parts[0] == "169" and parts[1] == "254"
        except (IndexError, ValueError):
            pass
        return False

    def _is_vpn_interface(self, service: str, config: dict) -> bool:
        """Check if service is a VPN interface."""
        service_lower = service.lower()
        interface = (config.get("interface") or "").lower()

        return (
            "vpn" in service_lower
            or "vpn" in interface
            or "utun" in interface
            or "ppp" in interface
        )

    def _format_interface_summary(self, interfaces: list[dict]) -> str:
        """Format a readable summary of all network interfaces."""
        lines = []
        for iface in interfaces:
            service = iface.get("service", "unknown")
            type_ = iface.get("type")
            ipv4 = iface.get("ipv4") or "none"
            ipv6 = iface.get("ipv6")
            ipv6 = "off" if ipv6 is False else (ipv6 or "none")
            dhcp = "yes" if iface.get("dhcp") else "no"
            dns = ", ".join(iface.get("dns") or []) or "automatic"
            gateway = iface.get("gateway") or "none"
            mtu = iface.get("mtu") or "not connected"

            summary = (
                f"{service}{f' ({type_})' if type_ else ''}: "
                f"IPv4={ipv4}, IPv6={ipv6}, "
                f"DHCP={dhcp}, DNS=[{dns}], "
                f"Gateway={gateway}, MTU={mtu}"
            )
            lines.append(summary)

        return "\n".join(lines) if lines else "No network interfaces found."


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip())
        return True
    except ValueError:
        return False
