import json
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
    name = "win_network_adapters"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "15s"

    emits_codes = ["integrity.win_network_adapters.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get network adapters
        adapters_info = self._get_network_adapters()
        if not adapters_info:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows did not return a readable list of network adapters, so "
                    "network adapters were not checked."
                ),
            )

        # Get IP configuration
        ip_config = self._get_ip_configuration()
        dns_config = self._get_dns_configuration()
        not_read = [
            name for name, val in (("IP addresses", ip_config), ("DNS settings", dns_config))
            if val is None
        ]
        if not_read:
            findings.append(
                Finding(
                    title="Some network settings couldn't be read",
                    description=(
                        "Windows did not return: " + ", ".join(not_read) + ". These were "
                        "not checked."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_network_adapters.couldnt_check",
                    data={"check": "partial_failure", "not_read": not_read},
                )
            )

        # Track disconnected adapters and issues
        disconnected_adapters = []
        self_assigned_ips = []
        default_gateways = []

        # Check each adapter
        adapters = adapters_info.get("adapters", [])
        for adapter in adapters:
            adapter_name = adapter.get("name", "Unknown")
            status = adapter.get("status", "Unknown")
            link_speed = adapter.get("link_speed", "Unknown")
            mac_address = adapter.get("mac_address", "Unknown")

            findings.append(
                Finding(
                    title=f"Network connection: {adapter_name}",
                    description=(
                        f"Status: {status}. Link Speed: {link_speed}. MAC Address: {mac_address}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "adapter_info",
                        "adapter_name": adapter_name,
                        "status": status,
                        "link_speed": link_speed,
                    },
                )
            )

            # Flag warning if adapter is disconnected
            if status.lower() == "disconnected":
                disconnected_adapters.append(adapter_name)
                findings.append(
                    Finding(
                        title=f"Network adapter '{adapter_name}' is not connected",
                        description=(
                            f"The adapter '{adapter_name}' is currently disconnected. "
                            "Most computers have some unused adapters (an unplugged cable, "
                            "Bluetooth, a virtual adapter), so this is usually normal.\n\n"
                            "What to do: Only if you expected this connection to work: "
                            "check if a cable is plugged in, or open Settings "
                            "> Network & internet to see if you need to connect to Wi-Fi."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "adapter_disconnected",
                            "adapter_name": adapter_name,
                        },
                    )
                )

        # Check IP configuration
        if ip_config:
            ip_configs = ip_config.get("interfaces", [])
            has_good_address = any(
                i.get("ipv4_address") and not i.get("ipv4_address").startswith("169.254.")
                for i in ip_configs
            )
            for iface in ip_configs:
                iface_name = iface.get("interface", "Unknown")
                ipv4_addr = iface.get("ipv4_address", "")
                ipv4_gateway = iface.get("ipv4_gateway", "")
                ipv6_addr = iface.get("ipv6_address", "")

                # 169.254.x.x means the adapter got no address from the router (DHCP failure)
                if ipv4_addr and ipv4_addr.startswith("169.254."):
                    self_assigned_ips.append(iface_name)
                    findings.append(
                        Finding(
                            title=(
                                f"Your adapter '{iface_name}' couldn't get a proper address"
                            ),
                            description=(
                                f"The adapter '{iface_name}' has a self-assigned IP ({ipv4_addr}). "
                                "This means it couldn't talk to your router to get a "
                                "real address, so it cannot connect to the internet. "
                                + (
                                    "Another connection on this computer does have a "
                                    "normal address, so this may just be an unused adapter. "
                                    if has_good_address else ""
                                )
                                + "\n\n"
                                "What to do: If this is the connection you use, restart your "
                                "router, then your computer. If it "
                                "still has no connection, check the cable or Wi-Fi password."
                            ),
                            severity=Severity.INFO if has_good_address else Severity.WARNING,
                            category=self.category,
                            data={
                                "check": "self_assigned_ip",
                                "adapter_name": iface_name,
                                "ip_address": ipv4_addr,
                            },
                        )
                    )

                # Track default gateways
                if ipv4_gateway:
                    default_gateways.append(
                        {"interface": iface_name, "gateway": ipv4_gateway}
                    )

                if ipv4_addr or ipv6_addr:
                    findings.append(
                        Finding(
                            title=f"Network address for {iface_name}",
                            description=(
                                f"IPv4: {ipv4_addr or 'None'}. "
                                f"Gateway: {ipv4_gateway or 'None'}. "
                                f"IPv6: {ipv6_addr or 'None'}"
                            ),
                            severity=Severity.INFO,
                            category=self.category,
                            data={
                                "check": "ip_config_info",
                                "adapter_name": iface_name,
                                "ipv4": ipv4_addr,
                                "gateway": ipv4_gateway,
                            },
                        )
                    )

        # Check for multiple default gateways (routing conflicts)
        if len(default_gateways) > 1:
            unique_gateways = set(gw.get("gateway") for gw in default_gateways)
            if len(unique_gateways) > 1:
                gateway_list = ", ".join(unique_gateways)
                findings.append(
                    Finding(
                        title="Your computer has multiple network paths",
                        description=(
                            f"We found different default gateways ({gateway_list}) on "
                            "your network interfaces. This is common with a VPN, virtual "
                            "machines or both Wi-Fi and Ethernet. It can sometimes cause slow connections "
                            "or confusion about which network to use, but it is not a "
                            "security threat.\n\n"
                            "What to do: If your internet is working fine, you can ignore "
                            "this. If it's slow, try turning off unused network adapters "
                            "in Settings > Network & internet."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "multiple_gateways",
                            "gateway_count": len(unique_gateways),
                        },
                    )
                )

        # Check DNS configuration
        if dns_config is not None:
            dns_servers = dns_config.get("servers", [])
            if dns_servers:
                findings.append(
                    Finding(
                        title="Your internet name lookup settings",
                        description=(
                            f"Configured DNS servers: {', '.join(dns_servers)}"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "dns_config",
                            "dns_servers": dns_servers,
                        },
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="No DNS servers are set up",
                        description=(
                            "Your computer doesn't have DNS servers configured. DNS helps "
                            "translate website names into addresses. Without it, you might "
                            "not be able to load websites.\n\n"
                            "What to do: Open Settings > Network & internet, select your "
                            "active connection, and check if 'Automatic' is selected for "
                            "IP and DNS settings."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"check": "no_dns"},
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "adapter_query_failed":
                actions.append(
                    Action(
                        title="Unable to query network adapters",
                        description=(
                            "Could not retrieve network adapter information. "
                            "Ensure you have Administrator privileges. "
                            "Try running PowerShell as Administrator and running: "
                            "Get-NetAdapter | Select-Object Name, Status, LinkSpeed"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "adapter_disconnected":
                adapter_name = finding.data.get("adapter_name", "Unknown")
                actions.append(
                    Action(
                        title=f"Enable disconnected adapter '{adapter_name}'",
                        description=(
                            f"Network adapter '{adapter_name}' is disconnected. "
                            "Try the following: (1) Check physical cable connections. "
                            "(2) In Device Manager, find the adapter and right-click to enable. "
                            "(3) For WiFi adapters, ensure they're enabled in Settings > Network & internet. "
                            "(4) Restart the adapter or network service."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "self_assigned_ip":
                adapter_name = finding.data.get("adapter_name", "Unknown")
                ip_address = finding.data.get("ip_address", "Unknown")
                actions.append(
                    Action(
                        title=f"Renew IP address for '{adapter_name}'",
                        description=(
                            f"Network adapter '{adapter_name}' has a self-assigned IP ({ip_address}), "
                            "indicating DHCP failed. Try these steps: "
                            "(1) Open PowerShell as Administrator. "
                            "(2) Run 'ipconfig /release' to release the current IP. "
                            "(3) Run 'ipconfig /renew' to request a new DHCP lease. "
                            "(4) Wait 10 seconds and check with 'ipconfig /all'. "
                            "(5) If still self-assigned, check DHCP server and adapter settings. "
                            "(6) Restart the adapter or network service."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "multiple_gateways":
                actions.append(
                    Action(
                        title="Multiple default gateways detected",
                        description=(
                            "Multiple network interfaces have different default gateways, which can cause "
                            "routing conflicts. Try these steps: "
                            "(1) Open PowerShell as Administrator. "
                            "(2) Run 'route print' to view all routes. "
                            "(3) Disable unused network adapters in Device Manager or Settings. "
                            "(4) Or, use 'route delete 0.0.0.0' and 'route add' to configure explicit routes. "
                            "(5) Ensure only primary adapter has a default gateway (0.0.0.0/0)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_dns":
                actions.append(
                    Action(
                        title="Configure DNS servers",
                        description=(
                            "No DNS servers are configured. This prevents name resolution. "
                            "Try these steps: (1) In Settings > Network & internet > Change adapter options, "
                            "right-click your adapter and select Properties. "
                            "(2) Click 'Internet Protocol Version 4 (TCP/IPv4)' and Properties. "
                            "(3) Select 'Use the following DNS server addresses'. "
                            "(4) Enter primary DNS (8.8.8.8) and secondary (8.8.4.4). "
                            "(5) Or run 'ipconfig /renew' to get DNS from DHCP. "
                            "(6) Verify with 'ipconfig /all' that DNS servers are present."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "adapter_info":
                adapter_name = finding.data.get("adapter_name", "Unknown")
                status = finding.data.get("status", "Unknown")
                actions.append(
                    Action(
                        title=f"Network adapter '{adapter_name}' is functional",
                        description=(
                            f"Adapter '{adapter_name}' is connected with status '{status}'. "
                            "No action needed at this time."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "ip_config_info":
                adapter_name = finding.data.get("adapter_name", "Unknown")
                actions.append(
                    Action(
                        title=f"IP configuration for '{adapter_name}'",
                        description=(
                            f"Adapter '{adapter_name}' is configured with IP settings. "
                            "No action needed at this time."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "dns_config":
                actions.append(
                    Action(
                        title="DNS servers are configured",
                        description=(
                            "DNS servers are properly configured. Name resolution should work. "
                            "No action needed at this time."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_ps(self, command: str):
        try:
            return subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None

    def _get_network_adapters(self) -> Optional[dict]:
        """Get network adapter information from PowerShell (values cast to text)."""
        result = self._run_ps(
            "Get-NetAdapter | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; "
            "InterfaceDescription = [string]$_.InterfaceDescription; Status = [string]$_.Status; "
            "LinkSpeed = [string]$_.LinkSpeed; MacAddress = [string]$_.MacAddress } } | "
            "ConvertTo-Json -Compress"
        )
        if result is None or result.returncode != 0:
            return None
        info = _parse_adapter_info(result.stdout)
        return info if info["adapters"] else None

    def _get_ip_configuration(self) -> Optional[dict]:
        """Get IP configuration from PowerShell (addresses as plain text)."""
        result = self._run_ps(
            "Get-NetIPConfiguration | ForEach-Object { [pscustomobject]@{ "
            "InterfaceAlias = [string]$_.InterfaceAlias; "
            "IPv4Address = @($_.IPv4Address | ForEach-Object { [string]$_.IPAddress }); "
            "IPv4DefaultGateway = @($_.IPv4DefaultGateway | ForEach-Object { [string]$_.NextHop }); "
            "IPv6Address = @($_.IPv6Address | ForEach-Object { [string]$_.IPAddress }) } } | "
            "ConvertTo-Json -Compress"
        )
        if result is None or result.returncode != 0 or not result.stdout.strip():
            return None
        return _parse_ip_config(result.stdout)

    def _get_dns_configuration(self) -> Optional[dict]:
        """DNS servers of connected adapters (IPv4 + IPv6)."""
        result = self._run_ps(
            "Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 } | "
            "ForEach-Object { [pscustomobject]@{ ServerAddresses = @($_.ServerAddresses) } } | "
            "ConvertTo-Json -Compress"
        )
        if result is None or result.returncode != 0:
            return None
        if not result.stdout.strip():
            return {"servers": []}
        return _parse_dns_config(result.stdout)


def _parse_adapter_info(json_output: str) -> dict:
    """Parse PowerShell JSON output from Get-NetAdapter (empty list when unreadable)."""
    info = {"adapters": []}

    if not json_output.strip():
        return info

    try:
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        for adapter in data:
            if not isinstance(adapter, dict):
                continue
            info["adapters"].append(
                {
                    "name": adapter.get("Name") or "Unknown",
                    "description": adapter.get("InterfaceDescription") or "Unknown",
                    "status": str(adapter.get("Status") or "Unknown"),
                    "link_speed": adapter.get("LinkSpeed") or "Unknown",
                    "mac_address": adapter.get("MacAddress") or "Unknown",
                }
            )

        return info
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return {"adapters": []}


def _first_text(value) -> str:
    """First address from a string, a list of strings, or an object with IPAddress/NextHop."""
    if not value:
        return ""
    if isinstance(value, list):
        value = value[0] if value else ""
    if isinstance(value, dict):
        return str(value.get("IPAddress") or value.get("NextHop") or "")
    return str(value)


def _parse_ip_config(json_output: str) -> Optional[dict]:
    """Parse PowerShell JSON output from the IP configuration query; None if unreadable."""
    info = {"interfaces": []}

    try:
        data = json.loads(json_output)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, list):
        data = [data]

    for iface in data:
        if not isinstance(iface, dict):
            continue
        info["interfaces"].append(
            {
                "interface": iface.get("InterfaceAlias") or "Unknown",
                "ipv4_address": _first_text(iface.get("IPv4Address")),
                "ipv4_gateway": _first_text(iface.get("IPv4DefaultGateway")),
                "ipv6_address": _first_text(iface.get("IPv6Address")),
            }
        )
    return info


def _parse_dns_config(json_output: str) -> Optional[dict]:
    """Parse PowerShell JSON output from Get-DnsClientServerAddress; None if unreadable."""
    info = {"servers": []}

    if not json_output.strip():
        return info

    try:
        # Handle both single object and array
        data = json.loads(json_output)
        if not isinstance(data, list):
            data = [data]

        for item in data:
            servers = item.get("ServerAddresses", [])
            if isinstance(servers, list):
                info["servers"].extend(servers)

        # Remove duplicates while preserving order
        seen = set()
        unique_servers = []
        for server in info["servers"]:
            if server not in seen:
                seen.add(server)
                unique_servers.append(server)
        info["servers"] = unique_servers

        return info
    except (json.JSONDecodeError, ValueError, KeyError, TypeError):
        return None
