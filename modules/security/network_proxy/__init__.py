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
    name = "network_proxy"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "2s"

    emits_codes = [
        "security.network_proxy.pac_url_detected",
        "security.network_proxy.proxy_enabled",
        "security.network_proxy.no_proxies",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check every network service this Mac has (Wi-Fi, Ethernet, USB
        # adapters, VPNs...); fall back to the two common names if the list
        # cannot be read.
        interfaces = self._network_services() or ["Wi-Fi", "Ethernet"]
        checked = 0

        for interface in interfaces:
            proxy_config = self._get_proxy_config(interface)
            if proxy_config is None:
                # Interface not available or command failed
                continue
            checked += 1

            # Check for any enabled proxies
            enabled_proxies = []
            if proxy_config.get("http_enabled"):
                enabled_proxies.append("HTTP")
            if proxy_config.get("https_enabled"):
                enabled_proxies.append("HTTPS")
            if proxy_config.get("socks_enabled"):
                enabled_proxies.append("SOCKS")
            if proxy_config.get("auto_discovery_enabled"):
                enabled_proxies.append("Auto Proxy Discovery")

            # Check for PAC file (very suspicious)
            if proxy_config.get("pac_url"):
                findings.append(
                    Finding(
                        title=(
                            f"Your {interface} connection uses an automatic proxy file"
                        ),
                        description=(
                            "Your computer is set to use a special file (called a PAC "
                            "file) to decide where to send your internet traffic. The "
                            f"file is located at: {proxy_config['pac_url']}. Workplaces, some "
                            "VPNs and some security apps use these. If you didn't set one "
                            "up, something may be watching or redirecting your web "
                            "traffic.\n\n"
                            "If you think someone close to you set this up to monitor "
                            "you, removing it can alert them. Talk to an advocate first "
                            "(US National Domestic Violence Hotline: 1-800-799-7233, "
                            "or text START to 88788).\n\n"
                            "What to do: Open System Settings, click Network, select "
                            f"your {interface} connection, then click Details. Select "
                            "Proxies on the left, and make sure 'Automatic Proxy Configuration' "
                            "is unchecked. Click OK to save."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.network_proxy.pac_url_detected",
                        data={
                            "check": "pac_url_detected",
                            "interface": interface,
                            "pac_url": proxy_config["pac_url"],
                        },
                    )
                )

            # Flag if any proxy is enabled (excluding PAC discovery)
            if enabled_proxies:
                findings.append(
                    Finding(
                        title=(
                            f"Your {interface} connection is sending traffic through a proxy"
                        ),
                        description=(
                            "Your computer is set to route your internet traffic through "
                            f"a proxy server for {', '.join(enabled_proxies)} connections. "
                            "A proxy is a middleman that handles your data. This is normal "
                            "for work computers, but unusual for home use. If you don't "
                            "recognize this setting, it could mean someone is trying "
                            "to intercept your internet activity.\n\n"
                            "If you think someone close to you set this up to monitor "
                            "you, removing it can alert them. Talk to an advocate first "
                            "(US National Domestic Violence Hotline: 1-800-799-7233, "
                            "or text START to 88788).\n\n"
                            "What to do: Open System Settings, click Network, select "
                            f"your {interface} connection, then click Details. Select "
                            "Proxies on the left, and turn off the switches for the listed "
                            "types. Click OK to save."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.network_proxy.proxy_enabled",
                        data={
                            "check": "proxy_enabled",
                            "interface": interface,
                            "enabled_proxies": enabled_proxies,
                            "http_server": proxy_config.get("http_server"),
                            "https_server": proxy_config.get("https_server"),
                            "socks_server": proxy_config.get("socks_server"),
                            # Exactly where traffic goes ("HTTP host:port"), so
                            # "this is mine" covers this proxy and no other.
                            "proxy_servers": [
                                f"{kind.upper()} {proxy_config.get(kind + '_server') or '(no server)'}"
                                f":{proxy_config.get(kind + '_port') or '(no port)'}"
                                for kind in ("http", "https", "socks")
                                if proxy_config.get(kind + "_enabled")
                            ] + (["Auto Proxy Discovery"] if proxy_config.get("auto_discovery_enabled") else []),
                        },
                    )
                )

        if checked == 0:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "This Mac's proxy settings could not be read, so no "
                    "network connection was checked."
                ),
            )

        # If no issues found, add informational finding
        if not findings:
            findings.append(
                Finding(
                    title="No proxies configured",
                    description=(
                        f"No proxy servers are configured on any of the {checked} "
                        "network connection(s) checked. This is normal for home machines."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.network_proxy.no_proxies",
                    data={"check": "no_proxies"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Provide informational guidance on removing proxies (never modifies settings)."""
        actions = []

        for finding in findings.findings:
            check_type = finding.data.get("check")

            if check_type == "pac_url_detected":
                pac_url = finding.data.get("pac_url")
                interface = finding.data.get("interface")
                title = f"Remove PAC URL from {interface}"
                description = (
                    f"To remove the PAC file URL from {interface}:\n"
                    f"1. Open System Preferences > Network\n"
                    f"2. Select {interface} and click 'Advanced...'\n"
                    f"3. Go to 'Proxies' tab\n"
                    f"4. Uncheck 'Automatic Proxy Configuration'\n"
                    f"5. Click 'OK' and 'Apply'\n"
                    f"\n"
                    f"Current PAC URL: {pac_url}"
                )

            elif check_type == "proxy_enabled":
                interface = finding.data.get("interface")
                enabled_proxies = finding.data.get("enabled_proxies", [])
                title = f"Remove proxies from {interface}"
                description = (
                    f"To remove the configured proxies from {interface}:\n"
                    f"1. Open System Preferences > Network\n"
                    f"2. Select {interface} and click 'Advanced...'\n"
                    f"3. Go to 'Proxies' tab\n"
                    f"4. Uncheck: {', '.join(enabled_proxies)}\n"
                    f"5. Click 'OK' and 'Apply'\n"
                    f"\n"
                    f"If these proxies are required by your organization, consult your IT department."
                )

            elif check_type == "no_proxies":
                # No action needed for clean systems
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

    def _get_proxy_config(self, interface: str) -> dict | None:
        """Get proxy configuration for an interface."""
        config = {
            "http_enabled": False,
            "https_enabled": False,
            "socks_enabled": False,
            "auto_discovery_enabled": False,
            "http_server": None,
            "https_server": None,
            "socks_server": None,
            "pac_url": None,
        }

        try:
            # Check HTTP proxy
            http_output = self._run_networksetup(["networksetup", "-getwebproxy", interface])
            if "Enabled: Yes" in http_output:
                config["http_enabled"] = True
                server = self._extract_server(http_output)
                if server:
                    config["http_server"] = server
                config["http_port"] = self._extract_port(http_output)

            # Check HTTPS proxy
            https_output = self._run_networksetup(["networksetup", "-getsecurewebproxy", interface])
            if "Enabled: Yes" in https_output:
                config["https_enabled"] = True
                server = self._extract_server(https_output)
                if server:
                    config["https_server"] = server
                config["https_port"] = self._extract_port(https_output)

            # Check SOCKS proxy
            socks_output = self._run_networksetup(["networksetup", "-getsocksfirewallproxy", interface])
            if "Enabled: Yes" in socks_output:
                config["socks_enabled"] = True
                server = self._extract_server(socks_output)
                if server:
                    config["socks_server"] = server
                config["socks_port"] = self._extract_port(socks_output)

            # Check Auto Proxy Discovery
            autodiscovery_output = self._run_networksetup(
                ["networksetup", "-getproxyautodiscovery", interface]
            )
            if "Enabled: Yes" in autodiscovery_output:
                config["auto_discovery_enabled"] = True

            # Check PAC file URL
            pac_output = self._run_networksetup(
                ["networksetup", "-getautoproxyurl", interface]
            )
            pac_url = self._extract_pac_url(pac_output)
            if pac_url:
                config["pac_url"] = pac_url

            return config

        except Exception:
            # Interface might not exist or networksetup might fail
            return None

    def _network_services(self) -> list[str]:
        """Enabled network services from `networksetup -listallnetworkservices`
        (a header line, then one name per line; a leading * means disabled)."""
        try:
            output = self._run_networksetup(["networksetup", "-listallnetworkservices"])
        except Exception:
            return []
        services = []
        for line in output.splitlines()[1:]:
            name = line.strip()
            if name and not name.startswith("*"):
                services.append(name)
        return services

    def _run_networksetup(self, cmd: list) -> str:
        """Run a networksetup command and return output."""
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL
        )
        return result.stdout

    def _extract_server(self, output: str) -> str | None:
        """Extract server address from networksetup output."""
        for line in output.split("\n"):
            if "Server:" in line:
                parts = line.split("Server:", 1)
                if len(parts) > 1:
                    return parts[1].strip()
        return None

    def _extract_port(self, output: str) -> str | None:
        """Extract the port from networksetup output ("Port: 8080")."""
        for line in output.split("\n"):
            if line.strip().startswith("Port:"):
                port = line.split("Port:", 1)[1].strip()
                return port or None
        return None

    def _extract_pac_url(self, output: str) -> str | None:
        """Extract PAC URL from networksetup output."""
        for line in output.split("\n"):
            if "URL:" in line:
                parts = line.split("URL:", 1)
                if len(parts) > 1:
                    url = parts[1].strip()
                    # Only return if it's not empty or just whitespace
                    if url and url.lower() != "(null)":
                        return url
        return None
