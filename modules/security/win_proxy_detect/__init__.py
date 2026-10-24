import ipaddress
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
    name = "win_proxy_detect"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 70
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.win_proxy_detect.localhost_suspicious",
        "security.win_proxy_detect.ie_proxy_enabled",
        "security.win_proxy_detect.pac_configured",
        "security.win_proxy_detect.system_proxy",
        "security.win_proxy_detect.no_proxies",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check IE/Edge proxy settings
        ie_proxy_enabled = self._get_ie_proxy_enabled()
        ie_proxy_server = self._get_ie_proxy_server()
        ie_pac_url = self._get_ie_pac_url()
        netsh_proxy = self._get_netsh_proxy()

        # Flag CRITICAL if proxy points to localhost on unusual port (malware intercepting)
        if ie_proxy_enabled and ie_proxy_server:
            is_localhost_suspicious = _is_suspicious_localhost_proxy(ie_proxy_server)
            if is_localhost_suspicious:
                findings.append(
                    Finding(
                        title=f"Proxy points to your own computer ({ie_proxy_server})",
                        description=(
                            f"Your browser is set to send traffic to {ie_proxy_server}, "
                            "which is your own computer, on an unusual port. Some malware "
                            "does this to intercept your web traffic, but so do VPN, "
                            "privacy, ad-blocking and developer tools you may have "
                            "installed yourself.\n\n"
                            "What to do: If you installed a tool like that, nothing is "
                            "wrong. If you did not, open Settings > Network & internet > "
                            "Proxies and turn off 'Use a proxy server'. If it turns back "
                            "on, run a full antivirus scan."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_proxy_detect.localhost_suspicious",
                        data={"proxy_server": ie_proxy_server, "type": "localhost_suspicious"},
                    )
                )

        # Flag WARNING if any proxy is enabled (unexpected on most home PCs)
        if ie_proxy_enabled and ie_proxy_server:
            findings.append(
                Finding(
                    title=f"A web proxy is set to {ie_proxy_server}",
                    description=(
                        "Your browser is set to route traffic through a proxy server "
                        f"at {ie_proxy_server}. A proxy is a middleman that forwards your "
                        "web requests. Most home computers do not need this. If you use "
                        "a corporate network or a specific VPN, this is likely normal. "
                        "If you do not, it is worth checking to make sure no software "
                        "is redirecting your traffic.\n\n"
                        "What to do: Open Settings > Network & internet > Proxies. If "
                        "you do not recognize the address, turn off 'Use a proxy server' "
                        "and restart your browser."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_proxy_detect.ie_proxy_enabled",
                    data={"proxy_server": ie_proxy_server, "type": "ie_proxy_enabled"},
                )
            )

        # Flag WARNING if PAC URL is configured
        if ie_pac_url:
            findings.append(
                Finding(
                    title=f"An auto-config script is set to {ie_pac_url}",
                    description=(
                        f"Your browser is using a script at {ie_pac_url} to decide how "
                        "to connect to the internet. This is called a PAC file. It is "
                        "common in offices, but unusual at home. If you did not set this "
                        "up, it could be used to redirect your browsing.\n\n"
                        "What to do: Open Settings > Network & internet > Proxies. Turn "
                        "off 'Use automatic configuration script' and restart your browser."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_proxy_detect.pac_configured",
                    data={"pac_url": ie_pac_url, "type": "pac_configured"},
                )
            )

        # Report on system-wide proxy
        if netsh_proxy:
            findings.append(
                Finding(
                    title="Your system-wide proxy settings",
                    description=(
                        f"System-wide HTTP proxy is configured: {netsh_proxy}. "
                        "Verify this is intentional."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_proxy_detect.system_proxy",
                    data={"netsh_proxy": netsh_proxy, "type": "system_proxy"},
                )
            )

        # Flag INFO if no proxies configured (normal)
        if not findings:
            findings.append(
                Finding(
                    title="No proxies configured",
                    description=(
                        "No proxy settings detected. This is the normal state for most systems."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_proxy_detect.no_proxies",
                    data={"type": "no_proxies"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            finding_type = finding.data.get("type", "")

            if finding_type == "localhost_suspicious":
                proxy_server = finding.data.get("proxy_server", "")
                actions.append(
                    Action(
                        title=f"Remove suspicious proxy: {proxy_server}",
                        description=(
                            "This local proxy may be a tool you installed, or malware/adware intercepting traffic. "
                            "To remove it:\n"
                            "1. Open Settings > Network & Internet > Proxy\n"
                            "2. Under 'Manual proxy setup', turn OFF 'Use a proxy server'\n"
                            "3. Restart your browser and consider running a malware scan"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif finding_type == "ie_proxy_enabled":
                proxy_server = finding.data.get("proxy_server", "")
                actions.append(
                    Action(
                        title=f"Review proxy: {proxy_server}",
                        description=(
                            "Proxy server is enabled. If this is not intentional (not in a corporate "
                            "environment or using VPN), remove it:\n"
                            "1. Open Settings > Network & Internet > Proxy\n"
                            "2. Under 'Manual proxy setup', turn OFF 'Use a proxy server'"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif finding_type == "pac_configured":
                pac_url = finding.data.get("pac_url", "")
                actions.append(
                    Action(
                        title=f"Review PAC URL: {pac_url}",
                        description=(
                            "Proxy auto-config (PAC) URL is configured. If this is not intentional, "
                            "remove it:\n"
                            "1. Open Settings > Network & Internet > Proxy\n"
                            "2. Under 'Automatic proxy setup', turn OFF 'Use automatic proxy setup'"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_ie_proxy_enabled(self) -> bool:
        """Check if IE/Edge proxy is enabled via registry."""
        try:
            result = subprocess.run(
                [
                    "reg",
                    "query",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                    "/v",
                    "ProxyEnable",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return False
            # Output contains "0x1" for enabled, "0x0" for disabled
            return "0x1" in result.stdout
        except (OSError, subprocess.SubprocessError):
            return False

    def _get_ie_proxy_server(self) -> str | None:
        """Get IE/Edge proxy server address."""
        try:
            result = subprocess.run(
                [
                    "reg",
                    "query",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                    "/v",
                    "ProxyServer",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None
            # Parse registry output to extract value
            return _extract_registry_value(result.stdout)
        except (OSError, subprocess.SubprocessError):
            return None

    def _get_ie_pac_url(self) -> str | None:
        """Check for PAC (auto-config) URL."""
        try:
            result = subprocess.run(
                [
                    "reg",
                    "query",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                    "/v",
                    "AutoConfigURL",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None
            # Parse registry output to extract value
            return _extract_registry_value(result.stdout)
        except (OSError, subprocess.SubprocessError):
            return None

    def _get_netsh_proxy(self) -> str | None:
        """Check system-wide proxy via netsh."""
        try:
            result = subprocess.run(
                ["netsh", "winhttp", "show", "proxy"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None
            # Parse netsh output
            return _parse_netsh_proxy_output(result.stdout)
        except (OSError, subprocess.SubprocessError):
            return None


def _extract_registry_value(output: str) -> str | None:
    r"""Extract the data of a REG_SZ / REG_EXPAND_SZ value from `reg query` output.

    Example output:
    HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
        ProxyServer    REG_SZ    http=proxy.example.com:8080;https=proxy.example.com:8080
    """
    for line in output.splitlines():
        m = re.match(r"^\s*(?:ProxyServer|AutoConfigURL)\s+REG_(?:EXPAND_)?SZ\s+(.*?)\s*$", line)
        if m and m.group(1):
            return m.group(1)
    return None


def _parse_netsh_proxy_output(output: str) -> str | None:
    """Parse netsh winhttp show proxy output.

    Example output:
    Current WinHTTP proxy settings:
        Direct access (no proxy server).

    Or with proxy:
    Current WinHTTP proxy settings:
        Proxy Server(s) :  proxy.example.com:8080
        Bypass List     :  local
    """
    for line in output.splitlines():
        line = line.strip()
        if "Proxy Server(s)" in line and ":" in line:
            parts = line.split(":", 1)
            if len(parts) == 2:
                value = parts[1].strip()
                if value and value.lower() != "(none)":
                    return value
    return None


_COMMON_PROXY_PORTS = {80, 443, 3128, 8000, 8001, 8002, 8003, 8080, 8888, 9090}


def _is_suspicious_localhost_proxy(proxy_server: str) -> bool:
    """True if any proxy entry points at this computer on an unusual port.

    ProxyServer is either "host:port" or "http=host:port;https=host:port".
    Ports are compared exactly (the old substring test made 1080 count as 80).
    """
    if not proxy_server:
        return False

    for entry in proxy_server.split(";"):
        entry = entry.strip()
        if "=" in entry:
            entry = entry.split("=", 1)[1]
        entry = re.sub(r"^[a-zA-Z]+://", "", entry).rstrip("/")
        host, _, port = entry.rpartition(":")
        if not host:
            host, port = entry, ""
        host = host.strip("[]").lower()
        is_local = host == "localhost"
        if not is_local:
            try:
                is_local = ipaddress.ip_address(host).is_loopback
            except ValueError:
                is_local = False
        if is_local and port.isdigit() and int(port) not in _COMMON_PROXY_PORTS:
            return True
    return False
