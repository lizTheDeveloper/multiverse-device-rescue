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
    name = "win_network_diag"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.win_network_diag.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check DNS resolution
        dns_finding = self._check_dns_resolution()
        if dns_finding:
            findings.append(dns_finding)

        # Check IP configuration
        ip_findings = self._check_ip_configuration()
        findings.extend(ip_findings)

        # Check network connectivity
        connectivity_finding = self._check_network_connectivity()
        if connectivity_finding:
            findings.append(connectivity_finding)

        # Check proxy settings
        proxy_findings = self._check_proxy_settings()
        findings.extend(proxy_findings)

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check_type = finding.data.get("check_type")
            if check_type == "dns_resolution":
                actions.append(
                    Action(
                        title="DNS resolution failed",
                        description=(
                            "The system cannot resolve DNS names. "
                            "This may indicate a network connectivity issue, DNS server misconfiguration, "
                            "or a firewall blocking DNS traffic. "
                            "Try: (1) check your internet connection, "
                            "(2) restart your router, "
                            "(3) manually set DNS servers (e.g., 8.8.8.8, 1.1.1.1) in Network Settings"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check_type == "ip_configuration":
                reason = finding.data.get("reason", "Unknown")
                actions.append(
                    Action(
                        title=f"IP configuration issue: {reason}",
                        description=(
                            f"{reason}. "
                            f"Try: (1) run 'ipconfig /renew' in Command Prompt as Administrator, "
                            f"(2) disable and re-enable the network adapter, "
                            f"(3) restart your computer, "
                            f"(4) check Device Manager for network adapter drivers."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check_type == "network_connectivity":
                actions.append(
                    Action(
                        title="Network connectivity check failed",
                        description=(
                            "The system cannot reach external networks. "
                            "This indicates a network connectivity issue. "
                            "Try: (1) check your internet connection, "
                            "(2) verify the network adapter is connected, "
                            "(3) restart your router and modem, "
                            "(4) check Windows Firewall settings."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check_type == "proxy_settings":
                actions.append(
                    Action(
                        title="Proxy settings detected",
                        description=(
                            "A proxy is configured on this system. "
                            "If you don't need a proxy, consider disabling it. "
                            "Go to Settings > Network & Internet > Proxy to review or change settings."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
        return FixResult(module_name=self.name, actions=actions)

    def _check_dns_resolution(self) -> Optional[Finding]:
        """Check if DNS resolution works for a known domain."""
        try:
            # nslookup exits 0 even when the lookup fails, so it cannot be used to
            # tell success from failure. Ask Windows' resolver directly instead.
            result = subprocess.run(
                [
                    "powershell", "-NoProfile", "-NonInteractive", "-Command",
                    "try { [void][System.Net.Dns]::GetHostAddresses('www.microsoft.com'); exit 0 } "
                    "catch { exit 1 }",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                return None  # DNS works
            else:
                return Finding(
                    title="Your computer can't look up website addresses",
                    description=(
                        "We tried to translate a website name (www.microsoft.com) into a computer "
                        "address, but it failed. This usually means your internet connection "
                        "is having trouble. It prevents "
                        "you from opening websites by name.\n\n"
                        "What to do: Restart your router and computer. If that doesn't "
                        "work, check your internet connection in Settings > Network & "
                        "Internet."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check_type": "dns_resolution"},
                )
        except (subprocess.TimeoutExpired, OSError):
            return Finding(
                title="We couldn't check your internet name lookup",
                description=(
                    "The tool needed to check your internet connection wasn't available, "
                    "so we couldn't finish this test. This is not the same as saying everything "
                    "is fine; it just means we couldn't verify this specific part.\n\n"
                    "What to do: Nothing specific right now. If you are having internet "
                    "issues, try restarting your router."
                ),
                severity=Severity.INFO,
                category=self.category,
                code="integrity.win_network_diag.couldnt_check",
                data={"check_type": "dns_resolution_unchecked"},
            )

    def _check_ip_configuration(self) -> list[Finding]:
        """Check IP configuration via ipconfig /all."""
        findings = []
        try:
            result = subprocess.run(
                ["ipconfig", "/all"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return [self._ip_unchecked()]

            output = result.stdout
            # The labels are English. On another language they never match, which
            # would wrongly read as "no address / no DNS".
            if "Windows IP Configuration" not in output:
                return [self._ip_unchecked()]
            # Parse IP configuration from ipconfig output
            has_ipv4 = False
            has_dns_servers = False
            dns_servers = []

            for line in output.split("\n"):
                # Check for IPv4 address
                if "IPv4 Address" in line:
                    has_ipv4 = True
                # Check for DNS servers
                if "DNS Servers" in line or "nameserver" in line.lower():
                    has_dns_servers = True
                    # Extract DNS server IPs
                    parts = line.split(":")
                    if len(parts) > 1:
                        ip = parts[1].strip()
                        if ip and ip not in dns_servers:
                            dns_servers.append(ip)

            # Flag if no IPv4 address is configured
            if not has_ipv4:
                findings.append(
                    Finding(
                        title="Your computer has no internet address",
                        description=(
                            "Your computer doesn't have an IP address, which is like a "
                            "home address for computers. Without it, you can't connect "
                            "to the internet.\n\n"
                            "What to do: Restart your computer and router. If it persists, "
                            "check your network adapter settings in Settings > Network "
                            "& Internet."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check_type": "ip_configuration",
                            "reason": "No IPv4 address found",
                        },
                    )
                )

            # Flag if no DNS servers are configured
            if not has_dns_servers:
                findings.append(
                    Finding(
                        title="Your computer has no address book for websites",
                        description=(
                            "Your computer doesn't have DNS servers configured. DNS servers "
                            "are like the phone book for the internet. Without them, you "
                            "can't turn website names into addresses.\n\n"
                            "What to do: Restart your router. If that doesn't work, check "
                            "your network settings in Settings > Network & Internet."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check_type": "ip_configuration",
                            "reason": "No DNS servers found",
                        },
                    )
                )

        except (subprocess.TimeoutExpired, OSError):
            return [self._ip_unchecked()]

        return findings

    def _ip_unchecked(self) -> Finding:
        return Finding(
            title="We couldn't check your network address settings",
            description=(
                "The network address settings could not be read (or are shown in a "
                "language this check does not read), so they were not checked. That "
                "is not the same as them being fine."
            ),
            severity=Severity.INFO,
            category=self.category,
            code="integrity.win_network_diag.couldnt_check",
            data={"check_type": "ip_configuration_unchecked"},
        )

    def _check_network_connectivity(self) -> Optional[Finding]:
        """Check network connectivity via ping to 8.8.8.8."""
        try:
            result = subprocess.run(
                ["ping", "-n", "1", "8.8.8.8"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            # ping can exit 0 on "Destination host unreachable"; a real reply has TTL=
            if result.returncode == 0 and "TTL=" in result.stdout.upper():
                return None  # Network is reachable
            else:
                return Finding(
                    title="Your computer can't reach the internet",
                    description=(
                        "We tried to send a signal to a known internet server, but it "
                        "didn't come back. This usually means your Wi-Fi or cable connection "
                        "is down or unstable.\n\n"
                        "What to do: Check if your Wi-Fi is connected. If not, restart "
                        "your router and computer."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check_type": "network_connectivity"},
                )
        except (subprocess.TimeoutExpired, OSError):
            return Finding(
                title="We couldn't check your internet connection",
                description=(
                    "The tool needed to test your internet connection wasn't available, "
                    "so we couldn't finish this test. This is not the same as saying everything "
                    "is fine; it just means we couldn't verify this specific part.\n\n"
                    "What to do: Nothing specific right now. If you are having internet "
                    "issues, try restarting your router."
                ),
                severity=Severity.INFO,
                category=self.category,
                code="integrity.win_network_diag.couldnt_check",
                data={"check_type": "network_connectivity_unchecked"},
            )

    def _check_proxy_settings(self) -> list[Finding]:
        """Check for proxy settings via netsh winhttp show proxy."""
        findings = []
        try:
            result = subprocess.run(
                ["netsh", "winhttp", "show", "proxy"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                output = result.stdout
                # Check if a proxy is configured (look for proxy server setting)
                if "Direct access" not in output and (":" in output and "//" not in output):
                    # Likely has a proxy configured
                    findings.append(
                        Finding(
                            title="Your proxy settings",
                            description=(
                                "A proxy is configured on this system via WinHTTP settings. "
                                "This may affect network connectivity if not properly configured."
                            ),
                            severity=Severity.INFO,
                            category=self.category,
                            data={"check_type": "proxy_settings"},
                        )
                    )
        except (subprocess.TimeoutExpired, OSError):
            pass

        return findings
