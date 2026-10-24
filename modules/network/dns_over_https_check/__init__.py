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
    name = "dns_over_https_check"
    category = "network"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"
    emits_codes = [
        "network.dns_over_https_check.dns_configuration",
        "network.dns_over_https_check.unencrypted_dns",
        "network.dns_over_https_check.encrypted_dns_provider",
        "network.dns_over_https_check.no_dns_found",
        "network.dns_over_https_check.encrypted_dns_profile",
        "network.dns_over_https_check.local_dns_resolver",
        "network.dns_over_https_check.doh_tls_configured",
        "network.dns_over_https_check.no_encryption_configured",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get DNS configuration from system
        dns_servers = self._get_dns_servers()
        profile_status = self._check_encrypted_dns_profiles()
        local_resolver = self._check_local_resolver()
        doh_status = self._check_doh_configuration()
        via_vpn = self._dns_goes_through_tunnel()

        # Analyze DNS servers
        if dns_servers:
            encryption_info = self._analyze_dns_encryption(dns_servers)
            # Only real encrypted-DNS setup counts: a DNS settings profile, a DoH/DoT
            # setting, or a local encrypting resolver that the Mac actually points at.
            loopback = any(sv in ("127.0.0.1", "::1") for sv in dns_servers)
            if (
                profile_status["has_profile"]
                or doh_status["configured"]
                or (local_resolver["running"] and loopback)
            ):
                encryption_info = dict(
                    encryption_info,
                    status="Encrypted DNS is set up",
                    is_encrypted=True,
                    source="Profile, resolver or system setting",
                )

            if via_vpn and not encryption_info["is_encrypted"]:
                encryption_info = dict(
                    encryption_info,
                    status="Lookups go through your VPN",
                    is_known_provider=False,
                    provider_name=None,
                    source="Main DNS server is reached through the VPN",
                )

            # Add finding about DNS servers and encryption status
            findings.append(
                Finding(
                    title="Your DNS server settings",
                    description=(
                        f"System DNS servers: {', '.join(dns_servers)}\n"
                        f"Encryption status: {encryption_info['status']}\n"
                        f"Configuration source: {encryption_info['source']}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.dns_over_https_check.dns_configuration",
                    data={
                        "check": "dns_configuration",
                        "servers": dns_servers,
                        "encryption_status": encryption_info["status"],
                        "is_encrypted": encryption_info["is_encrypted"],
                        "provider": encryption_info.get("provider_name"),
                        "via_vpn": bool(via_vpn),
                        "source": encryption_info["source"],
                    },
                )
            )

            # Warn if using ISP DNS (unencrypted)
            if not encryption_info["is_encrypted"] and via_vpn:
                findings.append(
                    Finding(
                        title="Your web address lookups go through your VPN",
                        description=(
                            "Your Mac's main DNS server is reached through your VPN, so "
                            "the VPN carries your web address lookups. The Wi-Fi or "
                            "network you are on can't read them; the VPN service can. "
                            "This is not a problem."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="network.dns_over_https_check.unencrypted_dns",
                        data={
                            "check": "unencrypted_dns",
                            "servers": dns_servers,
                            "via_vpn": True,
                        },
                    )
                )
            elif not encryption_info["is_encrypted"]:
                findings.append(
                    Finding(
                        title="Your internet requests are not encrypted",
                        description=(
                            "Your computer is sending web address lookups in plain text, "
                            "which is how macOS works unless you set up encrypted DNS. "
                            "Your internet provider, or anyone else on your local network, "
                            "can see which websites you look up. This is a privacy "
                            "limit, not a sign of a problem.\n\n"
                            "What to do: Only if you want more privacy, install a DNS "
                            "settings profile from a provider you trust (for example "
                            "Cloudflare, Quad9 or NextDNS) or use a VPN."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="network.dns_over_https_check.unencrypted_dns",
                        data={
                            "check": "unencrypted_dns",
                            "servers": dns_servers,
                        },
                    )
                )
            if encryption_info["is_known_provider"]:
                # Using a provider that offers encrypted DNS
                findings.append(
                    Finding(
                        title=f"Using {encryption_info['provider_name']} DNS servers",
                        description=(
                            f"Your Mac asks {encryption_info['provider_name']} to look up "
                            "websites. That provider offers encrypted DNS, but unless "
                            "a DNS settings profile or app is set up for it, your Mac "
                            "still sends these lookups unencrypted."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="network.dns_over_https_check.encrypted_dns_provider",
                        data={
                            "check": "encrypted_dns_provider",
                            "provider": encryption_info["provider_name"],
                            "servers": dns_servers,
                        },
                    )
                )
        else:
            findings.append(
                Finding(
                    title="Could not read your DNS settings",
                    description="Could not read system DNS settings.",
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.dns_over_https_check.no_dns_found",
                    data={"check": "no_dns_found"},
                )
            )

        # Check for encrypted DNS profiles
        if profile_status["has_profile"]:
            findings.append(
                Finding(
                    title="Encrypted DNS profile installed",
                    description=(
                        "An encrypted DNS configuration profile is installed. "
                        f"Profile details: {profile_status.get('profile_info') or 'details not shown'}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.dns_over_https_check.encrypted_dns_profile",
                    data={
                        "check": "encrypted_dns_profile",
                        "profile_info": profile_status.get("profile_info"),
                    },
                )
            )

        # Check for local DNS resolver
        if local_resolver["running"]:
            findings.append(
                Finding(
                    title="Local DNS resolver running",
                    description=(
                        f"Local DNS resolver '{local_resolver['process']}' is running. "
                        "This can provide encryption for DNS queries if properly configured."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.dns_over_https_check.local_dns_resolver",
                    data={
                        "check": "local_dns_resolver",
                        "process": local_resolver["process"],
                    },
                )
            )

        # Check for DNS-over-HTTPS/TLS configuration
        if doh_status["configured"]:
            findings.append(
                Finding(
                    title="Encrypted DNS settings found",
                    description=(
                        "System has DNS-over-HTTPS or DNS-over-TLS configuration. "
                        f"Details: {doh_status.get('details') or 'details not shown'}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.dns_over_https_check.doh_tls_configured",
                    data={
                        "check": "doh_tls_configured",
                        "details": doh_status.get("details"),
                    },
                )
            )

        # Warn if no encryption is configured at all
        if (
            dns_servers
            and not profile_status["has_profile"]
            and not local_resolver["running"]
            and not doh_status["configured"]
            and not via_vpn
        ):
            if not self._is_known_encrypted_provider(dns_servers):
                findings.append(
                    Finding(
                        title="Your web address lookups are not encrypted",
                        description=(
                            "We could not find any settings that encrypt the requests "
                            "your computer makes to find websites. It simply means your "
                            "internet provider can see which sites you visit. (Only "
                            "profiles installed for your own account could be listed; "
                            "ones installed for the whole Mac need administrator rights "
                            "to see.)\n\n"
                            "What to do: Nothing urgent. If you want more privacy, you "
                            "can set up encrypted DNS in System Settings > Network, or "
                            "use a browser that supports it."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="network.dns_over_https_check.no_encryption_configured",
                        data={"check": "no_encryption_configured"},
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Provide informational guidance on configuring encrypted DNS."""
        actions = []

        for finding in findings.findings:
            check_type = finding.data.get("check")

            if check_type == "unencrypted_dns":
                title = "Configure encrypted DNS"
                description = (
                    "To enable DNS-over-HTTPS on macOS:\n"
                    "1. Open System Settings > Network\n"
                    "2. Select your active network connection\n"
                    "3. Click 'Details...'\n"
                    "4. Go to 'DNS' tab\n"
                    "5. Click '+' to add DNS servers\n"
                    "6. Add Cloudflare (1.1.1.1, 1.0.0.1), Google (8.8.8.8, 8.8.4.4), or Quad9 (9.9.9.9, 149.112.112.112)\n"
                    "7. macOS will automatically use DoH for compatible providers\n"
                    "\n"
                    "Alternatively, install a configuration profile for encrypted DNS:\n"
                    "- Check your DNS provider's website for a macOS profile\n"
                    "- Import the profile in System Settings > General > Profiles\n"
                    "- Restart your computer for changes to take effect"
                )

            elif check_type == "encrypted_dns_provider":
                provider = finding.data.get("provider", "the provider")
                title = f"Verify {provider} DoH/DoT configuration"
                description = (
                    f"Your system is using {provider} DNS. To ensure DNS-over-HTTPS/TLS is active:\n"
                    "1. Verify in System Settings > Network > DNS settings\n"
                    "2. Check that the connection uses DoH/DoT (look for lock icon)\n"
                    "3. Some applications override system DNS - check app-specific settings\n"
                    "4. Test DNS encryption at: https://1.1.1.1/help or similar tools"
                )

            elif check_type == "no_encryption_configured":
                title = "Install encrypted DNS configuration"
                description = (
                    "To add encrypted DNS protection:\n"
                    "\n"
                    "Option 1: Change system DNS\n"
                    "1. Open System Settings > Network\n"
                    "2. Select your network and click 'Details...'\n"
                    "3. Go to 'DNS' tab\n"
                    "4. Add Cloudflare (1.1.1.1), Google (8.8.8.8), or Quad9 (9.9.9.9)\n"
                    "\n"
                    "Option 2: Install a DNS profile\n"
                    "1. Visit providers like Cloudflare, NextDNS, or AdGuard\n"
                    "2. Download their macOS configuration profile\n"
                    "3. Double-click to install\n"
                    "4. Approve in System Settings > General > Profiles\n"
                    "\n"
                    "Option 3: Install a local DNS resolver\n"
                    "1. Install dnscrypt-proxy or stubby via Homebrew\n"
                    "2. Configure for your preferred encrypted DNS provider\n"
                    "3. Set system DNS to 127.0.0.1 to route through the resolver"
                )

            elif check_type in (
                "encrypted_dns_profile",
                "local_dns_resolver",
                "doh_tls_configured",
                "dns_configuration",
            ):
                # No action needed for these informational findings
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

    def _get_dns_servers(self) -> list[str]:
        """Get DNS servers from system configuration via scutil --dns."""
        try:
            result = subprocess.run(
                ["scutil", "--dns"],
                capture_output=True,
                text=True,
                timeout=5,
            )

            if result.returncode != 0:
                return []

            servers = []
            for line in result.stdout.split("\n"):
                if "nameserver[" in line:
                    # Extract IP address: look for pattern "nameserver[n]: x.x.x.x"
                    match = re.search(r":\s*([\d.]+|[a-f0-9:]+)", line)
                    if match:
                        server = match.group(1)
                        if server not in servers:
                            servers.append(server)

            return servers
        except (subprocess.SubprocessError, Exception):
            return []

    def _dns_goes_through_tunnel(self) -> bool:
        """True if the Mac's main (unscoped, no-domain) DNS resolver is on a VPN tunnel."""
        try:
            result = subprocess.run(
                ["scutil", "--dns"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
        except Exception:
            return False
        if result.returncode != 0:
            return False
        general = result.stdout.split("DNS configuration (for scoped queries)")[0]
        for block in re.split(r"\n\s*resolver #\d+\s*\n", "\n" + general)[1:]:
            if re.search(r"^\s*domain\s*:", block, re.M):
                continue
            if not re.search(r"nameserver\[\d+\]", block):
                continue
            iface = re.search(r"if_index\s*:\s*\d+\s*\((\S+)\)", block)
            return bool(iface and iface.group(1).startswith(("utun", "ppp", "ipsec", "tun", "tap", "wg")))
        return False

    def _analyze_dns_encryption(self, servers: list[str]) -> dict:
        """Analyze if DNS servers support encryption."""
        if not servers:
            return {
                "status": "No DNS servers found",
                "is_encrypted": False,
                "is_known_provider": False,
                "provider_name": None,
                "source": "not found",
            }

        # Known encrypted DNS providers
        encrypted_providers = {
            "Cloudflare": ["1.1.1.1", "1.0.0.1"],
            "Google": ["8.8.8.8", "8.8.4.4"],
            "Quad9": ["9.9.9.9", "149.112.112.112"],
            "NextDNS": [],  # Multiple IPs, checked by domain/config
            "OpenDNS": ["208.67.222.222", "208.67.220.220"],
            "AdGuard": ["94.140.14.14", "94.140.15.15"],
        }

        # Check if any server is a known encrypted provider
        provider_found = None
        for provider, provider_ips in encrypted_providers.items():
            if any(server in provider_ips for server in servers):
                provider_found = provider
                break

        # Check for ISP DNS (common patterns)
        isp_patterns = ["127.0.0.1", "192.168.", "10.", "172.16."]
        is_isp_dns = any(
            server.startswith(pattern) for server in servers for pattern in isp_patterns
        )

        if provider_found:
            return {
                "status": f"Standard (unencrypted) lookups to {provider_found}, which offers encrypted DNS",
                "is_encrypted": False,
                "is_known_provider": True,
                "provider_name": provider_found,
                "source": "System DNS configuration",
            }
        elif is_isp_dns:
            return {
                "status": "Router or local DNS (not encrypted)",
                "is_encrypted": False,
                "is_known_provider": False,
                "provider_name": None,
                "source": "System DNS configuration",
            }
        else:
            return {
                "status": "Standard (unencrypted) lookups",
                "is_encrypted": False,
                "is_known_provider": False,
                "provider_name": None,
                "source": "System DNS configuration",
            }

    def _check_encrypted_dns_profiles(self) -> dict:
        """Check if encrypted DNS profiles are installed."""
        try:
            result = subprocess.run(
                ["profiles", "list"],
                capture_output=True,
                text=True,
                timeout=5,
            )

            if result.returncode != 0:
                return {"has_profile": False, "profile_info": None}

            # Look for DNSSettings in profile output
            output_lower = result.stdout.lower()
            if "dnssettings" in output_lower:
                # Try to extract more info
                profile_info = None
                for line in result.stdout.split("\n"):
                    if "dnssettings" in line.lower():
                        profile_info = line.strip()
                        break

                return {"has_profile": True, "profile_info": profile_info}

            return {"has_profile": False, "profile_info": None}
        except (subprocess.SubprocessError, Exception):
            return {"has_profile": False, "profile_info": None}

    def _check_local_resolver(self) -> dict:
        """Check if local DNS resolver (dnscrypt-proxy or stubby) is running."""
        try:
            result = subprocess.run(
                ["ps", "aux"],
                capture_output=True,
                text=True,
                timeout=5,
            )

            if result.returncode != 0:
                return {"running": False, "process": None}

            # Check for common local DNS resolvers
            resolvers = ["dnscrypt-proxy", "stubby"]

            for line in result.stdout.split("\n"):
                for resolver in resolvers:
                    if resolver in line and not line.strip().startswith("#"):
                        return {"running": True, "process": resolver}

            return {"running": False, "process": None}
        except (subprocess.SubprocessError, Exception):
            return {"running": False, "process": None}

    def _check_doh_configuration(self) -> dict:
        """Check if DNS-over-HTTPS or DNS-over-TLS is configured."""
        try:
            # Check /etc/resolv.conf for DoH/DoT nameservers
            with open("/etc/resolv.conf", "r") as f:
                content = f.read()

                # Look for DoH/DoT indicators
                if "https://" in content or "tls://" in content:
                    return {
                        "configured": True,
                        "details": "DoH/DoT found in resolver configuration",
                    }

        except (FileNotFoundError, OSError, Exception):
            pass

        # Check for profiles with DoH/DoT configuration
        try:
            result = subprocess.run(
                ["profiles", "list"],
                capture_output=True,
                text=True,
                timeout=5,
            )

            if result.returncode == 0:
                output_lower = result.stdout.lower()
                if "dnssettings" in output_lower and ("https" in output_lower or "tls" in output_lower):
                    return {
                        "configured": True,
                        "details": "DoH/DoT profile detected",
                    }
        except (subprocess.SubprocessError, Exception):
            pass

        return {"configured": False, "details": None}

    def _is_known_encrypted_provider(self, servers: list[str]) -> bool:
        """Check if any server is from a known encrypted DNS provider."""
        encrypted_providers = {
            "Cloudflare": ["1.1.1.1", "1.0.0.1"],
            "Google": ["8.8.8.8", "8.8.4.4"],
            "Quad9": ["9.9.9.9", "149.112.112.112"],
            "OpenDNS": ["208.67.222.222", "208.67.220.220"],
            "AdGuard": ["94.140.14.14", "94.140.15.15"],
        }

        for provider_ips in encrypted_providers.values():
            if any(server in provider_ips for server in servers):
                return True

        return False
