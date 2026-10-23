import sys
from pathlib import Path
from unittest.mock import patch, MagicMock
import socket
import subprocess

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.DARWIN,
        os_name="macOS",
        os_version="15.2",
        architecture="arm64",
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "network_diagnostics")


class TestNetworkDiagnosticsDiscovery:
    def test_module_discovered(self):
        mod = _get_module()
        assert mod.name == "network_diagnostics"
        assert mod.category == "integrity"
        assert mod.risk_level == RiskLevel.SAFE


class TestDNSResolution:
    def test_dns_resolution_works(self):
        mod = _get_module()
        with patch("socket.getaddrinfo") as mock_socket:
            mock_socket.return_value = [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "google.com", ("142.250.80.46", 80))
            ]
            result = mod.check(_make_profile())
        # Should not have a DNS resolution finding
        dns_findings = [f for f in result.findings if f.data.get("check_type") == "dns_resolution"]
        assert len(dns_findings) == 0

    def test_dns_resolution_fails(self):
        mod = _get_module()
        with patch("socket.getaddrinfo") as mock_socket:
            mock_socket.side_effect = socket.gaierror("Name or service not known")
            result = mod.check(_make_profile())
        dns_findings = [f for f in result.findings if f.data.get("check_type") == "dns_resolution"]
        assert len(dns_findings) == 1
        assert dns_findings[0].severity == Severity.CRITICAL
        assert "translate website names" in dns_findings[0].title

    def test_dns_resolution_oserror(self):
        mod = _get_module()
        with patch("socket.getaddrinfo") as mock_socket:
            mock_socket.side_effect = OSError("Network is unreachable")
            result = mod.check(_make_profile())
        dns_findings = [f for f in result.findings if f.data.get("check_type") == "dns_resolution"]
        assert len(dns_findings) == 1
        assert dns_findings[0].severity == Severity.CRITICAL


class TestDNSServers:
    def test_dns_servers_configured(self):
        mod = _get_module()
        dns_output = """
DNS configuration
resolver #0
  search domain[0] : local
  nameserver[0] : 192.168.1.1
  nameserver[1] : 8.8.8.8
"""
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                result_mock = MagicMock()
                result_mock.returncode = 0
                result_mock.stdout = dns_output
                mock_run.return_value = result_mock
                result = mod.check(_make_profile())
        dns_findings = [f for f in result.findings if f.data.get("check_type") == "dns_servers"]
        assert len(dns_findings) == 0

    def test_dns_servers_not_configured(self):
        mod = _get_module()
        dns_output = "DNS configuration\nNo nameservers configured\n"
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                result_mock = MagicMock()
                result_mock.returncode = 0
                result_mock.stdout = dns_output
                mock_run.return_value = result_mock
                result = mod.check(_make_profile())
        dns_findings = [f for f in result.findings if f.data.get("check_type") == "dns_servers"]
        assert len(dns_findings) == 1
        assert dns_findings[0].severity == Severity.WARNING
        assert "address book" in dns_findings[0].title

    def test_scutil_dns_fails(self):
        mod = _get_module()
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                result_mock = MagicMock()
                result_mock.returncode = 1
                result_mock.stdout = ""
                mock_run.return_value = result_mock
                result = mod.check(_make_profile())
        # Should not crash and should not add dns_servers findings
        dns_findings = [f for f in result.findings if f.data.get("check_type") == "dns_servers"]
        assert len(dns_findings) == 0

    def test_scutil_dns_timeout(self):
        mod = _get_module()
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                def side_effect(cmd, *args, **kwargs):
                    if cmd[0] == "scutil":
                        raise subprocess.TimeoutExpired(cmd, 5)
                    result_mock = MagicMock()
                    result_mock.returncode = 0
                    result_mock.stdout = ""
                    return result_mock

                mock_run.side_effect = side_effect
                # Should handle timeout gracefully
                result = mod.check(_make_profile())
        assert isinstance(result.findings, list)


class TestNetworkInterfaces:
    def test_all_interfaces_up(self):
        mod = _get_module()
        ifconfig_output = """lo0: flags=8049<UP,LOOPBACK,RUNNING,SIMPLEX> mtu 16384
	options=680003<RXCSUM,TXCSUM,LINKSTATE,RXCSUM_IPV6,TXCSUM_IPV6>
	inet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	options=400009b<RXCSUM,TXCSUM,VLAN_MTU,WOL,RXCSUM_IPV6,TXCSUM_IPV6>
	inet 192.168.1.100 netmask 0xffffff00 broadcast 192.168.1.255
"""
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                def side_effect(cmd, *args, **kwargs):
                    result_mock = MagicMock()
                    if cmd[0] == "ifconfig":
                        result_mock.returncode = 0
                        result_mock.stdout = ifconfig_output
                    else:
                        result_mock.returncode = 0
                        result_mock.stdout = ""
                    return result_mock

                mock_run.side_effect = side_effect
                result = mod.check(_make_profile())

        interface_findings = [f for f in result.findings if f.data.get("check_type") == "network_interfaces"]
        assert len(interface_findings) == 0

    def test_interface_down(self):
        mod = _get_module()
        ifconfig_output = """lo0: flags=8049<UP,LOOPBACK,RUNNING,SIMPLEX> mtu 16384
	options=680003<RXCSUM,TXCSUM,LINKSTATE,RXCSUM_IPV6,TXCSUM_IPV6>
	inet 127.0.0.1 netmask 0xff000000
en0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500
	options=400009b<RXCSUM,TXCSUM,VLAN_MTU,WOL,RXCSUM_IPV6,TXCSUM_IPV6>
"""
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                def side_effect(cmd, *args, **kwargs):
                    result_mock = MagicMock()
                    result_mock.returncode = 0
                    result_mock.stdout = ifconfig_output if cmd[0] == "ifconfig" else ""
                    return result_mock

                mock_run.side_effect = side_effect
                result = mod.check(_make_profile())

        interface_findings = [f for f in result.findings if f.data.get("check_type") == "network_interfaces"]
        assert len(interface_findings) == 1
        assert "en0" in interface_findings[0].title
        assert interface_findings[0].severity == Severity.WARNING

    def test_ifconfig_fails(self):
        mod = _get_module()
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                result_mock = MagicMock()
                result_mock.returncode = 1
                result_mock.stdout = ""
                mock_run.return_value = result_mock
                result = mod.check(_make_profile())

        interface_findings = [f for f in result.findings if f.data.get("check_type") == "network_interfaces"]
        assert len(interface_findings) == 0


# Real `route -n get default` on a Mac without a VPN (address redacted to a private example).
_ROUTE_GET = """   route to: default
destination: default
       mask: default
    gateway: 192.168.0.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
"""
# Real output with a VPN up: the default route is the tunnel and has no gateway line.
_ROUTE_GET_VPN = """   route to: default
destination: default
       mask: default
  interface: utun8
      flags: <UP,DONE,CLONING,STATIC,GLOBAL>
"""
_NETSTAT_VPN = """Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#28            UCSg                utun8
default            192.168.0.1        UGScIg                en0
"""


def _gw_run(route, netstat="", ping_ok=(), ping_calls=None):
    def f(cmd, *a, **k):
        r = MagicMock()
        r.returncode = 0
        r.stdout = ""
        if cmd[0] == "route":
            r.stdout = route
        elif cmd[0] == "netstat":
            r.stdout = netstat
        elif cmd[0] == "ping":
            if ping_calls is not None:
                ping_calls.append(cmd)
            r.returncode = 0 if cmd[-1] in ping_ok else 1
        return r
    return f


class TestGatewayReal:
    def test_pings_the_real_router_with_second_timeout(self):
        mod = _get_module()
        calls = []
        with patch("socket.getaddrinfo"), patch("subprocess.run", side_effect=_gw_run(_ROUTE_GET, ping_ok=("192.168.0.1",), ping_calls=calls)):
            result = mod.check(_make_profile())
        assert calls[0][-1] == "192.168.0.1"
        assert "-W" not in calls[0] and "-t" in calls[0]
        assert not any(f.data.get("check_type") == "gateway" for f in result.findings)

    def test_gateway_found_through_netstat_when_vpn_hides_it(self):
        mod = _get_module()
        calls = []
        with patch("socket.getaddrinfo"), patch("subprocess.run", side_effect=_gw_run(_ROUTE_GET_VPN, _NETSTAT_VPN, ping_ok=("192.168.0.1",), ping_calls=calls)):
            result = mod.check(_make_profile())
        assert calls[0][-1] == "192.168.0.1"
        assert not any("gateway" in f.data.get("check_type", "") for f in result.findings)

    def test_router_ignoring_ping_is_fine_if_internet_answers(self):
        mod = _get_module()
        with patch("socket.getaddrinfo"), patch("subprocess.run", side_effect=_gw_run(_ROUTE_GET, ping_ok=("1.1.1.1",))):
            result = mod.check(_make_profile())
        assert not any(f.data.get("check_type") == "gateway" for f in result.findings)

    def test_unknown_gateway_is_couldnt_check_not_clean_or_critical(self):
        mod = _get_module()
        with patch("socket.getaddrinfo"), patch("subprocess.run", side_effect=_gw_run("", "")):
            result = mod.check(_make_profile())
        f = next(f for f in result.findings if f.data.get("check_type") == "couldnt_check_gateway")
        assert f.severity == Severity.INFO


class TestGatewayReachability:
    def test_gateway_reachable(self):
        mod = _get_module()
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                def side_effect(cmd, *args, **kwargs):
                    result_mock = MagicMock()
                    if cmd[0] == "ping":
                        result_mock.returncode = 0  # Ping successful
                    elif cmd[0] == "route":
                        result_mock.returncode = 0
                        result_mock.stdout = _ROUTE_GET
                    else:
                        result_mock.returncode = 0
                        result_mock.stdout = ""
                    return result_mock

                mock_run.side_effect = side_effect
                result = mod.check(_make_profile())

        gateway_findings = [f for f in result.findings if f.data.get("check_type") == "gateway"]
        assert len(gateway_findings) == 0

    def test_gateway_unreachable(self):
        mod = _get_module()
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                def side_effect(cmd, *args, **kwargs):
                    r = MagicMock()
                    r.returncode = 1 if cmd[0] == "ping" else 0
                    r.stdout = _ROUTE_GET if cmd[0] == "route" else ""
                    return r
                mock_run.side_effect = side_effect
                result = mod.check(_make_profile())

        gateway_findings = [f for f in result.findings if f.data.get("check_type") == "gateway"]
        assert len(gateway_findings) == 1
        assert gateway_findings[0].severity == Severity.WARNING
        assert "reach your router" in gateway_findings[0].title

    def test_ping_timeout(self):
        mod = _get_module()
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                def side_effect(cmd, *args, **kwargs):
                    if cmd[0] == "ping":
                        raise subprocess.TimeoutExpired(cmd, 3)
                    result_mock = MagicMock()
                    result_mock.returncode = 0
                    result_mock.stdout = _ROUTE_GET if cmd[0] == "route" else ""
                    return result_mock

                mock_run.side_effect = side_effect
                result = mod.check(_make_profile())

        gateway_findings = [f for f in result.findings if f.data.get("check_type") == "gateway"]
        assert len(gateway_findings) == 0  # Should handle gracefully


class TestFix:
    def test_fix_dns_resolution_failure(self):
        mod = _get_module()
        with patch("socket.getaddrinfo") as mock_socket:
            mock_socket.side_effect = socket.gaierror("Name or service not known")
            with patch("subprocess.run") as mock_run:
                def side_effect(cmd, *args, **kwargs):
                    result_mock = MagicMock()
                    result_mock.returncode = 0
                    result_mock.stdout = ""
                    return result_mock

                mock_run.side_effect = side_effect
                check = mod.check(_make_profile())

        fix = mod.fix(check, Mode.MANUAL)
        assert fix.all_succeeded
        # Check that we have at least one action for DNS resolution failure
        dns_actions = [a for a in fix.actions if "DNS resolution failed" in a.title]
        assert len(dns_actions) == 1
        assert fix.actions[0].risk_level == RiskLevel.SAFE

    def test_fix_no_dns_servers(self):
        mod = _get_module()
        dns_output = "DNS configuration\nNo nameservers configured\n"
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                result_mock = MagicMock()
                result_mock.returncode = 0
                result_mock.stdout = dns_output
                mock_run.return_value = result_mock
                check = mod.check(_make_profile())

        fix = mod.fix(check, Mode.MANUAL)
        assert fix.all_succeeded
        dns_actions = [a for a in fix.actions if "DNS servers unresponsive" in a.title]
        assert len(dns_actions) == 1
        assert fix.actions[0].risk_level == RiskLevel.SAFE

    def test_fix_gateway_unreachable(self):
        mod = _get_module()
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run", side_effect=_gw_run(_ROUTE_GET)):
                check = mod.check(_make_profile())

        fix = mod.fix(check, Mode.MANUAL)
        assert fix.all_succeeded
        assert len(fix.actions) >= 1
        gateway_actions = [a for a in fix.actions if "gateway" in a.title.lower()]
        assert len(gateway_actions) == 1
        assert fix.actions[0].risk_level == RiskLevel.SAFE

    def test_fix_interface_down(self):
        mod = _get_module()
        ifconfig_output = """en0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500
	options=400009b<RXCSUM,TXCSUM,VLAN_MTU,WOL,RXCSUM_IPV6,TXCSUM_IPV6>
"""
        with patch("socket.getaddrinfo"):
            with patch("subprocess.run") as mock_run:
                result_mock = MagicMock()
                result_mock.returncode = 0
                result_mock.stdout = ifconfig_output
                mock_run.return_value = result_mock
                check = mod.check(_make_profile())

        fix = mod.fix(check, Mode.MANUAL)
        assert fix.all_succeeded
        interface_actions = [a for a in fix.actions if "en0" in a.title]
        assert len(interface_actions) == 1


class TestMultipleIssues:
    def test_multiple_issues_found(self):
        mod = _get_module()
        ifconfig_output = """en0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500
	options=400009b<RXCSUM,TXCSUM,VLAN_MTU,WOL,RXCSUM_IPV6,TXCSUM_IPV6>
"""
        dns_output = "DNS configuration\nNo nameservers configured\n"

        with patch("socket.getaddrinfo") as mock_socket:
            mock_socket.side_effect = socket.gaierror("Name or service not known")
            with patch("subprocess.run") as mock_run:
                def side_effect(cmd, *args, **kwargs):
                    result_mock = MagicMock()
                    if cmd[0] == "ping":
                        result_mock.returncode = 1
                    else:
                        result_mock.returncode = 0
                        result_mock.stdout = ifconfig_output if cmd[0] == "ifconfig" else dns_output
                    return result_mock

                mock_run.side_effect = side_effect
                result = mod.check(_make_profile())

        assert result.has_issues
        assert len(result.findings) >= 3  # DNS resolution, DNS servers, interface, and gateway


if __name__ == "__main__":
    import pytest

    pytest.main([__file__, "-v"])


# --- Regression: real ifconfig on macOS 26.3.1 (addresses redacted) -------------
# gif0 and stf0 are tunnel pseudo-interfaces that are always down; they were
# reported as "Your gif0 connection is off" (warning).

_IFCONFIG_MACOS26 = """lo0: flags=8049<UP,LOOPBACK,RUNNING,SIMPLEX,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280
stf0: flags=0<> mtu 1280
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255
en7: flags=8863<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500
"""


def test_macos26_tunnel_pseudo_interfaces_are_not_reported():
    mod = _get_module()
    with patch("socket.getaddrinfo"):
        with patch("subprocess.run") as mock_run:
            def side_effect(cmd, *args, **kwargs):
                result_mock = MagicMock()
                result_mock.returncode = 0
                result_mock.stdout = _IFCONFIG_MACOS26 if cmd[0] == "ifconfig" else ""
                return result_mock

            mock_run.side_effect = side_effect
            result = mod.check(_make_profile())
    down = [f.data["interface"] for f in result.findings
            if f.data.get("check_type") == "network_interfaces"]
    assert down == ["en7"]
