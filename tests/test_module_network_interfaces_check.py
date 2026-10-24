import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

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
    return next(m for m in modules if m.name == "network_interfaces_check")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


def _fake_run_healthy_network():
    """Normal healthy network configuration with Ethernet and Wi-Fi"""

    def fake_run(cmd, **kwargs):
        if "-listallnetworkservices" in cmd:
            return _make_subprocess_result("Ethernet\nWi-Fi\n")
        elif "-listnetworkserviceorder" in cmd:
            return _make_subprocess_result(
                "(1) Ethernet (en0)\n(2) Wi-Fi (en1)\n"
            )
        elif "-getinfo" in cmd and "Ethernet" in cmd:
            return _make_subprocess_result(
                "IP Address: 192.168.1.100\n"
                "Subnet Mask: 255.255.255.0\n"
                "Router: 192.168.1.1\n"
                "IPv6 Address: fe80::1\n"
                "DHCP Configuration: Enabled\n"
                "Interface Name: en0\n"
            )
        elif "-getinfo" in cmd and "Wi-Fi" in cmd:
            return _make_subprocess_result(
                "IP Address: 192.168.1.101\n"
                "Router: 192.168.1.1\n"
                "DHCP Configuration: Enabled\n"
                "Interface Name: en1\n"
            )
        elif "-getdnsservers" in cmd:
            return _make_subprocess_result("8.8.8.8\n8.8.4.4\n")
        elif "-getipv6" in cmd:
            return _make_subprocess_result("Automatic\n")
        return _make_subprocess_result("")

    return fake_run


def _fake_run_self_assigned_ip():
    """Network with self-assigned IP (DHCP failure)"""

    def fake_run(cmd, **kwargs):
        if "-listallnetworkservices" in cmd:
            return _make_subprocess_result("Wi-Fi\n")
        elif "-listnetworkserviceorder" in cmd:
            return _make_subprocess_result("(1) Wi-Fi (en0)\n")
        elif "-getinfo" in cmd:
            return _make_subprocess_result(
                "IP Address: 169.254.1.1\n"
                "Subnet Mask: 255.255.0.0\n"
                "DHCP Configuration: Enabled\n"
                "Interface Name: en0\n"
            )
        elif "-getdnsservers" in cmd:
            return _make_subprocess_result("8.8.8.8\n")
        elif "-getipv6" in cmd:
            return _make_subprocess_result("Automatic\n")
        return _make_subprocess_result("")

    return fake_run


def _fake_run_problematic_dns():
    """Network with problematic DNS configuration"""

    def fake_run(cmd, **kwargs):
        if "-listallnetworkservices" in cmd:
            return _make_subprocess_result("Ethernet\n")
        elif "-listnetworkserviceorder" in cmd:
            return _make_subprocess_result("(1) Ethernet (en0)\n")
        elif "-getinfo" in cmd:
            return _make_subprocess_result(
                "IP Address: 192.168.1.100\n"
                "Router: 192.168.1.1\n"
                "DHCP Configuration: Enabled\n"
                "Interface Name: en0\n"
            )
        elif "-getdnsservers" in cmd:
            return _make_subprocess_result("127.0.0.1\n")
        elif "-getipv6" in cmd:
            return _make_subprocess_result("Automatic\n")
        return _make_subprocess_result("")

    return fake_run


def _fake_run_vpn_interface():
    """Network with VPN interface"""

    def fake_run(cmd, **kwargs):
        if "-listallnetworkservices" in cmd:
            return _make_subprocess_result("Wi-Fi\nVPN (OpenVPN)\n")
        elif "-listnetworkserviceorder" in cmd:
            return _make_subprocess_result("(1) Wi-Fi (en0)\n(2) VPN (utun0)\n")
        elif "-getinfo" in cmd and "Wi-Fi" in cmd:
            return _make_subprocess_result(
                "IP Address: 192.168.1.100\n"
                "Router: 192.168.1.1\n"
                "DHCP Configuration: Enabled\n"
                "Interface Name: en0\n"
            )
        elif "-getinfo" in cmd and "VPN" in cmd:
            return _make_subprocess_result(
                "IP Address: 10.8.0.2\n"
                "Router: 10.8.0.1\n"
                "Interface Name: utun0\n"
            )
        elif "-getdnsservers" in cmd:
            return _make_subprocess_result("8.8.8.8\n")
        elif "-getipv6" in cmd:
            return _make_subprocess_result("Off\n")
        return _make_subprocess_result("")

    return fake_run


def _fake_run_ipv6_disabled():
    """Network with IPv6 disabled"""

    def fake_run(cmd, **kwargs):
        if "-listallnetworkservices" in cmd:
            return _make_subprocess_result("Ethernet\n")
        elif "-listnetworkserviceorder" in cmd:
            return _make_subprocess_result("(1) Ethernet (en0)\n")
        elif "-getinfo" in cmd:
            return _make_subprocess_result(
                "IP Address: 192.168.1.100\n"
                "Router: 192.168.1.1\n"
                "DHCP Configuration: Enabled\n"
                "Interface Name: en0\n"
            )
        elif "-getdnsservers" in cmd:
            return _make_subprocess_result("8.8.8.8\n")
        elif "-getipv6" in cmd:
            return _make_subprocess_result("Off\n")
        return _make_subprocess_result("")

    return fake_run


def _fake_run_service_retrieval_error():
    """Service retrieval fails"""

    def fake_run(cmd, **kwargs):
        return _make_subprocess_result("", "Error", 1)

    return fake_run


def test_network_interfaces_check_discovered():
    mod = _get_module()
    assert mod.name == "network_interfaces_check"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_network_interfaces_check_healthy():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy_network()):
        result = mod.check(_make_profile())
    # Should have at least interface summary
    assert any(f.data.get("check") == "interface_summary" for f in result.findings)
    assert any(f.severity == Severity.INFO for f in result.findings)


def test_network_interfaces_check_self_assigned_ip():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_self_assigned_ip()):
        result = mod.check(_make_profile())
    assert result.has_issues
    f = next(f for f in result.findings if f.data.get("check") == "self_assigned_ip")
    assert f.severity == Severity.WARNING  # a placeholder address is not present danger


def test_network_interfaces_check_problematic_dns():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_problematic_dns()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "problematic_dns" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_network_interfaces_check_vpn_interface():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_vpn_interface()):
        result = mod.check(_make_profile())
    assert result.has_issues
    f = next(f for f in result.findings if f.data.get("check") == "vpn_interface")
    assert f.severity == Severity.INFO  # a person's own VPN is not a warning


def test_network_interfaces_check_ipv6_disabled():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_ipv6_disabled()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "ipv6_disabled" for f in result.findings)
    assert any(f.severity == Severity.INFO for f in result.findings)


def test_network_interfaces_check_service_retrieval_error():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_service_retrieval_error()):
        result = mod.check(_make_profile())
    assert result.supported is False
    assert result.unsupported_reason


def test_network_interfaces_check_fix_is_informational():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_self_assigned_ip()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have at least one action
    assert len(fix.actions) > 0


# --- Real `networksetup` output captured on macOS 26 (Apple silicon), redacted ---
_REAL_LISTALL = """An asterisk (*) denotes that a network service is disabled.
Thunderbolt Bridge
Wi-Fi
Speedify
"""
_REAL_ORDER = """An asterisk (*) denotes that a network service is disabled.
(1) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)

(2) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(3) Speedify
(Hardware Port: Speedify, Device: )
"""
_REAL_WIFI_INFO = """DHCP Configuration
IP address: 192.168.0.114
Subnet mask: 255.255.255.0
Router: 192.168.0.1
Client ID:
IPv6: Automatic
IPv6 IP address: none
IPv6 Router: none
Wi-Fi ID: 00:00:00:00:00:00
"""
_REAL_DOWN_INFO = """DHCP Configuration
Client ID:
IPv6: Automatic
IPv6 IP address: none
IPv6 Router: none
"""


def _fake_real_run():
    def fake_run(cmd, **kwargs):
        svc = cmd[-1]
        if "-listallnetworkservices" in cmd:
            return _make_subprocess_result(_REAL_LISTALL)
        if "-listnetworkserviceorder" in cmd:
            return _make_subprocess_result(_REAL_ORDER)
        if "-getinfo" in cmd:
            return _make_subprocess_result(_REAL_WIFI_INFO if svc == "Wi-Fi" else _REAL_DOWN_INFO)
        if "-getdnsservers" in cmd:
            if svc == "Wi-Fi":
                return _make_subprocess_result("9.9.9.9\n45.90.28.163\n")
            return _make_subprocess_result(f"There aren't any DNS Servers set on {svc}.\n")
        if "-getMTU" in cmd:
            if svc == "Wi-Fi":
                return _make_subprocess_result("Active MTU: 1500 (Current Setting: 1500)\n")
            return _make_subprocess_result("Active MTU: 0 (Current Setting: 0)\n")
        if "-getipv6" in cmd:
            return _make_subprocess_result("Automatic\n")
        return _make_subprocess_result("")
    return fake_run


def test_real_output_wifi_shows_ip_gateway_and_header_is_not_a_service():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_real_run()):
        result = mod.check(_make_profile())
    summary = next(f for f in result.findings if f.data.get("check") == "interface_summary")
    ifaces = {i["service"]: i for i in summary.data["interfaces"]}
    assert not any("asterisk" in k.lower() for k in ifaces)
    wifi = ifaces["Wi-Fi"]
    assert wifi["ipv4"] == "192.168.0.114"
    assert wifi["gateway"] == "192.168.0.1"
    assert wifi["dhcp"] is True
    assert wifi["interface"] == "en0"
    assert wifi["dns"] == ["9.9.9.9", "45.90.28.163"]
    assert ifaces["Thunderbolt Bridge"]["dns"] == []
    assert ifaces["Thunderbolt Bridge"]["ipv4"] is None
    assert "None" not in summary.description


def test_real_output_self_assigned_ip_is_detected_when_present():
    mod = _get_module()
    info = _REAL_WIFI_INFO.replace("192.168.0.114", "169.254.12.5")
    base = _fake_real_run()
    def fake_run(cmd, **kw):
        if "-getinfo" in cmd and cmd[-1] == "Wi-Fi":
            return _make_subprocess_result(info)
        return base(cmd, **kw)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert any(f.data.get("check") == "self_assigned_ip" for f in result.findings)


def test_real_output_no_false_findings_for_unconnected_services():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_real_run()):
        result = mod.check(_make_profile())
    checks = {f.data.get("check") for f in result.findings}
    assert checks == {"interface_summary"}


def test_service_type_is_worked_out_after_the_device_is_known_and_never_unknown():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_real_run()):
        result = mod.check(_make_profile())
    summary = next(f for f in result.findings if f.data.get("check") == "interface_summary")
    types = {i["service"]: i["type"] for i in summary.data["interfaces"]}
    assert types["Wi-Fi"] == "Wi-Fi"
    assert types["Thunderbolt Bridge"] == "Bridge"
    assert types["Speedify"] is None  # no device, no name hint: omitted rather than guessed
    assert "unknown" not in summary.description.lower()
    assert "Speedify:" in summary.description  # no empty "()" either
    assert "()" not in summary.description
