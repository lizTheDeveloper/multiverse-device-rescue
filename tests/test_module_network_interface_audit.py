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
    return next(m for m in modules if m.name == "network_interface_audit")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


def _fake_run_healthy():
    """Normal case: all interfaces healthy"""

    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "listallnetworkservices" in cmd_str:
            return _make_subprocess_result("Wi-Fi\nEthernet\nBluetooth PAN\n")
        elif "getinfo Wi-Fi" in cmd_str:
            return _make_subprocess_result(
                "IP address: 192.168.1.100\nSubnet mask: 255.255.255.0\nRouter: 192.168.1.1\n"
            )
        elif "getinfo Ethernet" in cmd_str:
            return _make_subprocess_result(
                "IP address: 192.168.1.101\nSubnet mask: 255.255.255.0\nRouter: 192.168.1.1\n"
            )
        elif "getinfo Bluetooth PAN" in cmd_str:
            return _make_subprocess_result(
                "IP address: Not Configured\nSubnet mask: Not Configured\nRouter: Not Configured\n"
            )
        elif "listnetworkserviceorder" in cmd_str:
            return _make_subprocess_result("1) Wi-Fi\n2) Ethernet\n3) Bluetooth PAN\n")
        return _make_subprocess_result()

    return fake_run


def _fake_run_self_assigned_ip():
    """One interface has self-assigned IP (DHCP failure)"""

    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "listallnetworkservices" in cmd_str:
            return _make_subprocess_result("Wi-Fi\nEthernet\n")
        elif "getinfo Wi-Fi" in cmd_str:
            return _make_subprocess_result(
                "IP address: 169.254.1.5\nSubnet mask: 255.255.0.0\nRouter: Not Available\n"
            )
        elif "getinfo Ethernet" in cmd_str:
            return _make_subprocess_result(
                "IP address: 192.168.1.101\nSubnet mask: 255.255.255.0\nRouter: 192.168.1.1\n"
            )
        elif "listnetworkserviceorder" in cmd_str:
            return _make_subprocess_result("1) Wi-Fi\n2) Ethernet\n")
        return _make_subprocess_result()

    return fake_run


def _fake_run_duplicate_ips():
    """Multiple interfaces with same IP"""

    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "listallnetworkservices" in cmd_str:
            return _make_subprocess_result("Wi-Fi\nEthernet\nVPN\n")
        elif "getinfo Wi-Fi" in cmd_str:
            return _make_subprocess_result(
                "IP address: 192.168.1.100\nSubnet mask: 255.255.255.0\nRouter: 192.168.1.1\n"
            )
        elif "getinfo Ethernet" in cmd_str:
            return _make_subprocess_result(
                "IP address: 192.168.1.100\nSubnet mask: 255.255.255.0\nRouter: 192.168.1.1\n"
            )
        elif "getinfo VPN" in cmd_str:
            return _make_subprocess_result(
                "IP address: 10.0.0.5\nSubnet mask: 255.255.255.0\nRouter: 10.0.0.1\n"
            )
        elif "listnetworkserviceorder" in cmd_str:
            return _make_subprocess_result("1) Wi-Fi\n2) Ethernet\n3) VPN\n")
        return _make_subprocess_result()

    return fake_run


def _fake_run_wifi_not_priority():
    """Wi-Fi is not first in priority order"""

    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "listallnetworkservices" in cmd_str:
            return _make_subprocess_result("Ethernet\nWi-Fi\nVPN\n")
        elif "getinfo Ethernet" in cmd_str:
            return _make_subprocess_result(
                "IP address: 192.168.1.100\nSubnet mask: 255.255.255.0\nRouter: 192.168.1.1\n"
            )
        elif "getinfo Wi-Fi" in cmd_str:
            return _make_subprocess_result(
                "IP address: 192.168.1.101\nSubnet mask: 255.255.255.0\nRouter: 192.168.1.1\n"
            )
        elif "getinfo VPN" in cmd_str:
            return _make_subprocess_result(
                "IP address: 10.0.0.5\nSubnet mask: 255.255.255.0\nRouter: 10.0.0.1\n"
            )
        elif "listnetworkserviceorder" in cmd_str:
            return _make_subprocess_result("(1) Ethernet\n(Hardware Port: Ethernet, Device: en4)\n\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n(3) VPN\n(Hardware Port: VPN, Device: )\n")
        return _make_subprocess_result()

    return fake_run


def test_network_interface_audit_discovered():
    mod = _get_module()
    assert mod.name == "network_interface_audit"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_network_interface_audit_healthy():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy()):
        result = mod.check(_make_profile())
    # Should have at least INFO finding about interfaces
    assert any(f.data.get("check_type") == "interfaces_list" for f in result.findings)
    # Should not have warnings
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_network_interface_audit_self_assigned_ip():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_self_assigned_ip()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check_type") == "self_assigned_ip" for f in result.findings)
    assert any(
        f.severity == Severity.WARNING
        and "169.254" in f.data.get("ip", "")
        for f in result.findings
    )


def test_network_interface_audit_duplicate_ips():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_duplicate_ips()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check_type") == "duplicate_ip" for f in result.findings)
    assert any(
        f.severity == Severity.WARNING
        and len(f.data.get("interfaces", [])) > 1
        for f in result.findings
    )


def test_network_interface_audit_wifi_not_priority():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_wifi_not_priority()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check_type") == "wifi_priority" for f in result.findings)


def test_network_interface_audit_fix_is_informational():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_self_assigned_ip()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have at least one action
    assert len(fix.actions) > 0


def test_network_interface_audit_lists_all_interfaces():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy()):
        result = mod.check(_make_profile())
    # Should list all interfaces
    interface_findings = [
        f for f in result.findings if f.data.get("check_type") == "interfaces_list"
    ]
    assert len(interface_findings) > 0
    # Description should contain interface names
    assert any(
        "Wi-Fi" in f.description for f in result.findings
    ) or any("Ethernet" in f.description for f in result.findings)


# --- Regressions from a real Mac (macOS 26.3.1): `networksetup -getinfo "Wi-Fi"` ---
_REAL_GETINFO_WIFI = (
    "DHCP Configuration\nIP address: 192.168.0.114\nSubnet mask: 255.255.255.0\n"
    "Router: 192.168.0.1\nClient ID: \nIPv6: Automatic\nIPv6 IP address: none\n"
    "IPv6 Router: none\nWi-Fi ID: 00:00:00:00:00:01\n"
)
_REAL_ORDER = (
    "An asterisk (*) denotes that a network service is disabled.\n"
    "(1) USB 10/100/1000 LAN\n(Hardware Port: USB 10/100/1000 LAN, Device: en7)\n\n"
    "(2) Thunderbolt Bridge\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n\n"
    "(12) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n"
    "(14) Speedify\n(Hardware Port: com.connectify.Speedify, Device: )\n"
)


def test_real_getinfo_is_parsed():
    """Regression: the parser looked for 'IP Address:' but macOS prints 'IP address:', so no
    interface ever had an address and the self-assigned / duplicate checks could not fire."""
    mod = _get_module()
    info = mod._parse_network_info(_REAL_GETINFO_WIFI)
    assert info["ip"] == "192.168.0.114"
    assert info["subnet"] == "255.255.255.0"
    assert info["router"] == "192.168.0.1"
    assert mod._parse_network_info("IPv6 IP address: none\nIPv6 Router: none\n")["ip"] is None


def test_real_self_assigned_ip_is_found():
    mod = _get_module()
    data = {"Wi-Fi": mod._parse_network_info(_REAL_GETINFO_WIFI.replace("192.168.0.114", "169.254.7.7"))}
    assert mod._check_self_assigned_ips(data)


def test_wifi_only_active_link_is_not_flagged():
    """Regression: Wi-Fi at (12) of 14 was flagged 'not top priority' although it was the only live link."""
    mod = _get_module()
    data = {
        "USB 10/100/1000 LAN": {"ip": None},
        "Thunderbolt Bridge": {"ip": None},
        "Wi-Fi": {"ip": "192.168.0.114"},
    }
    with patch("subprocess.run", return_value=_make_subprocess_result(_REAL_ORDER)):
        assert mod._check_wifi_priority(data) is None


def test_ethernet_ahead_of_wifi_is_information_not_warning():
    mod = _get_module()
    data = {"USB 10/100/1000 LAN": {"ip": "192.168.0.50"}, "Wi-Fi": {"ip": "192.168.0.114"}}
    with patch("subprocess.run", return_value=_make_subprocess_result(_REAL_ORDER)):
        f = mod._check_wifi_priority(data)
    assert f is not None and f.severity == Severity.INFO


def test_unreadable_services_is_unsupported_not_clean():
    mod = _get_module()
    with patch("subprocess.run", return_value=_make_subprocess_result("", "err", 1)):
        result = mod.check(_make_profile())
    assert result.supported is False
