import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules
from tests.test_network_codes import assert_codes_match_check


def _make_profile():
    return SystemProfile(
        platform=Platform.DARWIN,
        os_name="macOS",
        os_version="14.5",
        architecture="arm64",
        cpu_model="Apple M1 Pro",
        cpu_cores=12,
        ram_bytes=32 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "ethernet_diagnostics")


# Real formats captured on macOS 26 (Apple silicon); MACs replaced with zeros.
REAL_PORTS = """Hardware Port: Ethernet Adapter (en4)
Device: en4
Ethernet Address: 00:00:00:00:00:01

Hardware Port: Ethernet Adapter (en5)
Device: en5
Ethernet Address: 3e:59:83:d8:8d:16

Hardware Port: AX88179B
Device: en14
Ethernet Address: 00:00:00:00:00:02

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 00:00:00:00:00:03

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 00:00:00:00:00:04

VLAN Configurations
===================
"""

REAL_SP_ETHERNET = """Ethernet:

    AX88179B:

      Bus: USB
      Vendor Name: ASIX
      USB Link Speed: Up to 5 Gb/s
      BSD Device Name: en14
      MAC Address: 00:00:00:00:00:02
      Maximum Link Speed: 5 Gb/s
"""

IFCONFIG_INACTIVE = """{d}: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\toptions=404<VLAN_MTU,CHANNEL_IO>
\tether 00:00:00:00:00:02
\tnd6 options=201<PERFORMNUD,DAD>
\tmedia: autoselect (none)
\tstatus: inactive
"""

IFCONFIG_ACTIVE = """{d}: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu {mtu}
\tether 00:00:00:00:00:02
\tinet {ip} netmask 0xffffff00 broadcast 192.168.1.255
\tmedia: autoselect ({media})
\tstatus: active
"""

NETSTAT_HEADER = "Name       Mtu   Network       Address            Ipkts Ierrs    Opkts Oerrs  Coll\n"


def _netstat(d, ipk=0, ier=0, opk=0, oer=0):
    return NETSTAT_HEADER + f"{d:<10} 1500  <Link#16>   00:00:00:00:00:02 {ipk:>8} {ier:>5} {opk:>8} {oer:>5} {0:>5}\n"


def _fake_run(ports=REAL_PORTS, ifconfig=None, sp=REAL_SP_ETHERNET, netstat=None, ports_rc=0):
    ifconfig = ifconfig or {}
    netstat = netstat or {}

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = ""
        if cmd[0] == "networksetup":
            result.stdout = ports
            result.returncode = ports_rc
        elif cmd[0] == "ifconfig":
            result.stdout = ifconfig.get(cmd[-1], "")
        elif cmd[0] == "system_profiler":
            result.stdout = sp
        elif cmd[0] == "netstat":
            result.stdout = netstat.get(cmd[-1], "")
        return result

    return fake_run


def _check(**kw):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(**kw)):
        return mod.check(_make_profile())


ALL_INACTIVE = {d: IFCONFIG_INACTIVE.format(d=d) for d in ("en4", "en14")}


def test_ethernet_diagnostics_discovered():
    mod = _get_module()
    assert mod.name == "ethernet_diagnostics"
    assert mod.category == "network"
    assert Platform.DARWIN in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_real_ports_finds_the_usb_adapter_and_ignores_wifi_and_bridge():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run()):
        assert mod._get_ethernet_interfaces() == ["en4", "en14"]


def test_inactive_ports_are_not_reported_as_active_and_are_info():
    # UP in the flags is just "switched on"; "status: inactive" is the truth.
    result = _check(ifconfig=ALL_INACTIVE)
    inactive = [f for f in result.findings if f.data["check"] == "interface_inactive"]
    assert sorted(f.data["target"] for f in inactive) == ["en14", "en4"]
    assert all(f.severity == Severity.INFO for f in inactive)
    summary = next(f for f in result.findings if f.data["check"] == "ethernet_summary")
    assert "active" not in summary.description.replace("not connected", "")
    assert not any(f.severity in (Severity.WARNING, Severity.CRITICAL) for f in result.findings)


def test_port_without_status_line_is_not_called_active():
    result = _check(ifconfig={"en4": "en4: flags=8863<UP,RUNNING> mtu 1500\n", "en14": IFCONFIG_INACTIVE.format(d="en14")})
    summary = next(f for f in result.findings if f.data["check"] == "ethernet_summary")
    assert "en4: link status not shown" in summary.description


def test_no_ethernet_ports():
    result = _check(ports="Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: 00:00:00:00:00:04\n", sp="")
    assert any(f.data.get("check") == "no_ethernet" for f in result.findings)


def test_port_list_failure_is_unsupported_not_no_ethernet():
    result = _check(ports="", ports_rc=1)
    assert result.supported is False and result.unsupported_reason


def test_active_healthy_gigabit():
    result = _check(
        ifconfig={"en14": IFCONFIG_ACTIVE.format(d="en14", mtu=1500, ip="192.168.1.20", media="1000baseT <full-duplex>"),
                  "en4": IFCONFIG_INACTIVE.format(d="en4")},
        netstat={"en14": _netstat("en14", 5000, 0, 4000, 0)},
    )
    assert not any(f.data["check"] in ("self_assigned_ip", "link_speed_mismatch", "high_packet_errors") for f in result.findings)
    assert not any(f.severity == Severity.CRITICAL for f in result.findings)


def test_self_assigned_ip():
    result = _check(ifconfig={"en14": IFCONFIG_ACTIVE.format(d="en14", mtu=1500, ip="169.254.3.4", media="1000baseT <full-duplex>"),
                              "en4": IFCONFIG_INACTIVE.format(d="en4")})
    f = next(f for f in result.findings if f.data["check"] == "self_assigned_ip")
    assert f.severity == Severity.WARNING and f.data["target"] == "en14"


def test_100mbps_is_info_with_honest_wording():
    result = _check(ifconfig={"en14": IFCONFIG_ACTIVE.format(d="en14", mtu=1500, ip="192.168.1.20", media="100baseTX <full-duplex>"),
                              "en4": IFCONFIG_INACTIVE.format(d="en4")})
    f = next(f for f in result.findings if f.data["check"] == "link_speed_mismatch")
    assert f.severity == Severity.INFO
    assert "only do 100 Mbps" in f.description


def test_jumbo_mtu_is_info():
    result = _check(ifconfig={"en14": IFCONFIG_ACTIVE.format(d="en14", mtu=9000, ip="192.168.1.20", media="1000baseT <full-duplex>"),
                              "en4": IFCONFIG_INACTIVE.format(d="en4")})
    f = next(f for f in result.findings if f.data["check"] == "non_standard_mtu")
    assert f.severity == Severity.INFO


def test_packet_errors_read_from_real_netstat_columns_and_exact_interface():
    active = {"en14": IFCONFIG_ACTIVE.format(d="en14", mtu=1500, ip="192.168.1.20", media="1000baseT <full-duplex>"),
              "en4": IFCONFIG_INACTIVE.format(d="en4")}
    result = _check(ifconfig=active, netstat={"en14": _netstat("en14", 10000, 500, 10000, 0)})
    f = next(f for f in result.findings if f.data["check"] == "high_packet_errors")
    assert f.data["input_errors"] == 500 and f.data["interface"] == "en14"
    # a tiny sample is not a rate
    result = _check(ifconfig=active, netstat={"en14": _netstat("en14", 10, 5, 10, 0)})
    assert not any(f.data["check"] == "high_packet_errors" for f in result.findings)


def test_ethernet_fix_is_informational():
    mod = _get_module()
    active = {"en14": IFCONFIG_ACTIVE.format(d="en14", mtu=1500, ip="169.254.3.4", media="100baseTX <full-duplex>"),
              "en4": IFCONFIG_INACTIVE.format(d="en4")}
    with patch("subprocess.run", side_effect=_fake_run(ifconfig=active)):
        check = mod.check(_make_profile())
    fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded and len(fix.actions) >= 2


def test_ethernet_subprocess_error_is_not_clean():
    mod = _get_module()
    def error_run(cmd, **kwargs):
        raise OSError("Command failed")
    with patch("subprocess.run", side_effect=error_run):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_every_finding_carries_its_check_code():
    mod = _get_module()
    findings = []
    findings += _check(ports="Hardware Port: Wi-Fi\nDevice: en0\n", sp="").findings
    findings += _check(ifconfig=ALL_INACTIVE).findings
    findings += _check(
        ifconfig={"en14": IFCONFIG_ACTIVE.format(d="en14", mtu=9000, ip="169.254.1.50", media="100baseTX <full-duplex>"),
                  "en4": IFCONFIG_INACTIVE.format(d="en4")},
        netstat={"en14": _netstat("en14", 1000, 30, 1000, 20)},
    ).findings
    assert_codes_match_check(findings, "ethernet_diagnostics")
    assert {f.data["check"] for f in findings} == {c.rsplit(".", 1)[1] for c in mod.emits_codes}


def test_virtual_ethernet_port_with_locally_administered_mac_is_not_a_port():
    # Real: "Ethernet Adapter (en5)" with a 3e:... MAC is a virtual interface on this
    # MacBook: there is no socket to plug a cable into.
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run()):
        assert mod._get_ethernet_interfaces() == ["en4", "en14"]
    result = _check(ifconfig={**ALL_INACTIVE, "en5": IFCONFIG_INACTIVE.format(d="en5")})
    assert not any(f.data.get("interface") == "en5" for f in result.findings)
    assert "en5" not in next(f for f in result.findings if f.data["check"] == "ethernet_summary").description


def test_physical_adapter_with_locally_administered_mac_is_kept_if_system_profiler_lists_it():
    mod = _get_module()
    sp = REAL_SP_ETHERNET.replace("en14", "en5")
    with patch("subprocess.run", side_effect=_fake_run(sp=sp)):
        assert "en5" in mod._get_ethernet_interfaces()
