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
        os_version="15.2",
        architecture="arm64",
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "vpn_leak_check")


# --- Real macOS 26 output, trimmed and with personal addresses replaced ---
_UUID_VPN = "DAE99DB7-1CB5-4F46-9FC6-A3BA0EC67A85"
_NC_LIST_HEAD = "Available network connection services in the current set (*=enabled):\n"
_NC_MODEMS = (
    '* (Disconnected)   20D63D25-BE6E-47C6-A3F4-F3739EF22980 PPP --> USB JTAG/serial debug unit "USB JTAG/serial debug unit 2"   [PPP:Modem]\n'
    '* (Disconnected)   40416DEA-FE8E-46C0-96E2-BD6599F872E8 PPP --> USB JTAG/serial debug unit "USB JTAG/serial debug unit 4"   [PPP:Modem]\n'
)
_NC_VPN_UP = (
    f'* (Connected)      {_UUID_VPN} VPN (com.connectify.Speedify) "Speedify"                       [VPN:com.connectify.Speedify]\n'
)
_NC_VPN_DOWN = _NC_VPN_UP.replace("(Connected) ", "(Disconnected)")

_DNS_VPN_OK = """DNS configuration

resolver #1
  nameserver[0] : 10.202.0.1
  if_index : 28 (utun8)
  flags    : Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 9.9.9.9
  nameserver[1] : 192.0.2.10
  if_index : 14 (en0)
  flags    : Scoped, Request A records, Request AAAA records
  reach    : 0x00000002 (Reachable)
resolver #2
  nameserver[0] : 10.202.0.1
  if_index : 28 (utun8)
  flags    : Scoped, Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)
"""
_DNS_LEAK = """DNS configuration

resolver #1
  nameserver[0] : 9.9.9.9
  if_index : 14 (en0)
  flags    : Request A records
  reach    : 0x00000002 (Reachable)

DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 10.202.0.1
  if_index : 28 (utun8)
  flags    : Scoped, Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)
"""
_NETSTAT_FULL_TUNNEL = """Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            link#28            UCSg                utun8
default            192.168.0.1        UGScIg                en0
10.202.0.1         link#28            UHWIig              utun8
192.168.0/24       link#14            UCS                   en0      !
"""
_NETSTAT_BYPASS = """Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.0.1        UGScg                 en0
10.202.0.1         link#28            UHWIig              utun8
"""


def _runner(nc_list, status=None, dns="", netstat=""):
    status = status or {}
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = ""
        if cmd[:3] == ["scutil", "--nc", "list"]:
            result.stdout = nc_list
        elif cmd[:3] == ["scutil", "--nc", "status"]:
            result.stdout = status.get(cmd[3], "")
            if cmd[3] not in status:
                result.returncode = 1
        elif cmd[:2] == ["scutil", "--dns"]:
            result.stdout = dns
        elif cmd[0] == "netstat":
            result.stdout = netstat
        return result
    return fake_run


_UP = {_UUID_VPN: "Connected\nExtended Status <dictionary> {\n}\n"}
_DOWN = {_UUID_VPN: "Disconnected\n"}


def _fake_run_no_vpn():
    return _runner(_NC_LIST_HEAD + _NC_MODEMS)


def _fake_run_vpn_connected_no_leak():
    return _runner(_NC_LIST_HEAD + _NC_MODEMS + _NC_VPN_UP, _UP, _DNS_VPN_OK, _NETSTAT_FULL_TUNNEL)


def _fake_run_vpn_connected_dns_leak():
    return _runner(_NC_LIST_HEAD + _NC_VPN_UP, _UP, _DNS_LEAK, _NETSTAT_FULL_TUNNEL)


def _fake_run_vpn_connected_split_tunnel():
    return _runner(_NC_LIST_HEAD + _NC_VPN_UP, _UP, _DNS_VPN_OK, _NETSTAT_BYPASS)


def _fake_run_vpn_not_connected():
    return _runner(_NC_LIST_HEAD + _NC_VPN_DOWN, _DOWN, _DNS_VPN_OK, _NETSTAT_BYPASS)


def test_vpn_leak_check_discovered():
    mod = _get_module()
    assert mod.name == "vpn_leak_check"
    assert mod.category == "network"
    assert mod.risk_level == RiskLevel.SAFE


def test_vpn_leak_check_no_vpn():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_vpn()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "no_vpns_configured" for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_vpn_leak_check_connected_no_leak():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_vpn_connected_no_leak()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "vpn_config_summary" for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_vpn_leak_check_connected_dns_leak():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_vpn_connected_dns_leak()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "dns_leak" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_vpn_leak_check_connected_split_tunnel():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_vpn_connected_split_tunnel()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "split_tunneling" for f in result.findings)


def test_vpn_leak_check_not_connected():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_vpn_not_connected()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "vpn_not_connected" for f in result.findings)
    # A VPN that is switched off is the person's choice, not a warning.
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_vpn_leak_check_fix_dns_leak():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_vpn_connected_dns_leak()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert any("dns" in a.title.lower() for a in fix.actions)
    assert all(a.success for a in fix.actions)


def test_vpn_leak_check_fix_split_tunnel():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_vpn_connected_split_tunnel()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert any("split" in a.title.lower() or "tunnel" in a.title.lower() for a in fix.actions)
    assert all(a.success for a in fix.actions)


def test_vpn_leak_check_fix_not_connected():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_vpn_not_connected()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert any("connect" in a.title.lower() or "vpn" in a.title.lower() for a in fix.actions)
    assert all(a.success for a in fix.actions)


def test_every_finding_carries_its_check_code():
    mod = _get_module()
    findings = []
    for fake in (
        _fake_run_no_vpn(),
        _fake_run_vpn_connected_no_leak(),
        _fake_run_vpn_connected_dns_leak(),
        _fake_run_vpn_connected_split_tunnel(),
        _fake_run_vpn_not_connected(),
    ):
        with patch("subprocess.run", side_effect=fake):
            findings += mod.check(_make_profile()).findings
    assert_codes_match_check(findings, "vpn_leak_check")
    assert {f.data["check"] for f in findings} == {
        c.rsplit(".", 1)[1] for c in mod.emits_codes
    }


def test_modem_ports_are_not_vpns():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_vpn()):
        result = mod.check(_make_profile())
    assert [f.data["check"] for f in result.findings] == ["no_vpns_configured"]


def test_real_vpn_is_found_and_connected_not_called_unconnected():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_vpn_connected_no_leak()):
        result = mod.check(_make_profile())
    summary = next(f for f in result.findings if f.data["check"] == "vpn_config_summary")
    assert summary.data["vpn_connected"] == "Speedify"
    assert "Available" not in summary.description
    assert "Speedify: Connected" in summary.description
    assert not any(f.data["check"] == "vpn_not_connected" for f in result.findings)
    # scoped per-interface resolvers and the scoped default route are normal with a VPN
    assert [f.data["check"] for f in result.findings] == ["vpn_config_summary"]


def test_disconnected_is_not_read_as_connected():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_vpn_not_connected()):
        result = mod.check(_make_profile())
    summary = next(f for f in result.findings if f.data["check"] == "vpn_config_summary")
    assert summary.data["vpn_connected"] is None


def test_scutil_failure_is_couldnt_check():
    mod = _get_module()
    def fake_run(cmd, **kwargs):
        r = MagicMock(); r.returncode = 1; r.stdout = ""; r.stderr = "x"; return r
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.supported is False and result.unsupported_reason
