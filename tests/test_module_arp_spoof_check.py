import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import Mode, Platform, RiskLevel, Severity, SystemProfile
from rescue.registry import discover_modules
from tests.test_network_codes import assert_codes_match_check

HEALTHY_ARP = """\
192.168.1.1 dev wlan0 lladdr 00:1c:42:00:00:08 REACHABLE
192.168.1.20 dev wlan0 lladdr a4:83:e7:1b:2c:3d REACHABLE
192.168.1.31 dev wlan0 lladdr de:ad:be:ef:00:01 STALE
"""

# The attacker's address answering both for the router and for two other hosts.
SPOOFED_ARP = """\
192.168.1.1 dev wlan0 lladdr de:ad:be:ef:00:01 REACHABLE
192.168.1.20 dev wlan0 lladdr de:ad:be:ef:00:01 REACHABLE
192.168.1.31 dev wlan0 lladdr de:ad:be:ef:00:01 REACHABLE
"""

# No gateway involved, but one address claiming several hosts.
DUPLICATE_ARP = """\
192.168.1.1 dev wlan0 lladdr 00:1c:42:00:00:08 REACHABLE
192.168.1.20 dev wlan0 lladdr 52:54:00:12:34:56 REACHABLE
192.168.1.21 dev wlan0 lladdr 52:54:00:12:34:56 REACHABLE
192.168.1.22 dev wlan0 lladdr 52:54:00:12:34:56 REACHABLE
"""

# The gateway reporting a software-generated address (locally administered bit).
LOCAL_MAC_ARP = "192.168.1.1 dev wlan0 lladdr 02:1c:42:00:00:08 REACHABLE\n"

ONE_GATEWAY = "default via 192.168.1.1 dev wlan0 proto dhcp metric 600\n"
TWO_GATEWAYS = (
    "default via 192.168.1.1 dev wlan0 proto dhcp metric 600\n"
    "default via 192.168.1.99 dev eth0 proto static metric 100\n"
)


def _make_profile():
    return SystemProfile(
        platform=Platform.LINUX,
        os_name="Ubuntu",
        os_version="24.04",
        architecture="x86_64",
        cpu_model="Intel",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "arp_spoof_check")


def _fake_commands(arp, route=ONE_GATEWAY):
    def run(command, *args, **kwargs):
        if command[:2] == ["ip", "neigh"]:
            return MagicMock(stdout=arp, returncode=0)
        if command[:2] == ["ip", "route"]:
            return MagicMock(stdout=route, returncode=0)
        return MagicMock(stdout="", returncode=0)

    return run


def _check(arp, route=ONE_GATEWAY):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_commands(arp, route)):
        return mod, mod.check(_make_profile())


def test_module_discovered():
    mod = _get_module()
    assert mod.name == "arp_spoof_check"
    assert mod.category == "network"
    assert mod.risk_level == RiskLevel.SAFE


def test_healthy_network_has_no_findings():
    _, result = _check(HEALTHY_ARP)
    assert result.error is None
    assert not result.has_issues


def test_gateway_impersonation_is_critical():
    _, result = _check(SPOOFED_ARP)
    impersonation = [
        f for f in result.findings if f.data["check"] == "gateway_impersonation"
    ]
    assert len(impersonation) == 1
    assert impersonation[0].severity == Severity.CRITICAL
    assert impersonation[0].data["mac"] == "de:ad:be:ef:00:01"
    assert sorted(impersonation[0].data["other_ips"]) == ["192.168.1.20", "192.168.1.31"]


def test_gateway_impersonation_is_not_double_reported_as_a_duplicate():
    _, result = _check(SPOOFED_ARP)
    assert not any(f.data["check"] == "duplicate_mac" for f in result.findings)


def test_duplicate_mac_without_the_gateway_is_a_low_confidence_warning():
    _, result = _check(DUPLICATE_ARP)
    duplicates = [f for f in result.findings if f.data["check"] == "duplicate_mac"]
    assert len(duplicates) == 1
    assert duplicates[0].severity == Severity.WARNING
    assert duplicates[0].data["confidence"] == "low"


def test_two_addresses_for_one_device_is_below_the_threshold():
    arp = (
        "192.168.1.20 dev wlan0 lladdr 52:54:00:12:34:56 REACHABLE\n"
        "192.168.1.21 dev wlan0 lladdr 52:54:00:12:34:56 REACHABLE\n"
    )
    _, result = _check(arp)
    assert not any(f.data["check"] == "duplicate_mac" for f in result.findings)


def test_locally_administered_gateway_address_is_flagged():
    _, result = _check(LOCAL_MAC_ARP)
    flagged = [
        f
        for f in result.findings
        if f.data["check"] == "locally_administered_gateway"
    ]
    assert len(flagged) == 1
    assert flagged[0].data["mac"] == "02:1c:42:00:00:08"


def test_multiple_default_gateways_are_flagged():
    _, result = _check(HEALTHY_ARP, route=TWO_GATEWAYS)
    flagged = [f for f in result.findings if f.data["check"] == "multiple_gateways"]
    assert len(flagged) == 1
    assert flagged[0].data["gateways"] == ["192.168.1.1", "192.168.1.99"]


def test_unreadable_neighbour_table_is_reported_as_unavailable():
    mod = _get_module()
    with patch("subprocess.run", side_effect=OSError("command not found")):
        result = mod.check(_make_profile())
    assert result.error is not None
    assert not result.findings


def test_fix_leads_with_containment_and_is_guidance_only():
    mod, result = _check(SPOOFED_ARP)
    fix = mod.fix(result, Mode.CLI)

    assert all(action.kind.value == "guidance" for action in fix.actions)
    assert "sensitive" in fix.actions[0].title.lower()


def test_fix_does_nothing_on_a_healthy_network():
    mod, result = _check(HEALTHY_ARP)
    assert mod.fix(result, Mode.CLI).actions == []


def test_every_finding_carries_its_check_code():
    findings = []
    for arp, route in (
        (SPOOFED_ARP, ONE_GATEWAY),
        (DUPLICATE_ARP, ONE_GATEWAY),
        (LOCAL_MAC_ARP, ONE_GATEWAY),
        (HEALTHY_ARP, TWO_GATEWAYS),
    ):
        findings.extend(_check(arp, route)[1].findings)
    assert {f.data["check"] for f in findings} == {
        "gateway_impersonation",
        "duplicate_mac",
        "locally_administered_gateway",
        "multiple_gateways",
    }
    assert_codes_match_check(findings, "arp_spoof_check")


def test_duplicate_mac_findings_have_distinct_targets():
    arp = DUPLICATE_ARP + (
        "192.168.1.30 dev wlan0 lladdr 52:54:00:aa:bb:cc REACHABLE\n"
        "192.168.1.31 dev wlan0 lladdr 52:54:00:aa:bb:cc REACHABLE\n"
        "192.168.1.32 dev wlan0 lladdr 52:54:00:aa:bb:cc REACHABLE\n"
    )
    _, result = _check(arp)
    dups = [f for f in result.findings if f.data["check"] == "duplicate_mac"]
    assert len(dups) == 2
    targets = {f.data["target"] for f in dups}
    assert targets == {"52:54:00:12:34:56", "52:54:00:aa:bb:cc"}


def test_per_instance_findings_name_their_target():
    _, spoof = _check(SPOOFED_ARP)
    assert spoof.findings[0].data["target"] == "de:ad:be:ef:00:01"
    _, local = _check(LOCAL_MAC_ARP)
    assert local.findings[0].data["target"] == "192.168.1.1"


# Real macOS output with a VPN as the default route: an interface but no "gateway:" line.
DARWIN_VPN_ROUTE = """   route to: default
destination: default
       mask: default
  interface: utun8
      flags: <UP,DONE,CLONING,STATIC,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      4064         0
"""
DARWIN_ARP = """? (192.168.0.1) at dc:b4:d9:3a:e:18 on en0 ifscope [ethernet]
? (192.168.0.104) at a4:83:e7:1b:2c:3d on en0 ifscope [ethernet]
"""


def test_unknown_router_is_said_not_silently_skipped():
    mod = _get_module()

    def run(command, *args, **kwargs):
        if command[:2] == ["arp", "-a"]:
            return MagicMock(stdout=DARWIN_ARP, returncode=0)
        if command[:2] == ["route", "-n"]:
            return MagicMock(stdout=DARWIN_VPN_ROUTE, returncode=0)
        return MagicMock(stdout="", returncode=0)

    profile = _make_profile()
    profile.platform = Platform.DARWIN
    with patch("subprocess.run", side_effect=run):
        result = mod.check(profile)
    note = [f for f in result.findings if f.data.get("check") == "couldnt_check"]
    assert len(note) == 1
    assert note[0].severity == Severity.INFO
    assert "router checks were skipped" in note[0].title
    assert note[0].code in mod.emits_codes


def test_known_router_has_no_skipped_note():
    _, result = _check(HEALTHY_ARP)
    assert not any(f.data.get("check") == "couldnt_check" for f in result.findings)


def test_wifi_plus_ethernet_on_a_mac_is_not_reported_as_two_routers():
    import sys
    from unittest.mock import MagicMock, patch
    from rescue.models import Platform, SystemProfile

    netstat = (
        "Routing tables\n\nInternet:\n"
        "Destination        Gateway            Flags               Netif Expire\n"
        "default            10.0.0.1           UGScg                 en5       \n"
        "default            192.168.1.1        UGScIg                en0       \n"
    )
    arp = "? (10.0.0.1) at 0:1c:42:0:0:8 on en5 ifscope [ethernet]\n? (192.168.1.1) at 0:1c:42:0:0:9 on en0 ifscope [ethernet]\n"

    def fake_run(cmd, *a, **k):
        if cmd[0] == "netstat":
            return MagicMock(stdout=netstat, returncode=0)
        if cmd[0] == "arp":
            return MagicMock(stdout=arp, returncode=0)
        return MagicMock(stdout="   route to: default\n  interface: utun8\n", returncode=0)

    mod = _get_module()
    profile = SystemProfile(platform=Platform.DARWIN, os_name="macOS", os_version="26",
                            architecture="arm64", cpu_model="M", cpu_cores=8, ram_bytes=8 * 1024**3)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(profile)
    assert not [f for f in result.findings if f.data.get("check") == "multiple_gateways"]
