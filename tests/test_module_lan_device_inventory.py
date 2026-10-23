import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import Mode, Platform, RiskLevel, Severity, SystemProfile
from rescue.registry import discover_modules
from tests.test_network_codes import assert_codes_match_check

ARP_OUTPUT = """\
192.168.1.1 dev wlan0 lladdr 00:1c:42:00:00:08 REACHABLE
192.168.1.20 dev wlan0 lladdr a4:83:e7:1b:2c:3d REACHABLE
192.168.1.31 dev wlan0 lladdr de:ad:be:ef:00:01 STALE
"""

ROUTE_OUTPUT = "default via 192.168.1.1 dev wlan0 proto dhcp metric 600\n"


def _make_profile(platform=Platform.LINUX):
    return SystemProfile(
        platform=platform,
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
    return next(m for m in modules if m.name == "lan_device_inventory")


def _fake_commands(arp=ARP_OUTPUT, route=ROUTE_OUTPUT):
    def run(command, *args, **kwargs):
        if command[:2] == ["ip", "neigh"]:
            return MagicMock(stdout=arp, returncode=0)
        if command[:2] == ["ip", "route"]:
            return MagicMock(stdout=route, returncode=0)
        return MagicMock(stdout="", returncode=0)

    return run


def test_module_discovered():
    mod = _get_module()
    assert mod.name == "lan_device_inventory"
    assert mod.category == "network"
    assert mod.risk_level == RiskLevel.SAFE
    assert set(mod.platforms) == {Platform.DARWIN, Platform.WIN32, Platform.LINUX}


def test_inventory_lists_every_device():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_commands()):
        result = mod.check(_make_profile())

    assert result.error is None
    inventory = next(
        f for f in result.findings if f.data["check"] == "lan_inventory"
    )
    assert inventory.severity == Severity.INFO
    assert inventory.data["device_count"] == 3
    macs = {device["mac"] for device in inventory.data["devices"]}
    assert macs == {"00:1c:42:00:00:08", "a4:83:e7:1b:2c:3d", "de:ad:be:ef:00:01"}


def test_inventory_labels_the_gateway_and_known_vendors():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_commands()):
        result = mod.check(_make_profile())

    devices = {
        d["mac"]: d
        for d in result.findings[0].data["devices"]
    }
    assert devices["00:1c:42:00:00:08"]["is_gateway"] is True
    assert devices["a4:83:e7:1b:2c:3d"]["vendor"] == "Apple"
    assert devices["de:ad:be:ef:00:01"]["vendor"] is None


def test_unreadable_neighbour_table_is_reported_as_unavailable_not_healthy():
    mod = _get_module()
    with patch("subprocess.run", side_effect=OSError("command not found")):
        result = mod.check(_make_profile())

    assert result.error is not None
    assert not result.findings


def test_known_macs_configuration_flags_only_the_rest():
    mod = _get_module()
    mod.configure({"known_macs": ["00:1C:42:0:0:8", "a4:83:e7:1b:2c:3d"]})

    with patch("subprocess.run", side_effect=_fake_commands()):
        result = mod.check(_make_profile())

    unrecognised = [
        f for f in result.findings if f.data["check"] == "unrecognised_device"
    ]
    assert len(unrecognised) == 1
    assert unrecognised[0].data["mac"] == "de:ad:be:ef:00:01"
    assert unrecognised[0].severity == Severity.WARNING


def test_expected_device_count_warns_only_when_exceeded():
    mod = _get_module()
    mod.configure({"expected_device_count": 2})
    with patch("subprocess.run", side_effect=_fake_commands()):
        exceeded = mod.check(_make_profile())
    assert any(f.data["check"] == "device_count_exceeded" for f in exceeded.findings)

    mod = _get_module()
    mod.configure({"expected_device_count": 5})
    with patch("subprocess.run", side_effect=_fake_commands()):
        within = mod.check(_make_profile())
    assert not any(f.data["check"] == "device_count_exceeded" for f in within.findings)


def test_fix_is_guidance_only():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_commands()):
        result = mod.check(_make_profile())
    fix = mod.fix(result, Mode.CLI)

    assert fix.actions
    assert all(action.kind.value == "guidance" for action in fix.actions)
    assert all(not action.executed for action in fix.actions)


def test_fix_does_nothing_without_findings():
    mod = _get_module()
    with patch("subprocess.run", side_effect=OSError("command not found")):
        result = mod.check(_make_profile())
    assert mod.fix(result, Mode.CLI).actions == []


def test_every_finding_carries_its_check_code():
    mod = _get_module()
    mod.configure({"known_macs": ["a4:83:e7:1b:2c:3d"], "expected_device_count": 1})
    with patch("subprocess.run", side_effect=_fake_commands()):
        result = mod.check(_make_profile())
    checks = {f.data["check"] for f in result.findings}
    assert checks == {"lan_inventory", "unrecognised_device", "device_count_exceeded"}
    assert_codes_match_check(result.findings, "lan_device_inventory")


def test_unrecognised_devices_have_distinct_targets():
    mod = _get_module()
    mod.configure({"known_macs": ["00:1c:42:00:00:08"]})
    arp = (
        "192.168.1.1 dev wlan0 lladdr 00:1c:42:00:00:08 REACHABLE\n"
        "192.168.1.20 dev wlan0 lladdr a4:83:e7:1b:2c:3d REACHABLE\n"
        "192.168.1.31 dev wlan0 lladdr de:ad:be:ef:00:01 STALE\n"
    )
    with patch("subprocess.run", side_effect=_fake_commands(arp=arp)):
        result = mod.check(_make_profile())
    unknown = [f for f in result.findings if f.data["check"] == "unrecognised_device"]
    assert len(unknown) == 2
    assert {f.data["target"] for f in unknown} == {
        "a4:83:e7:1b:2c:3d",
        "de:ad:be:ef:00:01",
    }
    assert all(f.data["target"] == f.data["mac"] for f in unknown)


def test_this_computer_is_not_listed_as_a_neighbour():
    """Real macOS `arp -an` lists this Mac's own address as 'permanent'."""
    mod = _get_module()
    arp = (
        "? (192.168.0.1) at 50:d4:f7:68:4c:32 on en0 ifscope [ethernet]\n"
        "? (192.168.0.104) at dc:b4:d9:3a:e:18 on en0 ifscope [ethernet]\n"
        "? (192.168.0.114) at 1a:10:7:2d:44:8e on en0 ifscope permanent [ethernet]\n"
    )
    ifconfig = (
        "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n"
        "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
        "\tinet 192.168.0.114 netmask 0xffffff00 broadcast 192.168.0.255\n"
    )

    def run(command, *args, **kwargs):
        if command[0] == "arp":
            return MagicMock(stdout=arp, returncode=0)
        if command[0] == "ifconfig":
            return MagicMock(stdout=ifconfig, returncode=0)
        if command[:2] == ["route", "-n"]:
            return MagicMock(stdout="   route to: default\n    gateway: 192.168.0.1\n  interface: en0\n", returncode=0)
        return MagicMock(stdout="", returncode=0)

    with patch("subprocess.run", side_effect=run):
        result = mod.check(_make_profile(Platform.DARWIN))
    inventory = next(f for f in result.findings if f.data["check"] == "lan_inventory")
    ips = [ip for d in inventory.data["devices"] for ip in d["ips"]]
    assert "192.168.0.114" not in ips
    assert "192.168.0.104" in ips
    assert inventory.data["device_count"] == 2
