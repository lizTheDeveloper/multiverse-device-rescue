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
    return next(m for m in modules if m.name == "dns_config")


def _fake_run_healthy_dns():
    """Mock subprocess for healthy DNS (Google DNS)."""
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        if "scutil" in cmd or (isinstance(cmd, list) and "scutil" in cmd[0]):
            result.stdout = """
DNS configuration:

resolver #0
  search domain[0] : local
  nameserver[0] : 8.8.8.8
  nameserver[1] : 8.8.4.4
"""
        elif "networksetup" in cmd or (isinstance(cmd, list) and "networksetup" in cmd[0]):
            if "Wi-Fi" in cmd or (isinstance(cmd, list) and "Wi-Fi" in str(cmd)):
                result.stdout = "8.8.8.8\n8.8.4.4\n"
            else:
                result.stdout = ""
        return result
    return fake_run


def _fake_run_cloudflare_dns():
    """Mock subprocess for Cloudflare DNS."""
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        if "scutil" in cmd or (isinstance(cmd, list) and "scutil" in cmd[0]):
            result.stdout = """
DNS configuration:

resolver #0
  search domain[0] : local
  nameserver[0] : 1.1.1.1
  nameserver[1] : 1.0.0.1
"""
        elif "networksetup" in cmd or (isinstance(cmd, list) and "networksetup" in cmd[0]):
            if "Wi-Fi" in cmd or (isinstance(cmd, list) and "Wi-Fi" in str(cmd)):
                result.stdout = "1.1.1.1\n1.0.0.1\n"
            else:
                result.stdout = ""
        return result
    return fake_run


def _fake_run_suspicious_dns():
    """Mock subprocess for suspicious/unknown DNS."""
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        if "scutil" in cmd or (isinstance(cmd, list) and "scutil" in cmd[0]):
            result.stdout = """
DNS configuration:

resolver #0
  search domain[0] : local
  nameserver[0] : 75.75.75.75
  nameserver[1] : 75.75.76.76
"""
        elif "networksetup" in cmd or (isinstance(cmd, list) and "networksetup" in cmd[0]):
            if "Wi-Fi" in cmd or (isinstance(cmd, list) and "Wi-Fi" in str(cmd)):
                result.stdout = "75.75.75.75\n75.75.76.76\n"
            else:
                result.stdout = ""
        return result
    return fake_run


def _fake_run_no_dns():
    """Mock subprocess for no DNS configuration."""
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        if "scutil" in cmd or (isinstance(cmd, list) and "scutil" in cmd[0]):
            result.stdout = """
DNS configuration:
"""
        elif "networksetup" in cmd or (isinstance(cmd, list) and "networksetup" in cmd[0]):
            result.stdout = ""
        return result
    return fake_run


def _fake_run_opendns():
    """Mock subprocess for OpenDNS."""
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        if "scutil" in cmd or (isinstance(cmd, list) and "scutil" in cmd[0]):
            result.stdout = """
DNS configuration:

resolver #0
  search domain[0] : local
  nameserver[0] : 208.67.222.222
  nameserver[1] : 208.67.220.220
"""
        elif "networksetup" in cmd or (isinstance(cmd, list) and "networksetup" in cmd[0]):
            if "Wi-Fi" in cmd or (isinstance(cmd, list) and "Wi-Fi" in str(cmd)):
                result.stdout = "208.67.222.222\n208.67.220.220\n"
            else:
                result.stdout = ""
        return result
    return fake_run


def test_dns_config_discovered():
    mod = _get_module()
    assert mod.name == "dns_config"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_dns_config_healthy_google():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy_dns()):
        with patch("socket.getaddrinfo"):
            result = mod.check(_make_profile())
    # Should have info finding about DNS, no warnings
    assert result.has_issues
    assert any(f.data.get("check_type") == "dns_info" for f in result.findings)
    assert not any(f.severity == Severity.CRITICAL for f in result.findings)


def test_dns_config_cloudflare():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_cloudflare_dns()):
        with patch("socket.getaddrinfo"):
            result = mod.check(_make_profile())
    # Should have info finding about DNS
    assert result.has_issues
    assert any(f.data.get("check_type") == "dns_info" for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_dns_config_suspicious():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_suspicious_dns()):
        with patch("socket.getaddrinfo"):
            result = mod.check(_make_profile())
    # Should have warning about suspicious DNS
    assert result.has_issues
    assert any(f.data.get("check_type") == "suspicious_dns" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_dns_config_opendns():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_opendns()):
        with patch("socket.getaddrinfo"):
            result = mod.check(_make_profile())
    # Should have info finding, no warnings (OpenDNS is well-known)
    assert result.has_issues
    assert any(f.data.get("check_type") == "dns_info" for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_dns_config_no_dns():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_dns()):
        with patch("socket.getaddrinfo"):
            result = mod.check(_make_profile())
    # Should have no findings if no DNS is configured
    assert not result.has_issues


def test_dns_config_unreachable():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy_dns()):
        with patch("socket.getaddrinfo", side_effect=OSError("DNS resolution failed")):
            result = mod.check(_make_profile())
    # Should have warning about unreachable DNS
    assert result.has_issues
    assert any(f.data.get("check_type") == "unreachable_dns" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_dns_config_fix_healthy():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy_dns()):
        with patch("socket.getaddrinfo"):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert len(fix.actions) > 0
    assert all(a.success for a in fix.actions)


def test_dns_config_fix_suspicious():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_suspicious_dns()):
        with patch("socket.getaddrinfo"):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert any("suspicious" in a.title.lower() for a in fix.actions)
    assert all(a.success for a in fix.actions)


def test_dns_config_fix_unreachable():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy_dns()):
        with patch("socket.getaddrinfo", side_effect=OSError("DNS resolution failed")):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert any("unreachable" in a.title.lower() for a in fix.actions)
    assert all(a.success for a in fix.actions)


# Real `scutil --dns` and `networksetup -getdnsservers` output (macOS 26, redacted).
_REAL_SCUTIL = """DNS configuration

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
  nameserver[1] : 45.90.28.163
  nameserver[2] : 45.90.30.163
  if_index : 14 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
"""


def _fake_real_run(wifi_dns="9.9.9.9\n45.90.28.163\n45.90.30.163\n"):
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = ""
        if cmd[0] == "scutil":
            result.stdout = _REAL_SCUTIL
        elif cmd[0] == "networksetup":
            if cmd[-1] == "Wi-Fi":
                result.stdout = wifi_dns
            else:
                result.stdout = "There aren't any DNS Servers set on Ethernet.\n"
        return result
    return fake_run


def test_real_output_vpn_tunnel_and_user_chosen_resolvers_are_not_warnings():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_real_run()):
        with patch("socket.getaddrinfo"):
            result = mod.check(_make_profile())
    assert not any(f.severity == Severity.WARNING for f in result.findings)
    info = next(f for f in result.findings if f.data.get("check_type") == "dns_info")
    assert "NextDNS" in info.description and "Quad9" in info.description
    assert "10.202.0.1" in info.description  # listed as local, not hidden


def test_none_set_sentence_is_not_a_dns_server():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_real_run()):
        with patch("socket.getaddrinfo"):
            result = mod.check(_make_profile())
    info = next(f for f in result.findings if f.data.get("check_type") == "dns_info")
    assert "There aren't" not in info.description
    assert "Ethernet" not in info.data["interface_dns"]


def test_scutil_failure_is_unsupported_not_clean():
    mod = _get_module()
    def fail(cmd, **kw):
        r = MagicMock(); r.returncode = 1; r.stdout = ""; return r
    with patch("subprocess.run", side_effect=fail):
        result = mod.check(_make_profile())
    assert result.supported is False and result.unsupported_reason
