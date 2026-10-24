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
    return next(m for m in modules if m.name == "airport_wifi_scan")


_FIXTURE = Path(__file__).parent / "fixtures" / "mac_airport_datatype.txt"  # real macOS 26 output


def _profiler_text(status="Connected", current_channel="149 (5GHz, 80MHz)", signal="-40 dBm / -89 dBm",
                   others=(), with_others=True, with_current=True):
    """Build SPAirPortDataType text in the real macOS layout (names are <redacted>)."""
    out = ["Wi-Fi:", "", "      Interfaces:", "        en0:", "          Card Type: Wi-Fi",
           f"          Status: {status}"]
    if with_current:
        out += ["          Current Network Information:", "            <redacted>:",
                "              PHY Mode: 802.11ac", f"              Channel: {current_channel}",
                f"              Signal / Noise: {signal}"]
    if with_others:
        out += ["          Other Local Wi-Fi Networks:"]
        for ch in others:
            out += ["            <redacted>:", "              PHY Mode: 802.11n", f"              Channel: {ch}",
                    "              Security: WPA2 Personal"]
    out += ["        awdl0:", "          Status: Inactive"]
    return "\n".join(out) + "\n"


def _fake_airport_run(text=None, returncode=0, error=None):
    def fake_run(cmd, **kwargs):
        if error:
            raise error
        assert cmd[:2] == ["system_profiler", "SPAirPortDataType"], cmd
        r = MagicMock()
        r.returncode = returncode
        r.stdout = text if text is not None else _profiler_text()
        r.stderr = ""
        return r
    return fake_run


def _run(text=None, **kw):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_airport_run(text, **kw)):
        return mod, mod.check(_make_profile())


def test_airport_wifi_scan_discovered():
    mod = _get_module()
    assert mod.name == "airport_wifi_scan"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_real_macos_output_connected_is_not_reported_as_disconnected():
    # The old module ran the removed `airport` tool and said "Wi-Fi not connected" here.
    mod, result = _run(_FIXTURE.read_text())
    assert result.supported
    assert not any("not connected" in f.title.lower() for f in result.findings)
    cmap = next(f for f in result.findings if f.data.get("check") == "channel_map")
    assert cmap.data["current_channel"] == 149
    assert "5GHz ch149" in cmap.data["channel_counts"]
    # channel 149 on 5GHz and 1 on 2GHz are different channels from 149/1 on other bands
    assert not any(f.data.get("check") == "poor_snr" for f in result.findings)


def test_not_connected():
    mod, result = _run(_profiler_text(status="Off", with_current=False, with_others=False))
    assert any("not connected" in f.title.lower() for f in result.findings)


def test_congested_channel_counts_same_band_only():
    others = ["6 (2GHz, 20MHz)"] * 6 + ["149 (5GHz, 80MHz)"] * 2
    mod, result = _run(_profiler_text(current_channel="6 (2GHz, 20MHz)", others=others))
    f = next(f for f in result.findings if f.data.get("check") == "channel_congestion")
    assert f.data["networks_on_channel"] == 6
    mod, result = _run(_profiler_text(current_channel="149 (5GHz, 80MHz)", others=others))
    assert not any(f.data.get("check") == "channel_congestion" for f in result.findings)


def test_poor_snr():
    mod, result = _run(_profiler_text(signal="-80 dBm / -90 dBm"))
    f = next(f for f in result.findings if f.data.get("check") == "poor_snr")
    assert f.data["snr"] == 10


def test_good_snr():
    mod, result = _run(_profiler_text(signal="-40 dBm / -89 dBm"))
    assert not any(f.data.get("check") == "poor_snr" for f in result.findings)


def test_recommendations_are_quiet_channels_in_own_band():
    others = ["6 (2GHz, 20MHz)"] * 3 + ["1 (2GHz, 20MHz)"]
    mod, result = _run(_profiler_text(current_channel="6 (2GHz, 20MHz)", others=others))
    f = next(f for f in result.findings if f.data.get("check") == "channel_map")
    assert f.data["recommendations"][0] == 11  # nobody on 11


def test_missing_nearby_list_is_reported_not_hidden():
    mod, result = _run(_profiler_text(with_others=False))
    assert any(f.data.get("check") == "scan_failed" for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_connected_without_network_details_is_couldnt_check():
    mod, result = _run(_profiler_text(with_current=False))
    assert result.supported is False and result.unsupported_reason


def test_command_failure_is_couldnt_check():
    mod, result = _run("", returncode=1)
    assert result.supported is False
    import subprocess as sp
    mod, result = _run(error=sp.TimeoutExpired("system_profiler", 45))
    assert result.supported is False


def test_no_wifi_hardware_is_unsupported_not_clean():
    mod, result = _run("Wi-Fi:\n\n")
    assert result.supported is False


def test_fix_is_informational_and_does_not_tell_mac_to_pick_channels():
    mod = _get_module()
    others = ["6 (2GHz, 20MHz)"] * 7
    with patch("subprocess.run", side_effect=_fake_airport_run(_profiler_text(current_channel="6 (2GHz, 20MHz)", others=others, signal="-80 dBm / -90 dBm"))):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded and fix.actions
    assert not any("Preferred Networks" in a.description for a in fix.actions)
