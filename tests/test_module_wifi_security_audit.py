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
        os_version="13.5",
        architecture="arm64",
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "wifi_security_audit")


# Shapes captured on macOS 26.3.1: `system_profiler -json SPAirPortDataType` and
# `networksetup -listpreferredwirelessnetworks en0`. Without Location access macOS
# reports SSIDs as "<redacted>", and `networksetup -getairportnetwork` says
# "You are not associated with an AirPort network." even while connected.
import json


def _profiler(current_mode=None, current_name="<redacted>", connected=True, nearby=()):
    iface = {
        "_name": "en0",
        "spairport_status_information": (
            "spairport_status_connected" if connected else "spairport_status_inactive"),
        "spairport_airport_other_local_wireless_networks": [
            {"_name": n, "spairport_security_mode": m} for n, m in nearby],
    }
    if connected:
        iface["spairport_current_network_information"] = {
            "_name": current_name, "spairport_security_mode": current_mode}
    awdl = {"_name": "awdl0", "spairport_wireless_mac_address": "de:94:0b:42:9e:51"}
    return json.dumps({"SPAirPortDataType": [{"spairport_airport_interfaces": [iface, awdl]}]})


def _saved(*names):
    return "Preferred networks on en0:\n" + "".join(f"\t{n}\n" for n in names)


def _make_run(profiler_output=None, saved_output=None, profiler_rc=0, saved_rc=0):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        r = MagicMock()
        r.returncode = 0
        r.stderr = ""
        r.stdout = ""
        if cmd[0] == "system_profiler":
            r.stdout = profiler_output if profiler_output is not None else _profiler(
                "spairport_security_mode_wpa3_personal")
            r.returncode = profiler_rc
        elif cmd[0] == "networksetup":
            r.stdout = saved_output if saved_output is not None else _saved("HomeNet")
            r.returncode = saved_rc
        return r

    fake_run.calls = calls
    return fake_run


def _check(**kw):
    mod = _get_module()
    fake = _make_run(**kw)
    with patch("subprocess.run", side_effect=fake):
        return mod, mod.check(_make_profile()), fake


def test_module_loads():
    mod = _get_module()
    assert mod.name == "wifi_security_audit"
    assert mod.category == "network"
    assert Platform.DARWIN in mod.platforms


def test_connected_network_is_read_even_when_networksetup_says_not_associated():
    _, result, _ = _check(profiler_output=_profiler("spairport_security_mode_wep"))
    f = next(f for f in result.findings if f.data.get("check") == "wep_connected")
    assert f.severity == Severity.CRITICAL
    assert "<redacted>" not in f.title and "<redacted>" not in f.description


def test_wpa2_is_info_not_a_warning():
    _, result, _ = _check(profiler_output=_profiler("spairport_security_mode_wpa2_personal_mixed"))
    f = next(f for f in result.findings if f.data.get("check") == "wpa2_only")
    assert f.severity == Severity.INFO


def test_wpa3_has_no_security_finding():
    _, result, _ = _check()
    assert not any(f.severity != Severity.INFO for f in result.findings)
    assert "wpa3" not in " ".join(f.title.lower() for f in result.findings if f.severity != Severity.INFO)


def test_open_network_connected_warns():
    _, result, _ = _check(profiler_output=_profiler("spairport_security_mode_none"))
    f = next(f for f in result.findings if f.data.get("check") == "open_network_connected")
    assert f.severity == Severity.WARNING


def test_unreadable_security_type_is_not_called_open_or_safe():
    _, result, _ = _check(profiler_output=_profiler(None))
    assert any(f.data.get("check") == "security_unknown" for f in result.findings)
    assert not any(f.data.get("check") in ("open_network_connected", "wpa2_only") for f in result.findings)


def test_system_profiler_runs_once_not_once_per_saved_network():
    names = [f"Net{i}" for i in range(198)]
    _, result, fake = _check(saved_output=_saved(*names))
    assert sum(1 for c in fake.calls if c[0] == "system_profiler") == 1
    summary = next(f for f in result.findings if f.data.get("check") == "wifi_summary")
    assert summary.data["saved_networks_count"] == 198


def test_saved_weak_network_in_range_is_flagged():
    _, result, _ = _check(
        profiler_output=_profiler("spairport_security_mode_wpa3_personal", nearby=[
            ("OldRouter", "spairport_security_mode_wep"), ("Cafe", "spairport_security_mode_none")]),
        saved_output=_saved("HomeNet", "OldRouter", "Cafe"),
    )
    checks = {f.data.get("check"): f for f in result.findings}
    assert checks["wep_saved"].data["networks"] == ["OldRouter"]
    assert checks["open_saved"].data["networks"] == ["Cafe"]


def test_not_connected_gives_no_current_network_finding():
    _, result, _ = _check(profiler_output=_profiler(connected=False))
    assert not any(f.data.get("check") in ("wep_connected", "open_network_connected") for f in result.findings)


def test_failed_system_profiler_is_not_clean():
    _, result, _ = _check(profiler_rc=1)
    assert result.supported is False
    assert result.unsupported_reason


def test_unreadable_saved_list_is_reported():
    _, result, _ = _check(saved_rc=1)
    assert any(f.code == "network.wifi_security_audit.couldnt_check" for f in result.findings)


def test_every_finding_carries_its_check_code():
    _, result, _ = _check(profiler_output=_profiler("spairport_security_mode_wep"),
                          saved_output=_saved("A"))
    assert all(f.code for f in result.findings)
    mod = _get_module()
    assert {f.code for f in result.findings} <= set(mod.emits_codes)


def test_fix_actions_are_guidance_only():
    mod, result, _ = _check(profiler_output=_profiler("spairport_security_mode_wep"))
    fix = mod.fix(result, Mode.MANUAL)
    assert fix.actions and all(a.risk_level == RiskLevel.SAFE for a in fix.actions)


def test_readable_ssid_open_and_wep_do_not_crash():
    for mode, check in (("spairport_security_mode_none", "open_network_connected"),
                        ("spairport_security_mode_wep", "wep_connected"),
                        ("spairport_security_mode_wpa2_personal", "wpa2_only")):
        _, result, _ = _check(profiler_output=_profiler(mode, current_name="HomeNet"))
        f = next(f for f in result.findings if f.data.get("check") == check)
        assert "'HomeNet'" in f.description or "'HomeNet'" in f.title


def test_hidden_names_mean_saved_networks_not_checked_and_summary_says_so():
    _, result, _ = _check(
        profiler_output=_profiler("spairport_security_mode_wpa3_personal", nearby=[
            ("<redacted>", "spairport_security_mode_none")]),
        saved_output=_saved("A", "B"))
    c = [f for f in result.findings if f.code.endswith("couldnt_check")]
    assert c and "2 saved" in c[0].description
    summary = next(f for f in result.findings if f.data.get("check") == "wifi_summary")
    assert "0 of them" in summary.description


def test_one_hidden_ssid_nearby_does_not_stop_judging_the_others():
    """A nearby network with no name must not disable the saved-network check."""
    import json as _j
    data = _j.loads(_profiler("spairport_security_mode_wpa3_personal", nearby=[
        ("CafeFree", "spairport_security_mode_none")]))
    nets = data["SPAirPortDataType"][0]["spairport_airport_interfaces"][0][
        "spairport_airport_other_local_wireless_networks"]
    nets.insert(0, {"spairport_security_mode": "spairport_security_mode_wpa2_personal"})  # hidden SSID
    _, result, _ = _check(profiler_output=_j.dumps(data), saved_output=_saved("CafeFree", "Home"))
    assert any(f.data.get("check") == "open_saved" and f.data["networks"] == ["CafeFree"]
               for f in result.findings)
    c = next(f for f in result.findings if f.code.endswith("couldnt_check"))
    assert "1 of your 2" in c.description
