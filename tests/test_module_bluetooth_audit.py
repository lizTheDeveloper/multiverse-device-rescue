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
    return next(m for m in modules if m.name == "bluetooth_audit")


# Real `system_profiler SPBluetoothDataType` layout captured on macOS 26.3.1
# (Apple Silicon), names/addresses/serials replaced with examples.
REAL = """Bluetooth:

      Bluetooth Controller:
          Address: 00:11:22:33:44:55
          State: {state}
          Chipset: BCM_4388
          Discoverable: {disc}
          Firmware Version: 23.3.567.4018
          Transport: PCIe
          Vendor ID: 0x004C (Apple)
{sections}"""

NOT_CONNECTED = """      Not Connected:
          Example Watch:
              Address: 00:11:22:33:44:01
          Example Headphones:
              Address: 00:11:22:33:44:02
              Vendor ID: 0x004C
              Case Version: 1.9.4
              Minor Type: Headphones
              Serial Number: SERIAL0001
          Example Keyboard:
              Address: 00:11:22:33:44:03
              Minor Type: Keyboard
"""

CONNECTED = """      Connected:
          Example Mouse:
              Address: 00:11:22:33:44:04
              Minor Type: Mouse
"""


def real(state="On", disc="Off", sections=NOT_CONNECTED):
    return REAL.format(state=state, disc=disc, sections=sections)


def _fake_run(output=None, returncode=0):
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = returncode
        result.stderr = ""
        result.stdout = real() if output is None else output
        return result
    return fake_run


def _check(output=None, returncode=0):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run(output, returncode)):
        return mod, mod.check(_make_profile())


def test_bluetooth_audit_discovered():
    mod = _get_module()
    assert mod.name == "bluetooth_audit"
    assert mod.category == "security"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.DARWIN in mod.platforms


def test_real_output_lists_every_paired_device():
    _, result = _check()
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.severity == Severity.INFO
    assert f.data["device_count"] == 3
    assert f.data["devices"] == ["Example Watch", "Example Headphones", "Example Keyboard"]


def test_connected_and_not_connected_both_counted():
    _, result = _check(real(sections=CONNECTED + NOT_CONNECTED))
    assert result.findings[0].data["device_count"] == 4
    assert "Example Mouse" in result.findings[0].data["devices"]


def test_no_devices_is_clean():
    _, result = _check(real(sections=""))
    assert result.supported
    assert not result.has_issues


def test_discoverable_on_warns():
    _, result = _check(real(disc="On", sections=""))
    assert len(result.findings) == 1
    assert result.findings[0].severity == Severity.WARNING
    assert result.findings[0].data["check"] == "discoverable_state"


def test_discoverable_and_devices():
    _, result = _check(real(disc="On"))
    assert {f.severity for f in result.findings} == {Severity.INFO, Severity.WARNING}


def test_bluetooth_off_is_not_flagged():
    _, result = _check(real(state="Off", sections=""))
    assert not result.has_issues


def test_failed_system_profiler_is_not_clean():
    _, result = _check("", returncode=1)
    assert result.supported is False
    assert result.unsupported_reason


def test_output_without_controller_is_not_clean():
    _, result = _check("Bluetooth:\n\n")
    assert result.supported is False


def test_timeout_is_not_clean():
    import subprocess
    mod = _get_module()
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("system_profiler", 60)):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_fix_discoverable_has_no_invented_command():
    mod, check = _check(real(disc="On", sections=""))
    fix = mod.fix(check, Mode.MANUAL)
    assert len(fix.actions) == 1
    assert "defaults write" not in fix.actions[0].description


def test_fix_paired_devices():
    mod, check = _check()
    fix = mod.fix(check, Mode.MANUAL)
    assert len(fix.actions) == 1
    assert fix.actions[0].risk_level == RiskLevel.SAFE


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.bluetooth_audit.") for c in declared)
