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
    return next(m for m in modules if m.name == "usb_devices_check")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# Fixtures follow the real `system_profiler SPUSBHostDataType` layout on macOS 26
# (Key: value lines under an indented 'Name:' header); serials/IDs are placeholders.

def _fake_run_no_devices():
    """No USB devices connected (buses only)"""

    def fake_run(cmd, **kwargs):
        output = 'USB:\n\n    USB 3.1 Bus:\n\n      Location ID: 0x00000000\n      Connection Type: Built-in\n      Driver: AppleT8122USBXHCI\n\n'
        return _make_subprocess_result(output)

    return fake_run


def _fake_run_single_device():
    """Single USB 3.0 device connected"""

    def fake_run(cmd, **kwargs):
        output = 'USB:\n\n    USB 3.1 Bus:\n\n      Location ID: 0x00000000\n      Connection Type: Built-in\n      Driver: AppleT8122USBXHCI\n\n        USB3.0 Flash Drive:\n\n          Location ID: 0x00200000\n          Connection Type: Removable\n          Manufacturer: Kingston\n          Serial Number: Not Provided\n          Link Speed: 5 Gb/s\n          USB Vendor ID: 0x1234\n          USB Product ID: 0x5678\n          USB Product Version: 0x0100\n          Power Allocated: 0.5 W (100 mA)\n\n'
        return _make_subprocess_result(output)

    return fake_run


def _fake_run_hub_overloaded():
    """USB hub with 6 devices (exceeds 4 device limit)"""

    def fake_run(cmd, **kwargs):
        output = 'USB:\n\n    USB 3.1 Bus:\n\n      Location ID: 0x00000000\n      Connection Type: Built-in\n      Driver: AppleT8122USBXHCI\n\n        USB3.2 Hub:\n\n          Location ID: 0x00200000\n          Connection Type: Removable\n          Manufacturer: GenesysLogic\n          Serial Number: Not Provided\n          Link Speed: 5 Gb/s\n          USB Vendor ID: 0x1234\n          USB Product ID: 0x5678\n          USB Product Version: 0x0100\n\n            Flash Drive:\n\n              Location ID: 0x00211000\n              Connection Type: Removable\n              Manufacturer: Kingston\n              Serial Number: Not Provided\n              Link Speed: 5 Gb/s\n              USB Vendor ID: 0x1234\n              USB Product ID: 0x5678\n              USB Product Version: 0x0100\n\n            External Drive:\n\n              Location ID: 0x00212000\n              Connection Type: Removable\n              Manufacturer: Seagate\n              Serial Number: Not Provided\n              Link Speed: 5 Gb/s\n              USB Vendor ID: 0x1234\n              USB Product ID: 0x5678\n              USB Product Version: 0x0100\n\n            USB Mouse:\n\n              Location ID: 0x00213000\n              Connection Type: Removable\n              Manufacturer: Logitech\n              Serial Number: Not Provided\n              Link Speed: 12 Mb/s\n              USB Vendor ID: 0x1234\n              USB Product ID: 0x5678\n              USB Product Version: 0x0100\n\n            USB Keyboard:\n\n              Location ID: 0x00214000\n              Connection Type: Removable\n              Manufacturer: Apple\n              Serial Number: Not Provided\n              Link Speed: 12 Mb/s\n              USB Vendor ID: 0x1234\n              USB Product ID: 0x5678\n              USB Product Version: 0x0100\n\n            Card Reader:\n\n              Location ID: 0x00215000\n              Connection Type: Removable\n              Manufacturer: Anker\n              Serial Number: Not Provided\n              Link Speed: 5 Gb/s\n              USB Vendor ID: 0x1234\n              USB Product ID: 0x5678\n              USB Product Version: 0x0100\n\n            Printer:\n\n              Location ID: 0x00216000\n              Connection Type: Removable\n              Manufacturer: Canon\n              Serial Number: Not Provided\n              Link Speed: 480 Mb/s\n              USB Vendor ID: 0x1234\n              USB Product ID: 0x5678\n              USB Product Version: 0x0100\n\n'
        return _make_subprocess_result(output)

    return fake_run


def _fake_run_usb2_and_high_power():
    """USB 2.0 device and high-power device"""

    def fake_run(cmd, **kwargs):
        output = 'USB:\n\n    USB 3.1 Bus:\n\n      Location ID: 0x00000000\n      Connection Type: Built-in\n      Driver: AppleT8122USBXHCI\n\n        USB 2.0 Hub:\n\n          Location ID: 0x00200000\n          Connection Type: Removable\n          Manufacturer: Generic\n          Serial Number: Not Provided\n          Link Speed: 480 Mb/s\n          USB Vendor ID: 0x1234\n          USB Product ID: 0x5678\n          USB Product Version: 0x0100\n\n            Old Camera:\n\n              Location ID: 0x00210000\n              Connection Type: Removable\n              Manufacturer: Canon\n              Serial Number: Not Provided\n              Link Speed: 480 Mb/s\n              USB Vendor ID: 0x1234\n              USB Product ID: 0x5678\n              USB Product Version: 0x0100\n\n        External SSD:\n\n          Location ID: 0x00300000\n          Connection Type: Removable\n          Manufacturer: Samsung\n          Serial Number: Not Provided\n          Link Speed: 5 Gb/s\n          USB Vendor ID: 0x1234\n          USB Product ID: 0x5678\n          USB Product Version: 0x0100\n          Power Allocated: 4.5 W (900 mA)\n\n'
        return _make_subprocess_result(output)

    return fake_run


def _fake_run_device_error():
    """Device in error state"""

    def fake_run(cmd, **kwargs):
        output = 'USB:\n\n    USB 3.1 Bus:\n\n      Location ID: 0x00000000\n      Connection Type: Built-in\n      Driver: AppleT8122USBXHCI\n\n        Unknown Device (Error):\n\n          Location ID: 0x00200000\n          Connection Type: Removable\n          Manufacturer: Unknown\n          Serial Number: Not Provided\n          Link Speed: 12 Mb/s\n          USB Vendor ID: 0x1234\n          USB Product ID: 0x5678\n          USB Product Version: 0x0100\n          Status: Device not recognized\n\n'
        return _make_subprocess_result(output)

    return fake_run


def _fake_run_profiler_error():
    """system_profiler fails"""

    def fake_run(cmd, **kwargs):
        return _make_subprocess_result("", "Error", 1)

    return fake_run


def test_usb_devices_check_discovered():
    mod = _get_module()
    assert mod.name == "usb_devices_check"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_usb_devices_check_no_devices():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_devices()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "no_devices" for f in result.findings)


def test_usb_devices_check_single_device():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_single_device()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "device_list" for f in result.findings)
    assert any(f.severity == Severity.INFO for f in result.findings)


def test_usb_devices_check_hub_overloaded():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_hub_overloaded()):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have both device list and hub overload warnings
    assert any(f.data.get("check") == "device_list" for f in result.findings)
    assert any(f.data.get("check") == "hub_overload" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_usb_devices_check_usb2_devices():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_usb2_and_high_power()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "usb2_devices" for f in result.findings)
    assert any(f.data.get("check") == "high_power_device" for f in result.findings)


def test_usb_devices_check_high_power_device():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_usb2_and_high_power()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(
        f.data.get("check") == "high_power_device" and f.data.get("power_required") >= 400
        for f in result.findings
    )


def test_usb_devices_check_device_error():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_device_error()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(
        f.data.get("check") == "device_error" for f in result.findings
    )
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_usb_devices_check_profiler_error():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_profiler_error()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "profiler_error" for f in result.findings)


def test_usb_devices_check_fix_is_informational():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_hub_overloaded()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have at least one action
    assert len(fix.actions) > 0


def test_macos_26_empty_legacy_report_falls_back_to_the_host_report():
    # Real: on macOS 26 `system_profiler SPUSBDataType` prints nothing (exit 0)
    # while SPUSBHostDataType lists the devices.
    mod = _get_module()
    host = _fake_run_single_device()

    def fake_run(cmd, **kwargs):
        if cmd[-1] == "SPUSBDataType":
            return _make_subprocess_result("")
        return host(cmd, **kwargs)

    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert any(f.data.get("check") == "device_list" for f in result.findings)
    assert not any(f.data.get("check") == "profiler_error" for f in result.findings)


def test_nested_hubs_count_only_their_own_direct_devices():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_hub_overloaded()):
        result = mod.check(_make_profile())
    overload = [f for f in result.findings if f.data.get("check") == "hub_overload"]
    assert [f.data["device_count"] for f in overload] == [6]


def test_a_device_whose_name_ends_in_bus_is_still_listed():
    mod = _get_module()
    output = _fake_run_single_device()(["x"])  # reuse the real-format bus header
    text = output.stdout.replace("USB3.0 Flash Drive:", "Audio Bus:")
    with patch("subprocess.run", side_effect=lambda cmd, **kw: _make_subprocess_result(text)):
        result = mod.check(_make_profile())
    listed = [f for f in result.findings if f.data.get("check") == "device_list"]
    assert listed and listed[0].data["device_count"] == 1
