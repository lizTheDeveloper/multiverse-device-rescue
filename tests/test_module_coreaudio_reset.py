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
    return next(m for m in modules if m.name == "coreaudio_reset")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# Captured from `system_profiler SPAudioDataType` on macOS 26 (names trimmed):
# devices are 8-space headings under "    Devices:", details at 10 spaces.
REAL_PROFILER = (
    "Audio:\n\n"
    "    Devices:\n\n"
    "        LG ULTRAGEAR:\n\n"
    "          Manufacturer: GSM\n"
    "          Output Channels: 2\n"
    "          Current SampleRate: 48000\n"
    "          Transport: HDMI\n"
    "          Output Source: Default\n\n"
    "        MacBook Pro Microphone:\n\n"
    "          Default Input Device: Yes\n"
    "          Input Channels: 1\n"
    "          Manufacturer: Apple Inc.\n"
    "          Transport: Built-in\n\n"
    "        MacBook Pro Speakers:\n\n"
    "          Default Output Device: Yes\n"
    "          Default System Output Device: Yes\n"
    "          Manufacturer: Apple Inc.\n"
    "          Output Channels: 2\n"
    "          Transport: Built-in\n\n"
    "        ZoomAudioDevice:\n\n"
    "          Input Channels: 2\n"
    "          Output Channels: 2\n"
    "          Transport: Virtual\n"
)
MIC_ONLY = REAL_PROFILER.split("        LG ULTRAGEAR")[0] + (
    "        MacBook Pro Microphone:\n\n          Default Input Device: Yes\n          Input Channels: 1\n"
)


def _fake(profiler=REAL_PROFILER, coreaudiod=True, profiler_rc=0):
    def fake_run(cmd, **kwargs):
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd
        if "pgrep" in cmd_str and "coreaudiod" in cmd_str:
            return _make_subprocess_result(stdout="12345\n" if coreaudiod else "", returncode=0 if coreaudiod else 1)
        if "system_profiler" in cmd_str:
            return _make_subprocess_result(profiler, returncode=profiler_rc)
        return _make_subprocess_result()
    return fake_run


def _fake_run_healthy():
    return _fake()


def _fake_run_coreaudiod_not_running():
    return _fake(coreaudiod=False)


def _fake_run_no_output_devices():
    return _fake(MIC_ONLY)


def _fake_run_multiple_devices():
    return _fake()


def test_coreaudio_reset_discovered():
    """Module should be discoverable"""
    mod = _get_module()
    assert mod.name == "coreaudio_reset"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_coreaudio_reset_healthy():
    """Healthy case: coreaudiod running, devices detected"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy()):
        result = mod.check(_make_profile())
    # Should have findings (devices_info) but no warnings
    assert result.has_issues
    assert any(f.data.get("check") == "devices_info" for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_coreaudio_reset_coreaudiod_not_running():
    """CoreAudio daemon has crashed"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_coreaudiod_not_running()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "coreaudiod_not_running" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_coreaudio_reset_no_output_devices():
    """No output devices detected"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_output_devices()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "no_output_devices" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_real_profiler_output_lists_every_device():
    from importlib import import_module
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake()):
        result = mod.check(_make_profile())
    info = next(f for f in result.findings if f.data.get("check") == "devices_info")
    names = [d["name"] for d in info.data["devices"]]
    assert names == ["LG ULTRAGEAR", "MacBook Pro Microphone", "MacBook Pro Speakers", "ZoomAudioDevice"]
    assert "Devices" not in names
    assert info.data["device_count"] == 4


def test_profiler_failure_is_not_no_speakers():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake("", profiler_rc=1)):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") == "no_output_devices" for f in result.findings)
    assert any(f.data.get("check") == "couldnt_check_devices" for f in result.findings)


def test_coreaudio_reset_multiple_devices():
    """Multiple output devices detected"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_multiple_devices()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "multiple_output_devices" for f in result.findings)
    assert any(f.severity == Severity.INFO for f in result.findings)


def test_coreaudio_reset_fix_is_informational():
    """fix() should be informational and always succeed"""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_coreaudiod_not_running()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have at least one action
    assert len(fix.actions) > 0
