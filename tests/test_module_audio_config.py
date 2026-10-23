import sys
from pathlib import Path
import re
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
    return next(m for m in modules if m.name == "audio_config")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# Trimmed real `system_profiler SPAudioDataType` output (macOS 26), names generic.
REAL_AUDIO = """Audio:

    Devices:

        Monitor:

          Manufacturer: GSM
          Output Channels: 2
          Current SampleRate: 48000
          Transport: HDMI
          Output Source: Default

        USB Mic:

          Input Channels: 2
          Manufacturer: Kingston
          Current SampleRate: 48000
          Transport: USB
          Input Source: Default

        MacBook Pro Speakers:

          Default Output Device: Yes
          Default System Output Device: Yes
          Manufacturer: Apple Inc.
          Output Channels: 2
          Current SampleRate: 48000
          Transport: Built-in
          Output Source: MacBook Pro Speakers

        Virtual Audio:

          Input Channels: 2
          Manufacturer: EMEET
          Output Channels: 2
          Transport: Virtual
"""


def _run(volume_text="output volume:75, input volume:76, alert volume:100, output muted:false",
         audio=REAL_AUDIO, osascript_rc=0, profiler_rc=0):
    def fake_run(cmd, **kwargs):
        if cmd[0] == "system_profiler":
            return _make_subprocess_result(audio, returncode=profiler_rc)
        if cmd[0] == "osascript":
            return _make_subprocess_result(volume_text + "\n", returncode=osascript_rc)
        return _make_subprocess_result("", returncode=1)
    return fake_run


def _check(**kw):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_run(**kw)):
        return mod.check(_make_profile())


def test_audio_config_discovered():
    mod = _get_module()
    assert mod.name == "audio_config"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_real_output_lists_real_devices_not_the_devices_heading():
    result = _check()
    info = next(f for f in result.findings if f.data.get("check") == "devices_info")
    names = [d["name"] for d in info.data["devices"]]
    assert names == ["Monitor", "USB Mic", "MacBook Pro Speakers", "Virtual Audio"]
    assert "Devices" not in names
    assert info.data["device_count"] == 4
    types = {d["name"]: d["type"] for d in info.data["devices"]}
    assert types == {"Monitor": "output", "USB Mic": "input",
                     "MacBook Pro Speakers": "output", "Virtual Audio": "both"}


def test_healthy_has_no_warning():
    result = _check()
    assert not any(f.severity == Severity.WARNING for f in result.findings)
    assert [f.data["check"] for f in result.findings] == ["devices_info"]


def test_muted_uses_real_osascript_output():
    result = _check(volume_text="output volume:50, input volume:76, alert volume:100, output muted:true")
    f = next(f for f in result.findings if f.data.get("check") == "audio_muted")
    assert f.severity == Severity.INFO  # a muted Mac is the person's choice, not a danger


def test_low_volume():
    result = _check(volume_text="output volume:5, input volume:76, alert volume:100, output muted:false")
    f = next(f for f in result.findings if f.data.get("check") == "volume_low")
    assert f.data["volume_percent"] == 5


def test_volume_unreadable_is_not_reported_as_muted_or_low():
    result = _check(osascript_rc=1, volume_text="")
    assert not any(f.data.get("check") in ("audio_muted", "volume_low") for f in result.findings)


def test_no_devices_is_unsupported_not_clean():
    for kw in ({"audio": ""}, {"audio": "Audio:\n\n", }, {"profiler_rc": 1}):
        result = _check(**kw)
        assert result.supported is False and result.unsupported_reason


def test_audio_config_fix_is_informational():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_run(volume_text="output volume:50, input volume:1, alert volume:1, output muted:true")):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert len(fix.actions) > 0
