import sys
from pathlib import Path
from unittest.mock import patch, MagicMock
import plistlib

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
    return next(m for m in modules if m.name == "pram_nvram_check")


def _make_nvram_plist(audio_volume=None, crash_indicators=None):
    """Create a mock NVRAM plist output."""
    nvram_dict = {}
    if audio_volume:
        nvram_dict["SystemAudioVolume"] = audio_volume
    if crash_indicators:
        for indicator in crash_indicators:
            nvram_dict[indicator] = b"1"
    return plistlib.dumps(nvram_dict)


def _fake_run_normal_nvram():
    """Mock subprocess for normal NVRAM state."""

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""

        if isinstance(cmd, list):
            cmd_str = cmd[0]
        else:
            cmd_str = cmd

        if "bless" in cmd_str:
            result.stdout = "/dev/disk0s1\n"
        elif "nvram" in cmd_str:
            if "-xp" in cmd:
                # Return plist with normal settings
                nvram_dict = {"SystemAudioVolume": "50"}
                result.stdout = plistlib.dumps(nvram_dict).decode()
            else:
                # boot-args query
                result.stdout = "boot-args\t\n"

        return result

    return fake_run


def _fake_run_no_startup_disk():
    """Mock subprocess for missing startup disk."""

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""

        if isinstance(cmd, list):
            cmd_str = cmd[0]
        else:
            cmd_str = cmd

        if "bless" in cmd_str:
            result.stdout = ""
        elif "nvram" in cmd_str:
            if "-xp" in cmd:
                nvram_dict = {"SystemAudioVolume": "50"}
                result.stdout = plistlib.dumps(nvram_dict).decode()
            else:
                result.stdout = "boot-args\t\n"

        return result

    return fake_run


def _fake_run_unusual_boot_args():
    """Mock subprocess for unusual boot arguments."""

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""

        if isinstance(cmd, list):
            cmd_str = cmd[0]
        else:
            cmd_str = cmd

        if "bless" in cmd_str:
            result.stdout = "/dev/disk0s1\n"
        elif "nvram" in cmd_str:
            if "-xp" in cmd:
                nvram_dict = {"SystemAudioVolume": "50"}
                result.stdout = plistlib.dumps(nvram_dict).decode()
            else:
                result.stdout = "boot-args\tamfi_get_out_of_my_way=0x1 -v\n"

        return result

    return fake_run


def _fake_run_with_crash_indicators():
    """Mock subprocess with crash indicators."""

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""

        if isinstance(cmd, list):
            cmd_str = cmd[0]
        else:
            cmd_str = cmd

        if "bless" in cmd_str:
            result.stdout = "/dev/disk0s1\n"
        elif "nvram" in cmd_str:
            if "-xp" in cmd:
                nvram_dict = {
                    "SystemAudioVolume": "50",
                    "panic-action": b"1",
                }
                result.stdout = plistlib.dumps(nvram_dict).decode()
            else:
                result.stdout = "boot-args\t\n"

        return result

    return fake_run


def test_pram_nvram_check_discovered():
    mod = _get_module()
    assert mod.name == "pram_nvram_check"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_pram_nvram_check_normal():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_normal_nvram()):
        result = mod.check(_make_profile())
    # Should have findings but no critical issues
    assert result.has_issues is False or all(f.severity != Severity.CRITICAL for f in result.findings)


def test_pram_nvram_check_no_startup_disk():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_startup_disk()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "startup_disk_not_set" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_pram_nvram_check_unusual_boot_args():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_unusual_boot_args()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "unusual_boot_args" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_pram_nvram_check_crash_indicators():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_with_crash_indicators()):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.data.get("check") == "crash_indicators" for f in result.findings)


def test_pram_nvram_check_fix_no_startup_disk():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_startup_disk()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert any(a.title == "Set startup disk" for a in fix.actions)
    assert all(a.success for a in fix.actions)


def test_pram_nvram_check_fix_unusual_boot_args():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_unusual_boot_args()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert any(a.title == "Clear the startup flags" for a in fix.actions)
    assert not any("Apple Silicon" not in a.description and "Command + Option" in a.description for a in fix.actions)
    assert all(a.success for a in fix.actions)


def _nvram_run(boot_rc, boot_out="", boot_err=""):
    def fake_run(cmd, **kwargs):
        r = MagicMock()
        r.returncode = 0
        r.stderr = ""
        r.stdout = ""
        if cmd[0] == "bless":
            r.stdout = "/dev/disk3s1\n"
        elif cmd[0] == "nvram" and "boot-args" in cmd:
            r.returncode = boot_rc
            r.stdout = boot_out
            r.stderr = boot_err
        return r
    return fake_run


def test_dev_flags_alone_are_info_not_warning():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_nvram_run(0, "boot-args\t-v debug=0x144\n")):
        result = mod.check(_make_profile())
    dev = [f for f in result.findings if f.data.get("check") == "dev_boot_args"]
    assert len(dev) == 1 and dev[0].severity == Severity.INFO
    assert not [f for f in result.findings if f.severity == Severity.WARNING]


def test_boot_args_not_set_is_normal():
    # Real: `nvram boot-args` when unset exits 1 with this message on stderr.
    err = "nvram: Error getting variable - 'boot-args': (iokit/common) data was not found\n"
    mod = _get_module()
    with patch("subprocess.run", side_effect=_nvram_run(1, "", err)):
        result = mod.check(_make_profile())
    assert any(f.data.get("check") == "boot_args_normal" for f in result.findings)


def test_boot_args_unreadable_is_not_normal():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_nvram_run(1, "", "nvram: permission denied\n")):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") == "boot_args_normal" for f in result.findings)
    assert any(f.data.get("what") == "boot_args" for f in result.findings)


def test_no_binary_audio_volume_in_output():
    # Real NVRAM value: SystemAudioVolume is the raw byte 0x80.
    mod = _get_module()
    base = _nvram_run(1, "", "data was not found")

    def fake(cmd, **kw):
        if cmd[0] == "nvram" and "-xp" in cmd:
            r = MagicMock(); r.returncode = 0; r.stderr = ""
            r.stdout = plistlib.dumps({"SystemAudioVolume": b"\x80", "efi-boot-device": b"\x00\x01"}).decode()
            return r
        return base(cmd, **kw)
    with patch("subprocess.run", side_effect=fake):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") == "audio_volume" for f in result.findings)
    for f in result.findings:
        assert f.description.isprintable() or "\n" in f.description
        assert "SystemAudioVolume" not in f.description
