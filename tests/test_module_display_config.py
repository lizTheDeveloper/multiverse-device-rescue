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
    return next(m for m in modules if m.name == "display_config")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# Captured from `system_profiler SPDisplaysDataType` on macOS 26 (Apple M3 Max).
REAL_OUTPUT = """Graphics/Displays:

    Apple M3 Max:

      Chipset Model: Apple M3 Max
      Type: GPU
      Bus: Built-In
      Total Number of Cores: 40
      Vendor: Apple (0x106b)
      Metal Support: Metal 4
      Displays:
        Color LCD:
          Display Type: Built-in Liquid Retina XDR Display
          Resolution: 3024 x 1964 Retina
          Main Display: Yes
          Mirror: Off
          Online: Yes
          Automatically Adjust Brightness: Yes
          Connection Type: Internal
        LG ULTRAGEAR:
          Resolution: 2560 x 1440 (QHD/WQHD - Wide Quad High Definition)
          UI Looks like: 2560 x 1440 @ 120.00Hz
          Mirror: Off
          Online: Yes
          Rotation: Supported
"""

SCALED = REAL_OUTPUT.replace(
    "          Resolution: 3024 x 1964 Retina\n",
    "          Resolution: 3024 x 1964 Retina\n          UI Looks like: 1800 x 1169 @ 120.00Hz\n",
)


def _fake(out, rc=0):
    return lambda cmd, **kw: _make_subprocess_result(out, returncode=rc)


def test_display_config_discovered():
    mod = _get_module()
    assert mod.name == "display_config"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_real_output_finds_both_displays():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake(REAL_OUTPUT)):
        result = mod.check(_make_profile())
    info = next(f for f in result.findings if f.data.get("check") == "display_list")
    assert info.data["count"] == 2
    assert [d["name"] for d in info.data["displays"]] == ["Color LCD", "LG ULTRAGEAR"]
    assert not any(f.data.get("check") == "no_display_info" for f in result.findings)
    assert not any(f.data.get("check") == "scaled_resolution" for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_scaled_setting_is_info_not_warning():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake(SCALED)):
        result = mod.check(_make_profile())
    scaled = [f for f in result.findings if f.data.get("check") == "scaled_resolution"]
    assert len(scaled) == 1 and scaled[0].severity == Severity.INFO


def test_failed_report_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake("", rc=1)):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_display_config_fix_is_informational():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake(SCALED)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert len(fix.actions) > 0


def test_scaled_note_does_not_imply_the_person_changed_a_default():
    # MacBook Air-style panels: the default "looks like" is not half the native width.
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake(SCALED)):
        result = mod.check(_make_profile())
    note = next(f for f in result.findings if f.data.get("check") == "scaled_resolution")
    assert "Default" not in note.description and "choice" not in note.description
    assert "drawn at a scaled size" in note.description
