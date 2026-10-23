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
    return next(m for m in modules if m.name == "display_issues")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# Trimmed real `system_profiler SPDisplaysDataType` output (macOS 26, Apple silicon).
REAL_DISPLAYS = """Graphics/Displays:

    Apple M3 Max:

      Chipset Model: Apple M3 Max
      Type: GPU
      Bus: Built-In
      Displays:
        Color LCD:
          Display Type: Built-in Liquid Retina XDR Display
          Resolution: 3024 x 1964 Retina
          Main Display: Yes
          Mirror: Off
          Online: Yes
          Connection Type: Internal
        LG ULTRAGEAR:
          Resolution: 2560 x 1440 (QHD/WQHD - Wide Quad High Definition)
          UI Looks like: 2560 x 1440 @ 120.00Hz
          Mirror: Off
          Online: Yes
          Rotation: Supported
"""


def _run(out=REAL_DISPLAYS, rc=0):
    def fake_run(cmd, **kwargs):
        if cmd[0] == "system_profiler":
            return _make_subprocess_result(stdout=out, returncode=rc)
        return _make_subprocess_result(returncode=1)
    return fake_run


def _check(out=REAL_DISPLAYS, rc=0):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_run(out, rc)):
        return mod.check(_make_profile())


def test_display_issues_discovered():
    mod = _get_module()
    assert mod.name == "display_issues"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_real_output_finds_both_displays():
    result = _check()
    cfg = next(f for f in result.findings if f.data.get("check") == "display_config")
    assert [d["name"] for d in cfg.data["displays"]] == ["Color LCD", "LG ULTRAGEAR"]
    assert cfg.data["count"] == 2
    assert "Unknown" not in cfg.description


def test_real_output_no_false_warnings():
    result = _check()
    assert not any(f.severity == Severity.WARNING for f in result.findings)
    assert not any(f.data.get("check") == "scaled_non_retina" for f in result.findings)


def test_real_output_external_monitor_refresh_rate_from_ui_looks_like():
    result = _check()
    ext = [f for f in result.findings if f.data.get("check") == "external_monitor"]
    assert [f.data["display"] for f in ext] == ["LG ULTRAGEAR"]
    assert ext[0].data["refresh_rate"] == "120.00 Hz"


def test_mirror_on_is_reported():
    out = REAL_DISPLAYS.replace("Mirror: Off\n          Online: Yes\n          Rotation", "Mirror: On\n          Online: Yes\n          Rotation")
    result = _check(out)
    f = next(f for f in result.findings if f.data.get("check") == "mirroring_enabled")
    assert f.data["mirrored_displays"] == ["LG ULTRAGEAR"]


def test_scaled_non_retina_is_flagged_but_2x_hidpi_is_not():
    scaled = REAL_DISPLAYS.replace("UI Looks like: 2560 x 1440", "UI Looks like: 1920 x 1080")
    assert any(f.data.get("check") == "scaled_non_retina" for f in _check(scaled).findings)
    hidpi = REAL_DISPLAYS.replace("2560 x 1440 (QHD", "3840 x 2160 (4K").replace("UI Looks like: 2560 x 1440", "UI Looks like: 1920 x 1080")
    assert not any(f.data.get("check") == "scaled_non_retina" for f in _check(hidpi).findings)


def test_no_display_info_is_unsupported_not_clean():
    for kw in ({"out": ""}, {"rc": 1}):
        result = _check(**kw)
        assert result.supported is False and result.unsupported_reason


def test_display_issues_fix_is_informational():
    mod = _get_module()
    scaled = REAL_DISPLAYS.replace("UI Looks like: 2560 x 1440", "UI Looks like: 1920 x 1080")
    with patch("subprocess.run", side_effect=_run(scaled)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert len(fix.actions) > 0
