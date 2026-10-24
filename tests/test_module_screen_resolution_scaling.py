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
        ram_bytes=8 * 1024**3,  # 8 GB
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "screen_resolution_scaling")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# Real `system_profiler SPDisplaysDataType` shape on macOS 26 (names/serials redacted):
#   Displays:
#     Color LCD:
#       Resolution: 3024 x 1964 Retina          <- panel pixels; no "UI Looks like" line
#     LG ULTRAGEAR:
#       Resolution: 2560 x 1440 (QHD/WQHD - Wide Quad High Definition)
#       UI Looks like: 2560 x 1440 @ 120.00Hz
APPLE_SILICON = (
    "Graphics/Displays:\n\n"
    "    Apple M3 Max:\n\n"
    "      Chipset Model: Apple M3 Max\n"
    "      Type: GPU\n"
    "      Bus: Built-In\n"
    "      Displays:\n"
    "        Color LCD:\n"
    "          Display Type: Built-in Liquid Retina XDR Display\n"
    "          Resolution: 3024 x 1964 Retina\n"
    "          Main Display: Yes\n"
    "          Mirror: Off\n"
    "          Online: Yes\n"
    "        LG ULTRAGEAR:\n"
    "          Resolution: 2560 x 1440 (QHD/WQHD - Wide Quad High Definition)\n"
    "          UI Looks like: 2560 x 1440 @ 120.00Hz\n"
    "          Mirror: Off\n"
)

INTEL_SCALED = (
    "Graphics/Displays:\n\n"
    "    Intel Iris Plus Graphics:\n\n"
    "      Chipset Model: Intel Iris Plus Graphics\n"
    "      Type: GPU\n"
    "      Displays:\n"
    "        Color LCD:\n"
    "          Display Type: Built-in Retina LCD\n"
    "          Resolution: 2560 x 1600 Retina\n"
    "          UI Looks like: 1680 x 1050 @ 60.00Hz\n"
)

INTEL_DEFAULT = INTEL_SCALED.replace("1680 x 1050", "1280 x 800")


def _run_with(output, returncode=0):
    def fake_run(cmd, **kwargs):
        return _make_subprocess_result(output, returncode=returncode)
    return fake_run


def _check(output, returncode=0):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_run_with(output, returncode)):
        return mod, mod.check(_make_profile())


def test_screen_resolution_module_discovered():
    modules_dir = Path(__file__).parent.parent / "modules"
    assert "screen_resolution_scaling" in [m.name for m in discover_modules(modules_dir)]


def test_screen_resolution_module_metadata():
    mod = _get_module()
    assert mod.name == "screen_resolution_scaling"
    assert mod.category == "performance"
    assert mod.platforms == [Platform.DARWIN]
    assert mod.risk_level == RiskLevel.SAFE


def test_apple_silicon_native_and_scaling_are_read():
    _, r = _check(APPLE_SILICON)
    info = [f for f in r.findings if f.data["check"] == "display_info"]
    assert len(info) == 2
    builtin, external = info
    assert builtin.data["native_resolution"] == "3024x1964"
    assert external.data["native_resolution"] == "2560x1440"
    assert external.data["scaling_mode"] == "Default"
    for f in info:
        assert "Unknown" not in f.description
    assert all(f.severity == Severity.INFO for f in r.findings)


def test_apple_silicon_never_gets_integrated_gpu_scaling_advice():
    scaled = APPLE_SILICON.replace("2560 x 1440 @ 120.00Hz", "1920 x 1080 @ 120.00Hz")
    _, r = _check(scaled)
    assert not [f for f in r.findings if f.data["check"] == "scaled_with_integrated_gpu"]


def test_intel_scaled_retina_is_reported_as_info():
    _, r = _check(INTEL_SCALED)
    f = [x for x in r.findings if x.data["check"] == "scaled_with_integrated_gpu"]
    assert len(f) == 1 and f[0].severity == Severity.INFO
    assert f[0].data["resolution"] == "1680x1050"
    assert f[0].data["native_resolution"] == "2560x1600"


def test_intel_retina_default_is_not_scaled():
    _, r = _check(INTEL_DEFAULT)
    assert not [x for x in r.findings if x.data["check"] == "scaled_with_integrated_gpu"]


def test_unreadable_is_unsupported_not_clean():
    _, r = _check("", returncode=1)
    assert r.supported is False and r.unsupported_reason


def test_fix_is_informational():
    mod, r = _check(INTEL_SCALED)
    fix = mod.fix(r, Mode.AUTO)
    assert fix.all_succeeded and len(fix.actions) > 0
    assert all("Unknown" not in a.description for a in fix.actions)


def test_report():
    mod, r = _check(APPLE_SILICON)
    assert "screen_resolution_scaling" in mod.report(r)
