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
    return next(m for m in modules if m.name == "accessibility_check")


_DNE = "\nThe domain/default pair of ({d}, {k}) does not exist\n"


def _fake_defaults_run(
    zoom_enabled=False,
    voiceover_enabled=False,
    reduce_motion=False,
    increase_contrast=False,
    sticky_keys=False,
    slow_keys=False,
    font_smoothing=None,
    mouse_tracking_speed=None,
    trackpad_double_click=None,
    mouse_double_click=None,
    error=None,
    denied=(),
):
    """Mock subprocess.run using the REAL key names on macOS 26.

    `defaults read` prints "... does not exist" on stderr (rc 1) for a key that was
    never changed from its default; the real toggles are:
      com.apple.universalaccess: closeViewZoomedIn, stickyKey, slowKey
      com.apple.Accessibility:   ReduceMotionEnabled, DarkenSystemColors
    VoiceOver is "running" if `pgrep -x VoiceOver` finds it.
    """
    values = {
        ("com.apple.universalaccess", "closeViewZoomedIn"): zoom_enabled,
        ("com.apple.universalaccess", "stickyKey"): sticky_keys,
        ("com.apple.universalaccess", "slowKey"): slow_keys,
        ("com.apple.Accessibility", "ReduceMotionEnabled"): reduce_motion,
        ("com.apple.Accessibility", "DarkenSystemColors"): increase_contrast,
        ("-g", "AppleFontSmoothing"): font_smoothing,
        ("-g", "com.apple.trackpad.scaling"): mouse_tracking_speed,
        ("-g", "com.apple.trackpad.doubleClickThreshold"): trackpad_double_click,
        ("-g", "com.apple.mouse.doubleClickThreshold"): mouse_double_click,
    }

    def fake_run(cmd, **kwargs):
        if error:
            raise error
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = ""
        if cmd[0] == "pgrep":
            result.returncode = 0 if voiceover_enabled else 1
            return result
        assert cmd[:2] == ["defaults", "read"], cmd
        domain, key = cmd[2], cmd[3]
        if domain in denied:
            result.returncode = 1
            result.stderr = "Operation not permitted"
            return result
        v = values.get((domain, key))
        if v is None:
            result.returncode = 1
            result.stderr = _DNE.format(d=domain, k=key)
        elif isinstance(v, bool):
            result.stdout = "1\n" if v else "0\n"
        else:
            result.stdout = f"{v}\n"
        return result

    return fake_run


def test_accessibility_check_discovered():
    """Test that the module is discovered correctly."""
    mod = _get_module()
    assert mod.name == "accessibility_check"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_accessibility_check_all_disabled():
    """Test when all accessibility features are disabled."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_defaults_run()):
        result = mod.check(_make_profile())

    # Should have INFO findings about current settings and suggestions
    assert result.has_issues
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    assert len(info_findings) > 0

    # Should suggest enabling features
    titles = [f.title for f in info_findings]
    assert any("Your accessibility settings" in t for t in titles)


def test_accessibility_check_zoom_enabled():
    """Test when Display Zoom is enabled."""
    mod = _get_module()
    with patch(
        "subprocess.run", side_effect=_fake_defaults_run(zoom_enabled=True)
    ):
        result = mod.check(_make_profile())

    assert result.has_issues
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    # Should still report settings and suggest other features
    assert any("your accessibility settings" in f.title.lower() for f in info_findings)


def test_accessibility_check_voiceover_enabled():
    """Test when VoiceOver is enabled."""
    mod = _get_module()
    with patch(
        "subprocess.run", side_effect=_fake_defaults_run(voiceover_enabled=True)
    ):
        result = mod.check(_make_profile())

    assert result.has_issues
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    assert any("your accessibility settings" in f.title.lower() for f in info_findings)


def test_accessibility_check_reduce_motion_enabled():
    """Test when Reduce Motion is enabled."""
    mod = _get_module()
    with patch(
        "subprocess.run", side_effect=_fake_defaults_run(reduce_motion=True)
    ):
        result = mod.check(_make_profile())

    assert result.has_issues
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    assert len(info_findings) > 0


def test_accessibility_check_increase_contrast_enabled():
    """Test when Increase Contrast is enabled."""
    mod = _get_module()
    with patch(
        "subprocess.run", side_effect=_fake_defaults_run(increase_contrast=True)
    ):
        result = mod.check(_make_profile())

    assert result.has_issues
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    assert len(info_findings) > 0


def test_accessibility_check_with_font_smoothing():
    """Test with font smoothing value."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_defaults_run(font_smoothing=2)):
        result = mod.check(_make_profile())

    assert result.has_issues
    # Should report font smoothing value
    all_descriptions = "\n".join(f.description for f in result.findings)
    assert "Font Smoothing" in all_descriptions


def test_accessibility_check_with_mouse_tracking_speed():
    """Test with mouse tracking speed value."""
    mod = _get_module()
    with patch(
        "subprocess.run", side_effect=_fake_defaults_run(mouse_tracking_speed=2)
    ):
        result = mod.check(_make_profile())

    assert result.has_issues
    all_descriptions = "\n".join(f.description for f in result.findings)
    assert "Mouse Tracking Speed" in all_descriptions


def test_accessibility_check_with_double_click_speeds():
    """Test with double-click speed values."""
    mod = _get_module()
    with patch(
        "subprocess.run",
        side_effect=_fake_defaults_run(
            trackpad_double_click=600, mouse_double_click=600
        ),
    ):
        result = mod.check(_make_profile())

    assert result.has_issues
    all_descriptions = "\n".join(f.description for f in result.findings)
    assert "Double-click" in all_descriptions


def test_accessibility_check_subprocess_error():
    """Test graceful handling of defaults errors."""
    mod = _get_module()
    with patch(
        "subprocess.run", side_effect=_fake_defaults_run(error=OSError("not found"))
    ):
        result = mod.check(_make_profile())

    # Couldn't read anything is not "everything is off"
    assert result.supported is False and result.unsupported_reason


def test_accessibility_check_all_enabled():
    """Test when most accessibility features are enabled."""
    mod = _get_module()
    with patch(
        "subprocess.run",
        side_effect=_fake_defaults_run(
            zoom_enabled=True,
            voiceover_enabled=True,
            reduce_motion=True,
            increase_contrast=True,
            sticky_keys=True,
            slow_keys=True,
        ),
    ):
        result = mod.check(_make_profile())

    assert result.has_issues
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    # Should report summary
    assert any("your accessibility settings" in f.title.lower() for f in info_findings)


def test_accessibility_check_fix_is_informational():
    """Test that fix() is informational and doesn't modify system."""
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_defaults_run()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.AUTO)

    # fix() should succeed but only provide guidance
    assert fix.all_succeeded
    for action in fix.actions:
        # Actions should be informational, suggesting settings
        assert (
            "settings" in action.title.lower()
            or "consider" in action.title.lower()
        )


def test_accessibility_check_real_toggles_are_reported_as_on():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_defaults_run(
        reduce_motion=True, sticky_keys=True, slow_keys=True, increase_contrast=True,
        zoom_enabled=True, voiceover_enabled=True,
    )):
        result = mod.check(_make_profile())
    summary = next(f for f in result.findings if f.data.get("check") == "accessibility_info")
    for label in ("Reduce Motion", "Sticky Keys", "Slow Keys", "Increase Contrast", "Display Zoom", "VoiceOver"):
        assert f"{label}: ENABLED" in summary.description
    assert not any(f.data.get("check", "").startswith("suggest_") for f in result.findings)


def test_accessibility_check_unreadable_setting_is_not_called_off():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_defaults_run(denied=("com.apple.Accessibility",))):
        result = mod.check(_make_profile())
    summary = next(f for f in result.findings if f.data.get("check") == "accessibility_info")
    assert "Reduce Motion: couldn't be read" in summary.description
    assert "Reduce Motion: off" not in summary.description
    assert not any(f.data.get("check") == "suggest_reduce_motion" for f in result.findings)
