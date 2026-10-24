import json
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
    return next(m for m in modules if m.name == "browser_extension_audit")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


def test_module_discovered():
    """Test that the module is discovered and has correct metadata."""
    mod = _get_module()
    assert mod.name == "browser_extension_audit"
    assert mod.category == "security"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.DARWIN in mod.platforms


def test_no_extensions():
    """Test case: no browser extensions installed."""
    mod = _get_module()

    # Mock all path operations to return empty
    def mock_exists(self):
        return False

    def mock_iterdir(self):
        return []

    with patch.object(Path, "exists", mock_exists):
        with patch.object(Path, "iterdir", mock_iterdir):
            with patch("subprocess.run", return_value=_make_subprocess_result()):
                result = mod.check(_make_profile())

    assert not result.has_issues


def test_malicious_extension_list():
    """Test case: malicious extension list includes known malware."""
    mod = _get_module()
    assert "superfish" in mod.MALICIOUS_EXTENSIONS
    assert "babylon" in mod.MALICIOUS_EXTENSIONS
    assert "conduit" in mod.MALICIOUS_EXTENSIONS


def test_adware_extension_list():
    """Test case: adware extension list includes known PUP."""
    mod = _get_module()
    adware = mod.ADWARE_EXTENSIONS
    assert "hola" in adware or "hola vpn" in adware
    assert "wot" in adware or "web of trust" in adware
    assert "ask" in str(adware).lower() or any("ask" in ext.lower() for ext in adware)


def test_dangerous_permissions_defined():
    """Test case: dangerous permissions list is properly defined."""
    mod = _get_module()
    dangerous = mod.DANGEROUS_PERMISSIONS
    assert "all_urls" in dangerous
    assert "webRequest" in dangerous or "webRequestBlocking" in dangerous
    assert "cookies" in dangerous
    assert "tabs" in dangerous


def test_check_returns_check_result():
    """Test that check() returns a CheckResult object."""
    mod = _get_module()

    def mock_exists(self):
        return False

    def mock_iterdir(self):
        return []

    with patch.object(Path, "exists", mock_exists):
        with patch.object(Path, "iterdir", mock_iterdir):
            with patch("subprocess.run", return_value=_make_subprocess_result()):
                result = mod.check(_make_profile())

    from rescue.models import CheckResult
    assert isinstance(result, CheckResult)
    assert result.module_name == mod.name


def test_fix_returns_fix_result():
    """Test that fix() returns a FixResult."""
    mod = _get_module()
    from rescue.models import CheckResult, FixResult

    check_result = CheckResult(module_name=mod.name, findings=[])
    fix_result = mod.fix(check_result, Mode.MANUAL)

    assert isinstance(fix_result, FixResult)
    assert fix_result.module_name == mod.name


def test_chrome_extensions_scan_method():
    """Test that _scan_chrome_extensions handles missing directory gracefully."""
    mod = _get_module()

    def mock_exists(self):
        return False

    with patch.object(Path, "exists", mock_exists):
        result = mod._scan_chrome_extensions()

    assert isinstance(result, dict)
    assert len(result) == 0


def test_firefox_extensions_scan_method():
    """Test that _scan_firefox_extensions handles missing directory gracefully."""
    mod = _get_module()

    def mock_exists(self):
        return False

    with patch.object(Path, "exists", mock_exists):
        result = mod._scan_firefox_extensions()

    assert isinstance(result, dict)
    assert len(result) == 0


def test_safari_extensions_scan_method():
    """Test that _scan_safari_extensions handles pluginkit errors gracefully."""
    mod = _get_module()

    # pluginkit returns error
    def mock_subprocess_run(cmd, **kwargs):
        return _make_subprocess_result(returncode=1)

    with patch("subprocess.run", side_effect=mock_subprocess_run):
        result = mod._scan_safari_extensions()

    assert isinstance(result, dict)
    assert len(result) == 0


def test_format_extensions_list():
    """Test that _format_extensions_list formats extensions correctly."""
    mod = _get_module()

    extension_info = {
        "Chrome: Extension 1": {"browser": "Chrome", "permissions": ["tabs", "scripting"]},
        "Firefox: Extension 2": {"browser": "Firefox", "permissions": []},
    }

    formatted = mod._format_extensions_list(extension_info)

    assert "Extension 1" in formatted
    assert "Extension 2" in formatted
    assert "tabs" in formatted


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.browser_extension_audit.") for c in declared)


# --- real-layout tests --------------------------------------------------------

import json as _json


def _chromium_ext(root, browser_rel, profile, ext_id, manifest, locales=None):
    d = root / "Library" / "Application Support" / browser_rel / profile / "Extensions" / ext_id / "1.0_0"
    d.mkdir(parents=True)
    (d / "manifest.json").write_text(_json.dumps(manifest))
    for loc, msgs in (locales or {}).items():
        (d / "_locales" / loc).mkdir(parents=True)
        (d / "_locales" / loc / "messages.json").write_text(_json.dumps(msgs))


def test_every_chrome_profile_and_other_chromium_browsers_are_scanned(tmp_path):
    """Real Mac: Chrome had 9 profiles (only 'Default' was scanned), plus Brave."""
    _chromium_ext(tmp_path, "Google/Chrome", "Default", "a" * 32, {"name": "One"})
    _chromium_ext(tmp_path, "Google/Chrome", "Profile 6", "b" * 32, {"name": "Two"})
    _chromium_ext(tmp_path, "Google/Chrome", "Profile 7", "b" * 32, {"name": "Two"})  # same ext, other profile
    _chromium_ext(tmp_path, "BraveSoftware/Brave-Browser", "Profile 2", "c" * 32, {"name": "Three"})
    mod = _get_module()
    with patch.object(Path, "home", return_value=tmp_path):
        found = mod._scan_chromium_extensions()
    assert {e["name"] for e in found["Chrome"].values()} == {"One", "Two"}
    assert [e["name"] for e in found["Brave"].values()] == ["Three"]


def test_msg_placeholder_names_are_resolved(tmp_path):
    """Real manifests say name '__MSG_extName__'; the real name is in _locales."""
    _chromium_ext(
        tmp_path, "Google/Chrome", "Default", "d" * 32,
        {"name": "__MSG_extName__", "default_locale": "en_US"},
        locales={"en_US": {"extName": {"message": "Example Notes"}}},
    )
    _chromium_ext(tmp_path, "Google/Chrome", "Default", "e" * 32,
                  {"name": "__MSG_gone__", "default_locale": "en"})
    mod = _get_module()
    with patch.object(Path, "home", return_value=tmp_path):
        found = mod._scan_chrome_extensions()
    assert found["d" * 32]["name"] == "Example Notes"
    assert "__MSG_" not in found["e" * 32]["name"]


def test_cache_folder_is_not_an_extension(tmp_path):
    d = tmp_path / "Library/Application Support/Google/Chrome/Default/Extensions/Temp"
    d.mkdir(parents=True)
    mod = _get_module()
    with patch.object(Path, "home", return_value=tmp_path):
        assert mod._scan_chrome_extensions() == {}


def test_host_permissions_count_and_odd_permission_entries_do_not_crash(tmp_path):
    _chromium_ext(tmp_path, "Google/Chrome", "Default", "f" * 32, {
        "name": "Broad", "permissions": ["tabs", "cookies", {"fileSystem": ["write"]}],
        "host_permissions": ["<all_urls>"]})
    mod = _get_module()
    with patch.object(Path, "home", return_value=tmp_path), \
            patch("subprocess.run", return_value=_make_subprocess_result()):
        result = mod.check(_make_profile())
    assert any(f.data.get("check") == "excessive_permissions" for f in result.findings)


def test_safari_real_pluginkit_line_is_parsed():
    # Real `pluginkit -mAD -p com.apple.Safari.extension` output (tab separated)
    out = ("     org.example.App.SafariExtension(5.0.1)\t"
           "B8EEF409-AEBB-4A8C-B74E-B6772E324D8D\t2026-03-15 17:33:47 +0000\t"
           "/Applications/Example.app/Contents/PlugIns/ExampleSafari.appex\n (1 plug-in)\n")
    mod = _get_module()
    with patch("subprocess.run", return_value=_make_subprocess_result(stdout=out)):
        found = mod._scan_safari_extensions()
    assert found == {"org.example.App.SafariExtension": {"name": "ExampleSafari", "permissions": []}}


def test_failed_pluginkit_is_reported_not_silent(tmp_path):
    mod = _get_module()
    with patch.object(Path, "home", return_value=tmp_path), \
            patch("subprocess.run", return_value=_make_subprocess_result(returncode=1)):
        result = mod.check(_make_profile())
    assert any(f.code == "security.browser_extension_audit.couldnt_check" for f in result.findings)


def test_dollar_placeholders_in_names_are_filled_from_locales(tmp_path):
    """Real Web Scraper: message "$webScraper$ - Free Web Scraping", placeholder content "Web Scraper"."""
    _chromium_ext(tmp_path, "Google/Chrome", "Default", "w" * 32,
                  {"name": "__MSG_extName__", "default_locale": "en"},
                  locales={"en": {"extName": {"message": "$webScraper$ - Free Web Scraping",
                                              "placeholders": {"webScraper": {"content": "Web Scraper"}}}}})
    _chromium_ext(tmp_path, "Google/Chrome", "Default", "v" * 32,
                  {"name": "__MSG_extName__", "default_locale": "en"},
                  locales={"en": {"extName": {"message": "$missing$ tool"}}})
    mod = _get_module()
    with patch.object(Path, "home", return_value=tmp_path):
        found = mod._scan_chrome_extensions()
    assert found["w" * 32]["name"] == "Web Scraper - Free Web Scraping"
    assert "$" not in found["v" * 32]["name"]


def test_highest_version_folder_is_read_numerically(tmp_path):
    base = tmp_path / "Library/Application Support/Google/Chrome/Default/Extensions" / ("z" * 32)
    for ver, name in (("9.1.0_0", "Old Name"), ("10.0.0_0", "New Name")):
        (base / ver).mkdir(parents=True)
        (base / ver / "manifest.json").write_text(_json.dumps({"name": name}))
    mod = _get_module()
    with patch.object(Path, "home", return_value=tmp_path):
        assert mod._scan_chrome_extensions()["z" * 32]["name"] == "New Name"
