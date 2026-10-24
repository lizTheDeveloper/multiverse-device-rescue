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
    return next(m for m in modules if m.name == "chrome_extensions")


def _store_record(tmp_path, ext_id, profile="Default", **rec):
    d = tmp_path / "Library/Application Support/Google/Chrome" / profile
    d.mkdir(parents=True, exist_ok=True)
    f = d / "Secure Preferences"
    cur = json.loads(f.read_text()) if f.exists() else {"extensions": {"settings": {}}}
    cur["extensions"]["settings"][ext_id] = rec or {"location": 1, "from_webstore": True}
    f.write_text(json.dumps(cur))


def _create_extension(tmp_path, ext_id, name, permissions=None, host_permissions=None, profile="Default", extra=None):
    """Helper to create a fake Chrome extension with manifest.json"""
    if permissions is None:
        permissions = []

    extensions_dir = (
        tmp_path
        / "Library"
        / "Application Support"
        / "Google"
        / "Chrome"
        / profile
        / "Extensions"
    )
    extensions_dir.mkdir(parents=True, exist_ok=True)

    ext_dir = extensions_dir / ext_id
    version_dir = ext_dir / "1.0"
    version_dir.mkdir(parents=True, exist_ok=True)

    manifest = {
        "name": name,
        "version": "1.0",
        "permissions": permissions,
    }
    if host_permissions is not None:
        manifest["host_permissions"] = host_permissions
    manifest.update(extra or {})

    manifest_path = version_dir / "manifest.json"
    with open(manifest_path, "w") as f:
        json.dump(manifest, f)

    return manifest_path


def test_chrome_extensions_discovered():
    mod = _get_module()
    assert mod.name == "chrome_extensions"
    assert mod.category == "security"
    assert mod.risk_level == RiskLevel.SAFE


def test_chrome_extensions_no_extensions(tmp_path):
    """Test case: no Chrome extensions installed"""
    mod = _get_module()

    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())

    # No extensions means no findings
    assert not result.has_issues


def test_chrome_extensions_single_safe(tmp_path):
    """Test case: single extension with safe permissions"""
    mod = _get_module()

    _create_extension(
        tmp_path,
        "extension1",
        "Safe Extension",
        permissions=["storage", "identity"],
    )

    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())

    # Should have one finding: info about installed extensions
    assert result.has_issues
    assert any(f.data.get("check") == "installed_extensions" for f in result.findings)
    assert not any(
        f.data.get("check") == "broad_permissions" for f in result.findings
    )


def test_chrome_extensions_broad_permissions(tmp_path):
    """Test case: extension with broad permissions"""
    mod = _get_module()

    _create_extension(
        tmp_path,
        "extension1",
        "Tracking Extension",
        permissions=["webRequestBlocking", "tabs"],
        host_permissions=["<all_urls>"],
    )

    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())

    # Should flag warning for broad permissions
    assert result.has_issues
    assert any(f.data.get("check") == "broad_permissions" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_chrome_extensions_many_extensions(tmp_path):
    """Test case: >10 extensions installed"""
    mod = _get_module()

    # Create 12 extensions
    for i in range(12):
        _create_extension(
            tmp_path,
            f"extension{i}",
            f"Extension {i}",
            permissions=["storage"],
        )

    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())

    # Should flag warning for too many extensions
    assert result.has_issues
    assert any(f.data.get("check") == "extension_bloat" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_chrome_extensions_mixed(tmp_path):
    """Test case: mix of safe and dangerous extensions"""
    mod = _get_module()

    # Create safe extension
    _create_extension(tmp_path, "safe1", "Safe Ext", permissions=["storage"])

    # Create dangerous extension with broad permissions
    _create_extension(
        tmp_path,
        "danger1",
        "Dangerous Ext",
        permissions=["webRequest", "webRequestBlocking"],
        host_permissions=["<all_urls>"],
    )

    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())

    # Should have warning for broad permissions
    assert result.has_issues
    assert any(f.data.get("check") == "broad_permissions" for f in result.findings)
    assert any(f.data.get("check") == "installed_extensions" for f in result.findings)


def test_chrome_extensions_no_permissions_field(tmp_path):
    """Test case: extension manifest without permissions field"""
    mod = _get_module()

    extensions_dir = (
        tmp_path
        / "Library"
        / "Application Support"
        / "Google"
        / "Chrome"
        / "Default"
        / "Extensions"
    )
    extensions_dir.mkdir(parents=True, exist_ok=True)

    ext_dir = extensions_dir / "extension1"
    version_dir = ext_dir / "1.0"
    version_dir.mkdir(parents=True, exist_ok=True)

    manifest = {
        "name": "No Perms Extension",
        "version": "1.0",
        # No permissions field
    }

    manifest_path = version_dir / "manifest.json"
    with open(manifest_path, "w") as f:
        json.dump(manifest, f)

    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())

    # Should still work and list the extension
    assert result.has_issues
    assert any(f.data.get("check") == "installed_extensions" for f in result.findings)


def test_chrome_extensions_fix_is_informational(tmp_path):
    """Test that fix() is informational and always succeeds"""
    mod = _get_module()

    _create_extension(
        tmp_path,
        "extension1",
        "Extension with Perms",
        permissions=["debugger"],
        host_permissions=["<all_urls>"],
    )

    with patch("pathlib.Path.home", return_value=tmp_path):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have at least one action
    assert len(fix.actions) > 0
    # All actions should succeed
    assert all(a.success for a in fix.actions)


def test_chrome_extensions_multiple_broad_perms(tmp_path):
    """Test extension with multiple broad permissions"""
    mod = _get_module()

    _create_extension(
        tmp_path,
        "extension1",
        "Super Invasive Ext",
        permissions=["tabs", "webRequest", "webRequestBlocking", "activeTab"],
        host_permissions=["<all_urls>"],
    )

    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())

    # Should flag warning
    assert result.has_issues
    broad_perm_findings = [
        f for f in result.findings if f.data.get("check") == "broad_permissions"
    ]
    assert len(broad_perm_findings) > 0
    # Verify the broad permissions are listed
    found_perms = broad_perm_findings[0].data.get("permissions", [])
    assert "webRequestBlocking" in found_perms
    assert "activeTab" not in found_perms  # activeTab is narrow, not broad


def test_chrome_extensions_info_severity_for_count(tmp_path):
    """Test that individual extensions listing is INFO severity"""
    mod = _get_module()

    _create_extension(tmp_path, "ext1", "Extension 1", permissions=["storage"])

    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())

    # Find the installed_extensions finding
    installed_findings = [
        f for f in result.findings if f.data.get("check") == "installed_extensions"
    ]
    assert len(installed_findings) > 0
    # Should be INFO severity for the listing
    assert installed_findings[0].severity == Severity.INFO


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.chrome_extensions.") for c in declared)


# --- Regressions from a real Mac: 9 Chrome profiles, 43 extensions (manifest v3 shapes) ---

def test_other_profiles_are_read(tmp_path):
    mod = _get_module()
    _create_extension(tmp_path, "a" * 32, "In Default", permissions=["storage"])
    _create_extension(tmp_path, "b" * 32, "In Profile 6", permissions=["cookies"],
                      host_permissions=["<all_urls>"], profile="Profile 6")
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    inst = next(f for f in result.findings if f.data["check"] == "installed_extensions")
    assert inst.data["count"] == 2
    assert inst.data["all_sites"] == ["In Profile 6"]


def test_host_permissions_and_content_scripts_count_as_all_sites(tmp_path):
    mod = _get_module()
    # Coinbase Wallet / Grammarly style: v3 host_permissions
    _create_extension(tmp_path, "c" * 32, "Wallet", permissions=["storage"], host_permissions=["https://*/*"]); _store_record(tmp_path, "c" * 32)
    # Content-script-only reach
    _create_extension(tmp_path, "d" * 32, "Scripty", permissions=[],
                      extra={"content_scripts": [{"matches": ["*://*/*"], "js": ["a.js"]}]}); _store_record(tmp_path, "d" * 32)
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    inst = next(f for f in result.findings if f.data["check"] == "installed_extensions")
    assert set(inst.data["all_sites"]) == {"Wallet", "Scripty"}
    # all-sites alone is information, not a warning (Grammarly, Honey, password managers)
    assert not any(f.data["check"] == "broad_permissions" for f in result.findings)


def test_active_tab_alone_is_not_broad(tmp_path):
    """Regression: activeTab was listed as 'broad'."""
    mod = _get_module()
    _create_extension(tmp_path, "e" * 32, "Narrow", permissions=["activeTab", "scripting"])
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    assert not any(f.data["check"] == "broad_permissions" for f in result.findings)


def test_ie_tab_style_combo_is_warned(tmp_path):
    mod = _get_module()
    _create_extension(tmp_path, "f" * 32, "IE Tab", permissions=["webRequestBlocking", "nativeMessaging", "cookies"],
                      host_permissions=["<all_urls>"], profile="Profile 6")
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    w = [f for f in result.findings if f.data["check"] == "broad_permissions"]
    assert w and w[0].data["extension"] == "IE Tab"


def test_localized_names_are_resolved(tmp_path):
    mod = _get_module()
    p = _create_extension(tmp_path, "g" * 32, "__MSG_extName__", permissions=[],
                          extra={"default_locale": "en"})
    loc = p.parent / "_locales" / "en"
    loc.mkdir(parents=True)
    (loc / "messages.json").write_text(json.dumps({"extName": {"message": "Real Name"}}))
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    inst = next(f for f in result.findings if f.data["check"] == "installed_extensions")
    assert "Real Name" in inst.data["extensions"]
    assert "__MSG_" not in inst.description


def test_unreadable_manifest_is_couldnt_check(tmp_path):
    mod = _get_module()
    p = _create_extension(tmp_path, "h" * 32, "Broken", permissions=[])
    p.write_text("{nope")
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    cc = [f for f in result.findings if f.data["check"] == "couldnt_check"]
    assert cc


def test_bloat_counts_one_profile_not_the_sum(tmp_path):
    mod = _get_module()
    for prof in ("Default", "Profile 1", "Profile 2"):
        for i in range(6):
            _create_extension(tmp_path, f"{prof[-1]}{i}".ljust(32, "x"), f"E {prof} {i}", permissions=[], profile=prof)
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    assert not any(f.data["check"] == "extension_bloat" for f in result.findings)


def test_switched_off_extension_is_listed_but_not_warned(tmp_path):
    """Real Chrome records disable_reasons in Secure Preferences (IE Tab: [1, 2])."""
    mod = _get_module()
    _create_extension(tmp_path, "i" * 32, "IE Tab", permissions=["webRequestBlocking"],
                      host_permissions=["<all_urls>"])
    prefs = tmp_path / "Library/Application Support/Google/Chrome/Default/Secure Preferences"
    prefs.write_text(json.dumps({"extensions": {"settings": {"i" * 32: {"disable_reasons": [1, 2]}}}}))
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    assert not any(f.data["check"] == "broad_permissions" for f in result.findings)
    inst = next(f for f in result.findings if f.data["check"] == "installed_extensions")
    assert inst.data["switched_off"] == ["IE Tab"]
    assert inst.data["count"] == 0


def test_store_extension_with_cookies_is_info_and_plain(tmp_path):
    mod = _get_module()
    _create_extension(tmp_path, "j" * 32, "Honey", permissions=["cookies"],
                      host_permissions=["<all_urls>"]); _store_record(tmp_path, "j" * 32)
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    f = next(f for f in result.findings if f.data["check"] == "broad_permissions")
    assert f.severity == Severity.INFO
    assert "read your sign-in cookies" in f.description


def test_sideloaded_all_sites_extension_with_cookies_is_warning(tmp_path):
    mod = _get_module()
    _create_extension(tmp_path, "k" * 32, "Shady", permissions=["cookies"], host_permissions=["<all_urls>"])
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    f = next(f for f in result.findings if f.data["check"] == "broad_permissions")
    assert f.severity == Severity.WARNING and f.data["from_web_store"] is False


def test_manifest_update_url_is_not_trusted(tmp_path):
    """The author controls update_url: a store URL there with no Chrome record is not the store."""
    mod = _get_module()
    _create_extension(tmp_path, "l" * 32, "Faker", permissions=["cookies"], host_permissions=["<all_urls>"],
                      extra={"update_url": "https://clients2.google.com/service/update2/crx"})
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    f = next(f for f in result.findings if f.data["check"] == "broad_permissions")
    assert f.severity == Severity.WARNING


def test_other_location_is_not_store(tmp_path):
    mod = _get_module()
    _create_extension(tmp_path, "m" * 32, "Dev", permissions=["cookies"], host_permissions=["<all_urls>"])
    _store_record(tmp_path, "m" * 32, location=4, from_webstore=True)
    with patch("pathlib.Path.home", return_value=tmp_path):
        result = mod.check(_make_profile())
    f = next(f for f in result.findings if f.data["check"] == "broad_permissions")
    assert f.severity == Severity.WARNING
