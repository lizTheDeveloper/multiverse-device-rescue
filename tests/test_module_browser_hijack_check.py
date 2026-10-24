import sys
from pathlib import Path
from unittest.mock import patch, MagicMock, mock_open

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
    return next(m for m in modules if m.name == "browser_hijack_check")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


def _fake_run_healthy():
    """Normal case: all browsers have legitimate settings"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        # Safari checks
        if "defaults read" in cmd_str and "HomePage" in cmd_str:
            return _make_subprocess_result("https://www.google.com\n")
        elif "defaults read" in cmd_str and "SearchProviderIdentifier" in cmd_str:
            return _make_subprocess_result("com.google.Chrome\n")
        return _make_subprocess_result()

    return fake_run


def _fake_run_safari_hijacked():
    """Safari homepage and search engine hijacked"""
    def fake_run(cmd, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(cmd)
        else:
            cmd_str = cmd

        if "defaults read" in cmd_str and "HomePage" in cmd_str:
            return _make_subprocess_result("https://search.suspicious-ads.com\n")
        elif "defaults read" in cmd_str and "SearchProviderIdentifier" in cmd_str:
            return _make_subprocess_result("com.malware.SearchProvider\n")
        return _make_subprocess_result()

    return fake_run


def _fake_run_no_browsers():
    """No browsers installed (all defaults fail)"""
    def fake_run(cmd, **kwargs):
        # Return errors for all defaults reads
        return _make_subprocess_result(returncode=1)

    return fake_run


def test_browser_hijack_check_discovered():
    mod = _get_module()
    assert mod.name == "browser_hijack_check"
    assert mod.category == "security"
    assert mod.risk_level == RiskLevel.SAFE


def test_browser_hijack_check_healthy():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy()):
        with patch("pathlib.Path.exists", return_value=False):
            result = mod.check(_make_profile())
    # Should have at least the "all clean" info message
    assert len(result.findings) >= 1
    assert any(f.data.get("check") == "all_browsers_clean" for f in result.findings)


def test_browser_hijack_check_safari_hijacked():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_safari_hijacked()):
        with patch("pathlib.Path.exists", return_value=False):
            result = mod.check(_make_profile())
    assert result.has_issues
    # Should have warnings for both homepage and search engine
    assert any(
        f.data.get("check") == "safari_homepage_suspicious" for f in result.findings
    )
    assert any(
        f.data.get("check") == "safari_search_engine_suspicious" for f in result.findings
    )


def test_browser_hijack_check_no_browsers():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_no_browsers()):
        with patch("pathlib.Path.exists", return_value=False):
            result = mod.check(_make_profile())
    # Should have "all clean" message when no browsers found
    assert any(f.data.get("check") == "all_browsers_clean" for f in result.findings)


def test_browser_hijack_check_fix_safari_homepage():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_safari_hijacked()):
        with patch("pathlib.Path.exists", return_value=False):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.MANUAL)

    # fix() should always succeed with informational messages
    assert fix.all_succeeded
    # Should have actions for fixing
    assert len(fix.actions) > 0
    # Should have action for Safari homepage
    assert any("Safari homepage" in a.title for a in fix.actions)


def test_browser_hijack_check_fix_is_informational():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_safari_hijacked()):
        with patch("pathlib.Path.exists", return_value=False):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.MANUAL)

    # All actions should be marked as successful (informational)
    for action in fix.actions:
        assert action.success is True
        assert action.error is None
        assert action.risk_level == RiskLevel.SAFE


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.browser_hijack_check.") for c in declared)


# --- allow-list must match registrable domains, not substrings ---------------

import json as _json
import pytest as _pytest


@_pytest.mark.parametrize(
    "url",
    [
        "https://google.evil-search.xyz",
        "https://www.google.com.evil.xyz/search",
        "https://evilgoogle.com",
        "https://notbing.com",
        "https://evil.xyz/?q=google.com",
        "https://google.com@evil.xyz/",
        "https://apple.com.phish.example",
        "https://google.xyz",
    ],
)
def test_lookalike_hosts_are_not_legitimate(url):
    mod = _get_module()
    assert not mod._is_legitimate_homepage(url)


@_pytest.mark.parametrize(
    "url",
    [
        "https://www.google.com",
        "https://www.google.co.uk/",
        "https://www.bing.com/search?q=x",
        "https://duckduckgo.com",
        "https://www.apple.com/startpage/",  # Safari's real default start page
        "about:blank",
        "{google:baseURL}search?q={searchTerms}&{google:RLZ}",  # Chrome's real Google template
    ],
)
def test_real_hosts_are_legitimate(url):
    mod = _get_module()
    assert mod._is_legitimate_homepage(url)


def test_safari_search_identifier_is_whole_value():
    mod = _get_module()
    assert mod._is_legitimate_search_engine("com.google.www")
    assert not mod._is_legitimate_search_engine("com.google.evil-search")
    assert not mod._is_legitimate_search_engine("google.evil-search.xyz")


def _chrome_prefs(home, name, prefs):
    d = home / "Library/Application Support/Google/Chrome" / name
    d.mkdir(parents=True)
    (d / "Preferences").write_text(_json.dumps(prefs))


# Shape captured from a real Chrome: the default engine lives in
# default_search_provider_data.mirrored_template_url_data (url/short_name/keyword).
_GOOGLE_TPL = {
    "short_name": "Google",
    "keyword": "google.com",
    "url": "{google:baseURL}search?q={searchTerms}&{google:RLZ}ie={inputEncoding}",
}


def _run_with_home(mod, home):
    safari = _fake_run_healthy()
    with patch("subprocess.run", side_effect=safari), patch.object(Path, "home", return_value=home), patch(
        "modules.security.browser_hijack_check.Path.home", return_value=home
    ):
        return mod.check(_make_profile())


def test_every_chrome_profile_is_read_and_hijack_in_a_later_profile_is_found(tmp_path):
    mod = _get_module()
    _chrome_prefs(tmp_path, "Default", {"default_search_provider_data": {"mirrored_template_url_data": _GOOGLE_TPL}})
    bad = dict(_GOOGLE_TPL, short_name="Google", url="https://google.evil-search.xyz/s?q={searchTerms}")
    _chrome_prefs(tmp_path, "Profile 3", {"default_search_provider_data": {"mirrored_template_url_data": bad}})
    _chrome_prefs(tmp_path, "Profile 7", {
        "session": {"restore_on_startup": 4, "startup_urls": ["https://start.evil-hijack.xyz/"]},
    })
    result = _run_with_home(mod, tmp_path)
    checks = [f.data["check"] for f in result.findings]
    assert "chrome_search_engine_suspicious" in checks
    assert "chrome_homepage_suspicious" in checks
    assert "all_browsers_clean" not in checks


def test_clean_chrome_profiles_say_what_was_checked(tmp_path):
    mod = _get_module()
    for n in ("Default", "Profile 1"):
        _chrome_prefs(tmp_path, n, {"default_search_provider_data": {"mirrored_template_url_data": _GOOGLE_TPL}})
    result = _run_with_home(mod, tmp_path)
    clean = next(f for f in result.findings if f.data["check"] == "all_browsers_clean")
    assert "2 profiles" in clean.description


def test_unreadable_chrome_profile_is_couldnt_check_not_clean(tmp_path):
    mod = _get_module()
    d = tmp_path / "Library/Application Support/Google/Chrome/Default"
    d.mkdir(parents=True)
    (d / "Preferences").write_text("{not json")
    result = _run_with_home(mod, tmp_path)
    cc = [f for f in result.findings if f.data["check"] == "couldnt_check"]
    assert cc and "Default" in cc[0].description


@_pytest.mark.parametrize("url", ["https://sites.google.com/view/free-prizes", "https://google.xx", "https://googIe.com", "https://docs.google.com/x", "https://google.co.zz"])
def test_google_user_content_and_fake_cctlds_are_not_legitimate(url):
    assert not _get_module()._is_legitimate_homepage(url)


@_pytest.mark.parametrize("url", ["https://www.google.co.uk/", "https://google.de", "https://www.google.com.au", "chrome://newtab/"])
def test_real_google_cctlds_and_trailing_slash_newtab_are_legitimate(url):
    assert _get_module()._is_legitimate_homepage(url)


def test_users_own_startup_pages_are_info_not_warning(tmp_path):
    mod = _get_module()
    _chrome_prefs(tmp_path, "Default", {
        "default_search_provider_data": {"mirrored_template_url_data": _GOOGLE_TPL},
        "session": {"restore_on_startup": 4, "startup_urls": ["https://github.com/"]},
    })
    result = _run_with_home(mod, tmp_path)
    f = next(f for f in result.findings if f.data["check"] == "chrome_homepage_suspicious")
    assert f.severity == Severity.INFO


def test_clean_message_names_only_what_was_read(tmp_path):
    mod = _get_module()
    _chrome_prefs(tmp_path, "Default", {"default_search_provider_data": {"mirrored_template_url_data": _GOOGLE_TPL}})
    _chrome_prefs(tmp_path, "Profile 1", {"default_search_provider": {"guid": "x"}})
    result = _run_with_home(mod, tmp_path)
    clean = next(f for f in result.findings if f.data["check"] == "all_browsers_clean")
    assert "search engine (1 of 2)" in clean.description
    cc = next(f for f in result.findings if f.data["check"] == "couldnt_check")
    assert "Profile 1" in cc.description


def test_odd_scheme_and_hijacker_startup_pages_stay_warnings(tmp_path):
    mod = _get_module()
    _chrome_prefs(tmp_path, "Default", {
        "default_search_provider_data": {"mirrored_template_url_data": _GOOGLE_TPL},
        "session": {"restore_on_startup": 4, "startup_urls": [
            "javascript:alert(1)", "data:text/html,x", "file:///tmp/x.html", "https://search.trovi.com/"]},
    })
    result = _run_with_home(mod, tmp_path)
    w = [f for f in result.findings if f.data["check"] == "chrome_homepage_suspicious"]
    assert len(w) == 4 and all(f.severity == Severity.WARNING for f in w)


@_pytest.mark.parametrize(
    "url",
    [
        "{google:evil}https://bad.example/search?q={searchTerms}",
        "{google:baseURL}@bad.example/search?q={searchTerms}",
        "{google:baseURL}https://bad.example/?q={searchTerms}",
    ],
)
def test_google_template_prefix_alone_is_not_trusted(url):
    # Only Chrome's own {google:baseURL} template, with nothing pointing
    # elsewhere, counts as Google.
    mod = _get_module()
    assert not mod._is_legitimate_homepage(url)


@_pytest.mark.parametrize("name", ["Google Search Plus", "Bing Toolbar Search", "DuckDuckGo Lite Pro"])
def test_firefox_engine_name_is_judged_whole_not_by_first_word(name):
    mod = _get_module()
    assert not mod._is_legitimate_firefox_engine(name)


@_pytest.mark.parametrize("name", ["Google", "DuckDuckGo", "Bing", "Wikipedia (en)", "Ecosia", "@google"])
def test_firefox_builtin_engine_names_are_legitimate(name):
    mod = _get_module()
    assert mod._is_legitimate_firefox_engine(name)
