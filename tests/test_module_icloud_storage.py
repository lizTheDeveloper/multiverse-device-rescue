import plistlib
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.DARWIN,
        os_name="macOS",
        os_version="26.3",
        architecture="arm64",
        cpu_model="Apple M3",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "icloud_storage")


# Shape of ~/Library/Preferences/MobileMeAccounts.plist on macOS 26 (read with
# `plutil -p`), trimmed to the services the check reads; identity redacted.
def _plist(drive=True, desktop=True):
    services = [
        {"Name": "CLOUDDESKTOP", "ServiceID": "com.apple.Dataclass.CloudDesktop",
         **({"status": "active"} if desktop else {})},
        {"Name": "FAMILY", "ServiceID": "com.apple.Dataclass.Family"},
        {"Name": "MOBILE_DOCUMENTS", "ServiceID": "com.apple.Dataclass.Ubiquity",
         "Enabled": drive},
        {"Name": "KEYCHAIN_SYNC", "ServiceID": "com.apple.Dataclass.KeychainSync",
         "Enabled": True},
    ]
    return {"Accounts": [{"DisplayName": "Example Person", "AccountID": "person@example.com",
                          "Services": services}]}


def _home(tmp_path, plist=None, raw=None):
    prefs = tmp_path / "Library" / "Preferences"
    prefs.mkdir(parents=True, exist_ok=True)
    if raw is not None:
        (prefs / "MobileMeAccounts.plist").write_bytes(raw)
    elif plist is not None:
        (prefs / "MobileMeAccounts.plist").write_bytes(plistlib.dumps(plist))
    return tmp_path


def _check(tmp_path, budget=None, **kw):
    mod = _get_module()
    ns = sys.modules[type(mod).__module__]
    if budget is not None:
        patcher = patch.object(ns, "TOTAL_BUDGET_SECONDS", budget)
        patcher.start()
    with patch.object(Path, "home", classmethod(lambda cls: _home(tmp_path, **kw))):
        try:
            return mod.check(_make_profile())
        finally:
            if budget is not None:
                patcher.stop()


def _by_check(result, name):
    return [f for f in result.findings if f.data.get("check") == name]


def test_icloud_storage_discovered():
    mod = _get_module()
    assert mod.name == "icloud_storage"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_icloud_drive_and_desktop_sync_enabled_are_read_from_the_real_plist(tmp_path):
    result = _check(tmp_path, plist=_plist(drive=True, desktop=True))
    assert _by_check(result, "icloud_drive_enabled")[0].data["enabled"] is True
    assert _by_check(result, "desktop_docs_sync")[0].data["enabled"] is True
    text = " ".join(f.title for f in result.findings)
    assert "disabled" not in text


def test_icloud_drive_off_is_reported_off_when_the_plist_says_so(tmp_path):
    result = _check(tmp_path, plist=_plist(drive=False, desktop=False))
    assert _by_check(result, "icloud_drive_enabled")[0].data["enabled"] is False
    assert _by_check(result, "desktop_docs_sync")[0].data["enabled"] is False


def test_no_signed_in_account_means_off(tmp_path):
    result = _check(tmp_path, plist={"Accounts": []})
    assert _by_check(result, "icloud_drive_enabled")[0].data["enabled"] is False


def test_unreadable_settings_are_not_reported_as_disabled(tmp_path):
    for kw in ({}, {"raw": b"not a plist"}):
        result = _check(tmp_path / ("a" if kw else "b"), **kw)
        assert _by_check(result, "icloud_settings_unreadable")
        assert not _by_check(result, "icloud_drive_enabled")
        assert not _by_check(result, "desktop_docs_sync")
        assert not any("disabled" in f.title for f in result.findings)


def test_plan_size_is_reported_as_not_readable_not_invented(tmp_path):
    result = _check(tmp_path, plist=_plist())
    note = _by_check(result, "icloud_storage")[0]
    assert note.data["available"] is False
    assert note.code == "integrity.icloud_storage.couldnt_check"
    assert "% full" not in note.title


def test_icloud_storage_fix_is_informational(tmp_path):
    mod = _get_module()
    result = _check(tmp_path, plist=_plist())
    fixed = mod.fix(result, Mode.INTERACTIVE) if hasattr(Mode, "INTERACTIVE") else mod.fix(result, list(Mode)[0])
    assert all(a.risk_level == RiskLevel.SAFE for a in fixed.actions)


def test_emitted_codes_are_declared():
    mod = _get_module()
    assert "integrity.icloud_storage.couldnt_check" in mod.emits_codes


def test_file_walks_stop_at_the_time_budget_and_say_what_was_not_measured(tmp_path):
    # A scan gives each check 60 s; walking a 160 GB Documents folder took
    # minutes. With the budget spent, sizes are left out and named, not guessed.
    mod = _get_module()
    ns = sys.modules[type(mod).__module__]
    (tmp_path / "Documents").mkdir(parents=True)
    (tmp_path / "Documents" / "a.bin").write_bytes(b"x" * 10)
    docs = tmp_path / "Library" / "Mobile Documents" / "com~apple~CloudDocs"
    docs.mkdir(parents=True)
    (docs / "big.bin").write_bytes(b"x" * 10)
    assert ns.TOTAL_BUDGET_SECONDS <= 45
    result = _check(tmp_path, budget=-1, plist=_plist())
    note = _by_check(result, "not_measured")
    assert len(note) == 1
    assert "Documents" in note[0].description
    assert not _by_check(result, "desktop_docs_size")
    assert not _by_check(result, "cache_size")


def test_walks_within_the_budget_still_measure(tmp_path):
    (tmp_path / "Documents").mkdir(parents=True)
    (tmp_path / "Documents" / "a.bin").write_bytes(b"x" * 10)
    result = _check(tmp_path, plist=_plist())
    assert not _by_check(result, "not_measured")
