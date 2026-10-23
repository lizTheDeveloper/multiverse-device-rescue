import sys
from pathlib import Path
from unittest.mock import patch, MagicMock
from io import BytesIO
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
    return next(m for m in modules if m.name == "icloud_storage_check")


# Structure of the real ~/Library/Preferences/MobileMeAccounts.plist on macOS 26 (values redacted):
# iCloud Drive is the MOBILE_DOCUMENTS service with Enabled=True; Desktop & Documents is
# CLOUDDESKTOP with status "active" (no Enabled key); PHOTO_STREAM has only a ServiceID.
def _real_plist(drive=True, desktop=True, email="person@example.com"):
    services = [
        {"Name": "CLOUDDESKTOP", "ServiceID": "com.apple.Dataclass.CloudDesktop"},
        {"Name": "MOBILE_DOCUMENTS", "ServiceID": "com.apple.Dataclass.Ubiquity"},
        {"Name": "PHOTO_STREAM", "ServiceID": "com.apple.Dataclass.Photos"},
        {"Name": "KEYCHAIN_SYNC", "Enabled": True},
    ]
    if desktop:
        services[0]["status"] = "active"
    if drive:
        services[1]["Enabled"] = True
    return plistlib.dumps({"Accounts": [{"AccountID": email, "Services": services}]})


def _run(tmp_path, monkeypatch, plist=None, brctl="", brctl_rc=0, brctl_error=None):
    mod = _get_module()
    monkeypatch.setenv("HOME", str(tmp_path))
    if plist is not None:
        d = tmp_path / "Library" / "Preferences"
        d.mkdir(parents=True)
        (d / "MobileMeAccounts.plist").write_bytes(plist)

    def fake_run(cmd, **kwargs):
        if brctl_error:
            raise brctl_error
        return MagicMock(stdout=brctl, returncode=brctl_rc)

    with patch("subprocess.run", side_effect=fake_run):
        return mod, mod.check(_make_profile())


def _by(result, check):
    return next((f for f in result.findings if f.data.get("check") == check), None)



def test_icloud_storage_check_discovered():
    mod = _get_module()
    assert mod.name == "icloud_storage_check"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.DARWIN in mod.platforms


def test_real_plist_drive_and_desktop_are_enabled(tmp_path, monkeypatch):
    # The old module looked for "Connected" in brctl output and a bird.plist key
    # and reported both as disabled on a Mac where both are on.
    mod, result = _run(tmp_path, monkeypatch, _real_plist(), brctl="client idle")
    assert _by(result, "account_status").data["signed_in"] is True
    assert _by(result, "drive_status").data["enabled"] is True
    assert _by(result, "docs_sync_status").data["enabled"] is True


def test_real_plist_drive_off(tmp_path, monkeypatch):
    mod, result = _run(tmp_path, monkeypatch, _real_plist(drive=False, desktop=False))
    assert _by(result, "drive_status").data["enabled"] is False
    assert _by(result, "docs_sync_status").data["enabled"] is False


def test_photos_state_is_not_guessed(tmp_path, monkeypatch):
    mod, result = _run(tmp_path, monkeypatch, _real_plist())
    assert _by(result, "photos_status") is None
    cc = next(f for f in result.findings if f.code == "integrity.icloud_storage_check.couldnt_check")
    assert any("Photos" in x for x in cc.data["not_checked"])


def test_not_signed_in_is_not_a_warning(tmp_path, monkeypatch):
    mod, result = _run(tmp_path, monkeypatch, plistlib.dumps({"Accounts": []}))
    f = _by(result, "account_status")
    assert f.data["signed_in"] is False and f.severity == Severity.INFO
    assert len(result.findings) == 1


def test_missing_plist_means_not_signed_in(tmp_path, monkeypatch):
    mod, result = _run(tmp_path, monkeypatch, None)
    assert _by(result, "account_status").data["signed_in"] is False


def test_corrupt_plist_is_couldnt_check(tmp_path, monkeypatch):
    mod, result = _run(tmp_path, monkeypatch, b"not a plist")
    assert result.supported is False and result.unsupported_reason


def test_brctl_failure_is_said_not_assumed_fine(tmp_path, monkeypatch):
    mod, result = _run(tmp_path, monkeypatch, _real_plist(), brctl_rc=1)
    cc = next(f for f in result.findings if f.code == "integrity.icloud_storage_check.couldnt_check")
    assert any("brctl" in x for x in cc.data["not_checked"])
    assert "syncing" not in _by(result, "drive_status").description


def test_sync_errors(tmp_path, monkeypatch):
    mod, result = _run(tmp_path, monkeypatch, _real_plist(), brctl="Error: Sync failed for file.txt")
    assert _by(result, "drive_errors").severity == Severity.WARNING


def test_pending_uploads(tmp_path, monkeypatch):
    mod, result = _run(tmp_path, monkeypatch, _real_plist(), brctl="Pending: 7")
    assert _by(result, "pending_uploads").data["pending_items"] == 7


def test_fix_is_informational(tmp_path, monkeypatch):
    mod, result = _run(tmp_path, monkeypatch, _real_plist(), brctl="Error: x")
    fix = mod.fix(result, Mode.MANUAL)
    assert fix.all_succeeded and fix.actions
