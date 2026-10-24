import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from rescue.models import Mode, Platform, SystemProfile, Severity
from modules.performance.win_user_profiles import Module


@pytest.fixture
def system_profile():
    """Create a basic SystemProfile for testing."""
    return SystemProfile(
        platform=Platform.WIN32,
        os_name="Windows",
        os_version="11",
        architecture="x86_64",
        cpu_model="Intel Core i7",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


@pytest.fixture
def module():
    """Create a Module instance."""
    return Module()


def test_module_metadata(module):
    """Test module metadata is correctly set."""
    assert module.name == "win_user_profiles"
    assert module.category == "performance"
    assert module.platforms == [Platform.WIN32]
    assert module.risk_level.value == "safe"


def test_check_with_no_profiles(module, system_profile):
    """Test check when no profiles are returned."""
    with patch.object(module, "_get_user_profiles", return_value=[]):
        result = module.check(system_profile)
        assert result.module_name == "win_user_profiles"
        assert len(result.findings) == 0


def test_check_with_normal_profiles(module, system_profile):
    """Test check with normal user profiles."""
    # Use recent dates to avoid triggering unused profile warning
    recent_date1 = datetime.now(timezone.utc) - timedelta(days=30)
    recent_date2 = datetime.now(timezone.utc) - timedelta(days=15)

    profiles = [
        {
            "LocalPath": "C:\\Users\\john",
            "SID": "S-1-5-21-1234567890-1234567890-1234567890-1001",
            "LastUseTime": recent_date1.isoformat().replace("+00:00", "Z"),
            "Special": False,
        },
        {
            "LocalPath": "C:\\Users\\jane",
            "SID": "S-1-5-21-1234567890-1234567890-1234567890-1002",
            "LastUseTime": recent_date2.isoformat().replace("+00:00", "Z"),
            "Special": False,
        },
    ]
    user_accounts = {
        "S-1-5-21-1234567890-1234567890-1234567890-1001",
        "S-1-5-21-1234567890-1234567890-1234567890-1002",
    }

    with patch.object(module, "_get_user_profiles", return_value=profiles):
        with patch.object(module, "_get_user_accounts", return_value=user_accounts):
            with patch.object(module, "_get_directory_size_powershell", return_value=2 * 1024**3):
                result = module.check(system_profile)
                assert result.module_name == "win_user_profiles"
                # Should have 1 INFO finding (profiles list)
                assert len(result.findings) == 1
                assert result.findings[0].severity == Severity.INFO
                assert "User profiles on your computer: 2" in result.findings[0].title


def test_check_with_orphaned_profiles(module, system_profile):
    """Test check identifies orphaned profiles."""
    recent_date = datetime.now(timezone.utc) - timedelta(days=30)

    profiles = [
        {
            "LocalPath": "C:\\Users\\orphan",
            "SID": "S-1-5-21-1234567890-1234567890-1234567890-9999",
            "LastUseTime": recent_date.isoformat().replace("+00:00", "Z"),
            "Special": False,
        },
    ]
    # The machine's local accounts (same SID prefix, different account)
    user_accounts = {"S-1-5-21-1234567890-1234567890-1234567890-1001"}

    with patch.object(module, "_get_user_profiles", return_value=profiles):
        with patch.object(module, "_get_user_accounts", return_value=user_accounts):
            with patch.object(module, "_get_directory_size_powershell", return_value=1 * 1024**3):
                result = module.check(system_profile)
                # profiles list + orphaned profiles note (information, not a warning:
                # it is a suggestion to review, never urgent)
                assert len(result.findings) == 2
                note = [f for f in result.findings if f.data.get("type") == "orphaned_profiles"][0]
                assert note.severity == Severity.INFO
                assert "leftover" in note.title.lower()
                assert "nothing you need" in note.description


def test_check_with_temp_profiles(module, system_profile):
    """Test check identifies temporary profiles."""
    recent_date = datetime.now(timezone.utc) - timedelta(days=30)

    profiles = [
        {
            "LocalPath": "C:\\Users\\TEMP.PC01",
            "SID": "S-1-5-21-1234567890-1234567890-1234567890-5000",
            "LastUseTime": recent_date.isoformat().replace("+00:00", "Z"),
            "Special": False,
        },
    ]
    user_accounts = {"S-1-5-21-1234567890-1234567890-1234567890-5000"}

    with patch.object(module, "_get_user_profiles", return_value=profiles):
        with patch.object(module, "_get_user_accounts", return_value=user_accounts):
            with patch.object(module, "_get_directory_size_powershell", return_value=500 * 1024**2):
                result = module.check(system_profile)
                # Should have 2 findings: profiles list + temp profiles warning
                assert len(result.findings) == 2
                warning_finding = [f for f in result.findings if f.severity == Severity.WARNING][0]
                assert "temporary" in warning_finding.title.lower()
                assert warning_finding.data["type"] == "temp_profiles"


def test_check_with_large_profiles(module, system_profile):
    """Test check identifies large profiles."""
    recent_date = datetime.now(timezone.utc) - timedelta(days=30)

    profiles = [
        {
            "LocalPath": "C:\\Users\\biguser",
            "SID": "S-1-5-21-1234567890-1234567890-1234567890-2001",
            "LastUseTime": recent_date.isoformat().replace("+00:00", "Z"),
            "Special": False,
        },
    ]
    user_accounts = {"S-1-5-21-1234567890-1234567890-1234567890-2001"}

    with patch.object(module, "_get_user_profiles", return_value=profiles):
        with patch.object(module, "_get_user_accounts", return_value=user_accounts):
            # Profile is 15 GB (exceeds 10 GB threshold)
            with patch.object(module, "_get_directory_size_powershell", return_value=15 * 1024**3):
                result = module.check(system_profile)
                # Should have 2 findings: profiles list + large profiles warning
                assert len(result.findings) == 2
                warning_finding = [f for f in result.findings if f.severity == Severity.WARNING][0]
                assert "large" in warning_finding.title.lower()
                assert warning_finding.data["type"] == "large_profiles"


def test_check_with_unused_profiles(module, system_profile):
    """Test check identifies unused profiles."""
    # Profile last used 200 days ago (exceeds 180 day threshold)
    old_date = datetime.now(timezone.utc) - timedelta(days=200)
    old_date_str = old_date.isoformat().replace("+00:00", "Z")

    profiles = [
        {
            "LocalPath": "C:\\Users\\olduser",
            "SID": "S-1-5-21-1234567890-1234567890-1234567890-3001",
            "LastUseTime": old_date_str,
            "Special": False,
        },
    ]
    user_accounts = {"S-1-5-21-1234567890-1234567890-1234567890-3001"}

    with patch.object(module, "_get_user_profiles", return_value=profiles):
        with patch.object(module, "_get_user_accounts", return_value=user_accounts):
            with patch.object(module, "_get_directory_size_powershell", return_value=3 * 1024**3):
                result = module.check(system_profile)
                assert len(result.findings) == 2
                note = [f for f in result.findings if f.data.get("type") == "unused_profiles"][0]
                assert note.severity == Severity.INFO
                assert "unused" in note.title.lower()


def test_check_skips_special_profiles(module, system_profile):
    """Test check skips special profiles."""
    recent_date = datetime.now(timezone.utc) - timedelta(days=30)

    profiles = [
        {
            "LocalPath": "C:\\Windows\\System32\\config\\systemprofile",
            "SID": "S-1-5-18",
            "LastUseTime": recent_date.isoformat().replace("+00:00", "Z"),
            "Special": True,
        },
        {
            "LocalPath": "C:\\Users\\normaluser",
            "SID": "S-1-5-21-1234567890-1234567890-1234567890-1001",
            "LastUseTime": recent_date.isoformat().replace("+00:00", "Z"),
            "Special": False,
        },
    ]
    user_accounts = {"S-1-5-21-1234567890-1234567890-1234567890-1001"}

    with patch.object(module, "_get_user_profiles", return_value=profiles):
        with patch.object(module, "_get_user_accounts", return_value=user_accounts):
            with patch.object(module, "_get_directory_size_powershell", return_value=1 * 1024**3):
                result = module.check(system_profile)
                # Should only count the normal profile, not the special one
                info_finding = [f for f in result.findings if f.severity == Severity.INFO][0]
                assert "User profiles on your computer: 1" in info_finding.title


def test_fix_with_orphaned_profiles(module):
    """Test fix action for orphaned profiles."""
    check_result = module.check(
        SystemProfile(
            platform=Platform.WIN32,
            os_name="Windows",
            os_version="11",
            architecture="x86_64",
            cpu_model="Intel Core i7",
            cpu_cores=8,
            ram_bytes=16 * 1024**3,
        )
    )

    profiles = [
        {
            "LocalPath": "C:\\Users\\orphan",
            "SID": "S-1-5-21-1234567890-1234567890-1234567890-9999",
            "size": 1 * 1024**3,
            "is_orphaned": True,
            "is_temp": False,
            "is_large": False,
            "is_unused": False,
        },
    ]

    with patch.object(module, "_get_user_profiles", return_value=[]):
        with patch.object(module, "_get_user_accounts", return_value=set()):
            # Manually create a finding for testing
            from rescue.models import Finding
            check_result.findings = [
                Finding(
                    title="Found 1 orphaned profile(s)",
                    description="Test",
                    severity=Severity.WARNING,
                    category="performance",
                    data={
                        "type": "orphaned_profiles",
                        "count": 1,
                        "profiles": profiles,
                    },
                )
            ]

            fix_result = module.fix(check_result, Mode.MANUAL)
            assert len(fix_result.actions) == 1
            assert fix_result.actions[0].success is True
            assert "System Properties" in fix_result.actions[0].description


def test_fix_with_all_finding_types(module):
    """Test fix actions for all finding types."""
    from rescue.models import Finding

    check_result = Module().check(
        SystemProfile(
            platform=Platform.WIN32,
            os_name="Windows",
            os_version="11",
            architecture="x86_64",
            cpu_model="Intel Core i7",
            cpu_cores=8,
            ram_bytes=16 * 1024**3,
        )
    )

    findings = [
        Finding(
            title="Found 2 user profiles",
            description="Test",
            severity=Severity.INFO,
            category="performance",
            data={"type": "profiles_list", "count": 2, "total_size_formatted": "5.0 GB"},
        ),
        Finding(
            title="Found 1 orphaned profile",
            description="Test",
            severity=Severity.WARNING,
            category="performance",
            data={"type": "orphaned_profiles", "count": 1, "profiles": []},
        ),
        Finding(
            title="Found 1 temporary profile",
            description="Test",
            severity=Severity.WARNING,
            category="performance",
            data={"type": "temp_profiles", "count": 1, "profiles": []},
        ),
        Finding(
            title="Found 1 large profile",
            description="Test",
            severity=Severity.WARNING,
            category="performance",
            data={"type": "large_profiles", "count": 1, "profiles": []},
        ),
        Finding(
            title="Found 1 unused profile",
            description="Test",
            severity=Severity.WARNING,
            category="performance",
            data={"type": "unused_profiles", "count": 1, "profiles": []},
        ),
    ]
    check_result.findings = findings

    fix_result = module.fix(check_result, Mode.MANUAL)
    assert len(fix_result.actions) == 5
    assert all(a.success for a in fix_result.actions)


def test_sid_objects_from_powershell_are_normalised_to_strings():
    """Regression: this crashed the check on every real Windows machine.

    `Get-LocalUser | Select-Object SID | ConvertTo-Json` serialises the SID as
    a nested object, not the "S-1-5-21-…" string. Putting that straight into a
    set raised `TypeError: unhashable type: 'dict'`, so the whole check
    reported "unavailable" — on Windows, for a Windows-only module. The suite
    had never run on Windows, so nothing caught it.
    """
    from modules.performance.win_user_profiles import _sid_string

    assert _sid_string("S-1-5-21-1") == "S-1-5-21-1"
    assert _sid_string({"BinaryLength": 28, "Value": "S-1-5-21-2"}) == "S-1-5-21-2"
    assert _sid_string({"BinaryLength": 28}) == ""
    assert _sid_string(None) == ""
    assert _sid_string(1234) == ""


def test_user_accounts_handles_object_shaped_sids(module):
    payload = json.dumps([
        {"SID": {"BinaryLength": 28, "Value": "S-1-5-21-100"}},
        {"SID": "S-1-5-21-200"},
        {"SID": {"BinaryLength": 28}},
    ])
    completed = MagicMock(returncode=0, stdout=payload)
    with patch("subprocess.run", return_value=completed):
        assert module._get_user_accounts() == {"S-1-5-21-100", "S-1-5-21-200"}


def test_user_accounts_handles_a_single_user(module):
    """PowerShell emits an object, not a list, when there is exactly one user."""
    payload = json.dumps({"SID": {"Value": "S-1-5-21-solo"}})
    completed = MagicMock(returncode=0, stdout=payload)
    with patch("subprocess.run", return_value=completed):
        assert module._get_user_accounts() == {"S-1-5-21-solo"}


def test_user_accounts_survives_unexpected_json(module):
    """A check must degrade to "accounts not readable" (None), never raise."""
    completed = MagicMock(returncode=0, stdout='"just a string"')
    with patch("subprocess.run", return_value=completed):
        assert module._get_user_accounts() is None


LOCAL = "S-1-5-21-1234567890-1234567890-1234567890"


def _run_check(module, system_profile, profiles, accounts):
    with patch.object(module, "_get_user_profiles", return_value=profiles):
        with patch.object(module, "_get_user_accounts", return_value=accounts):
            with patch.object(module, "_get_directory_size_powershell", return_value=1024**3):
                return module.check(system_profile)


def _prof(path, sid, **kw):
    d = {"LocalPath": path, "SID": sid, "LastUseTime": "", "Special": False}
    d.update(kw)
    return d


def test_unreadable_account_list_does_not_mark_every_profile_leftover(module, system_profile):
    """Regression: when Get-LocalUser failed, every profile (even the signed-in one) was 'leftover'."""
    result = _run_check(module, system_profile, [_prof("C:\\Users\\me", LOCAL + "-1001")], None)
    assert not any(f.data.get("type") == "orphaned_profiles" for f in result.findings)
    assert any(f.code == "performance.win_user_profiles.couldnt_check" for f in result.findings)


def test_work_and_school_profiles_are_not_leftovers(module, system_profile):
    profiles = [
        _prof("C:\\Users\\me", LOCAL + "-1001"),
        _prof("C:\\Users\\corp.user", "S-1-5-21-555-666-777-4242"),  # domain account
        _prof("C:\\Users\\aad.user", "S-1-12-1-1111-2222-3333-4444"),  # Entra ID account
    ]
    result = _run_check(module, system_profile, profiles, {LOCAL + "-1001"})
    assert not any(f.data.get("type") == "orphaned_profiles" for f in result.findings)


def test_loaded_profile_is_never_a_leftover(module, system_profile):
    profiles = [_prof("C:\\Users\\me", LOCAL + "-1009", Loaded=True)]
    result = _run_check(module, system_profile, profiles, {LOCAL + "-1001"})
    assert not any(f.data.get("type") == "orphaned_profiles" for f in result.findings)


def test_folder_with_temp_in_its_name_is_not_a_temporary_profile(module, system_profile):
    profiles = [_prof("C:\\Users\\Temple", LOCAL + "-1001")]
    result = _run_check(module, system_profile, profiles, {LOCAL + "-1001"})
    assert not any(f.data.get("type") == "temp_profiles" for f in result.findings)


def test_ps51_date_format_for_last_use_is_read(module, system_profile):
    ms = int((datetime.now(timezone.utc) - timedelta(days=400)).timestamp() * 1000)
    profiles = [_prof("C:\\Users\\old", LOCAL + "-1001", LastUseTime=f"/Date({ms})/")]
    result = _run_check(module, system_profile, profiles, {LOCAL + "-1001"})
    assert any(f.data.get("type") == "unused_profiles" for f in result.findings)


def test_profile_listing_failure_is_not_clean(module, system_profile):
    with patch.object(module, "_get_user_profiles", return_value=None):
        result = module.check(system_profile)
    assert result.supported is False


def test_size_that_could_not_be_measured_is_not_zero(module):
    import subprocess
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("powershell", 120)):
        assert module._get_directory_size_powershell("C:\\Users\\x") is None
