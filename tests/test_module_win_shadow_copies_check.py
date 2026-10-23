import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.WIN32,
        os_name="Windows 11",
        os_version="10.0.22621",
        architecture="AMD64",
        cpu_model="Intel(R) Core(TM) i7-9700K",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "win_shadow_copies_check")


_VSSADMIN_HEAD = (
    "vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\n"
    "(C) Copyright 2001-2013 Microsoft Corp.\n\n"
)

# Real `vssadmin list shadows` layout: one "Contents of shadow copy set" block per
# snapshot, with "Shadow Copy ID:" AND "Shadow Copy Volume:" lines inside it.
SHADOWS_TWO = _VSSADMIN_HEAD + """Contents of shadow copy set ID: {aaaaaaaa-0000-0000-0000-000000000001}
   Contained 1 shadow copies at creation time: 10/20/2026 8:00:12 AM
      Shadow Copy ID: {bbbbbbbb-0000-0000-0000-000000000001}
         Original Volume: (C:)\\\\?\\Volume{cccccccc-0000-0000-0000-000000000001}\\
         Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1
         Originating Machine: PC1
         Service Machine: PC1
         Provider: 'Microsoft Software Shadow Copy provider 1.0'
         Type: ClientAccessibleWriters
         Attributes: Persistent, Client-accessible, No auto release, Differential, Auto recovered

Contents of shadow copy set ID: {aaaaaaaa-0000-0000-0000-000000000002}
   Contained 1 shadow copies at creation time: 10/22/2026 9:30:45 PM
      Shadow Copy ID: {bbbbbbbb-0000-0000-0000-000000000002}
         Original Volume: (C:)\\\\?\\Volume{cccccccc-0000-0000-0000-000000000001}\\
         Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy2
         Originating Machine: PC1
         Service Machine: PC1
"""
NOTHING = _VSSADMIN_HEAD + "No items found that satisfy the query.\n"

STORAGE_C = _VSSADMIN_HEAD + """Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{cccccccc-0000-0000-0000-000000000001}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{cccccccc-0000-0000-0000-000000000001}\\
   Used Shadow Copy Storage space: 1.234 GB (0%)
   Allocated Shadow Copy Storage space: 1.500 GB (0%)
   Maximum Shadow Copy Storage space: 24.99 GB (5%)

"""
STORAGE_D_ONLY = STORAGE_C.replace("(C:)", "(D:)")
STORAGE_TINY = STORAGE_C.replace("24.99 GB (5%)", "300 MB (0%)")

SC_QUERY_RUNNING = "SERVICE_NAME: VSS\n        STATE              : 4  RUNNING\n"
SC_QUERY_STOPPED = "SERVICE_NAME: VSS\n        STATE              : 1  STOPPED\n"


def _make_run_result(
    vss_running=False,
    vss_disabled=False,
    shadows=SHADOWS_TWO,
    storage=STORAGE_C,
    vssadmin_denied=False,
):
    """Fake subprocess.run. By default VSS is stopped, which is its normal resting state."""

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = ""
        cmd_str = " ".join(cmd)

        if cmd_str == "sc qc VSS":
            start = "4   DISABLED" if vss_disabled else "3   DEMAND_START"
            result.stdout = f"SERVICE_NAME: VSS\n        START_TYPE         : {start}\n"
        elif cmd_str == "sc query VSS":
            result.stdout = SC_QUERY_RUNNING if vss_running else SC_QUERY_STOPPED
        elif cmd[0] == "vssadmin":
            if vssadmin_denied:
                result.returncode = 2
                result.stdout = (
                    "Error: You do not have the right permissions to run this tool.\n"
                    "Try running it from an elevated command prompt.\n"
                )
            elif "shadowstorage" in cmd_str:
                result.stdout = storage
            else:
                result.stdout = shadows
        else:
            raise AssertionError(f"unexpected command {cmd}")
        return result

    return fake_run


def _check(**kw):
    with patch("subprocess.run", side_effect=_make_run_result(**kw)):
        return _get_module().check(_make_profile())


def _checks(result):
    return [f.data.get("check") for f in result.findings]


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_shadow_copies_check"
    assert mod.category == "integrity"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_real_output_counts_snapshots_once_each():
    result = _check()
    f = next(f for f in result.findings if f.data.get("check") == "restore_points_available")
    assert f.data["count"] == 2
    assert f.data["oldest_date"] == "10/20/2026 8:00:12 AM"
    assert f.data["newest_date"] == "10/22/2026 9:30:45 PM"
    assert "24.99 GB" in f.description
    assert all(f.severity == Severity.INFO for f in result.findings)


def test_vss_stopped_on_demand_is_normal():
    result = _check(vss_running=False)
    assert "vss_disabled" not in _checks(result)


def test_vss_disabled_is_flagged():
    result = _check(vss_disabled=True)
    f = next(f for f in result.findings if f.data.get("check") == "vss_disabled")
    assert f.severity == Severity.WARNING


def test_no_storage_association_means_system_restore_off_and_is_informational():
    result = _check(shadows=NOTHING, storage=NOTHING)
    f = next(f for f in result.findings if f.data.get("check") == "restore_disabled")
    assert f.severity == Severity.INFO  # some new Windows PCs ship with it off
    assert "no_recovery_capability" not in _checks(result)
    assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_other_drive_only_does_not_count_as_system_drive_protection():
    result = _check(shadows=NOTHING, storage=STORAGE_D_ONLY)
    assert "restore_disabled" in _checks(result)


def test_enabled_with_no_snapshots_yet():
    result = _check(shadows=NOTHING, storage=STORAGE_C)
    assert _checks(result) == ["vss_healthy"]


def test_not_admin_is_couldnt_check_not_off():
    # Without admin rights nothing about System Restore can be read: not "off", not "clean"
    result = _check(vssadmin_denied=True)
    assert result.supported is False
    assert "restore_disabled" not in _checks(result)
    # ...but a Disabled VSS service is still reported, with the couldn't-check note
    result = _check(vssadmin_denied=True, vss_disabled=True)
    assert "vss_disabled" in _checks(result)
    cc = next(f for f in result.findings if f.data.get("check") == "restore_unknown")
    assert cc.code == "integrity.win_shadow_copies_check.couldnt_check"


def test_nothing_readable_is_unsupported():
    def fail(cmd, **kw):
        r = MagicMock()
        r.returncode = 1
        r.stdout = ""
        r.stderr = "denied"
        return r

    with patch("subprocess.run", side_effect=fail):
        result = _get_module().check(_make_profile())
    assert result.supported is False


def test_small_storage_only_for_a_sliver():
    assert "small_storage_allocation" not in _checks(_check(storage=STORAGE_C))
    f = next(f for f in _check(storage=STORAGE_TINY).findings
             if f.data.get("check") == "small_storage_allocation")
    assert f.severity == Severity.INFO


def test_fix_actions_are_informational():
    mod = _get_module()
    for kw in ({}, {"vss_disabled": True}, {"shadows": NOTHING, "storage": NOTHING}):
        with patch("subprocess.run", side_effect=_make_run_result(**kw)):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.MANUAL)
        assert len(fix.actions) > 0
        assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)
