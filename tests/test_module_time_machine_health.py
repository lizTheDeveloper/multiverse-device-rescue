import sys
from pathlib import Path
from unittest.mock import patch, MagicMock
from datetime import datetime, timedelta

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
    return next(m for m in modules if m.name == "time_machine_health")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# Real `tmutil` output: with nothing set up it prints
# "tmutil: No destinations configured." (exit 0); with a drive it prints a block
# between "====" lines with Name/Kind/Mount Point/ID (Mount Point only while plugged in).
import shutil
from collections import namedtuple

NONE_CONFIGURED = "tmutil: No destinations configured.\n"


def DEST(mounted=True, kind="Local"):
    return (
        "====================================================\n"
        "Name          : Example Backup\n"
        f"Kind          : {kind}\n"
        + ("Mount Point   : /Volumes/Example Backup\n" if mounted else "")
        + "ID            : 9F5ABDA2-0000-0000-0000-000000000000\n"
    )


_Usage = namedtuple("Usage", "total used free")


def _fake(dest=DEST(), latest="/Volumes/Example Backup/Backups.backupdb/Mac/Latest\n",
          status="Backup session status:\n{\n    Running = 0;\n}\n", log="",
          dest_rc=0, latest_rc=0, dest_exc=None):
    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["tmutil", "destinationinfo"]:
            if dest_exc:
                raise dest_exc
            return _make_subprocess_result(stdout=dest, returncode=dest_rc)
        if cmd[:2] == ["tmutil", "latestbackup"]:
            return _make_subprocess_result(stdout=latest, returncode=latest_rc)
        if cmd[:2] == ["tmutil", "status"]:
            return _make_subprocess_result(stdout=status)
        if cmd[0] == "log":
            return _make_subprocess_result(stdout=log)
        return _make_subprocess_result()
    return fake_run


def _check(days_old=2, free=2_000_000_000, total=5_000_000_000, **kw):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake(**kw)), \
            patch("shutil.disk_usage", return_value=_Usage(total, total - free, free)), \
            patch("modules.integrity.time_machine_health.Path.stat") as st:
        st.return_value.st_mtime = (datetime.now() - timedelta(days=days_old)).timestamp()
        return mod, mod.check(_make_profile())


def test_time_machine_health_discovered():
    mod = _get_module()
    assert mod.name == "time_machine_health"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_healthy_plugged_in_drive_has_no_warning():
    """Real tmutil output has no 'Mounted:' key; it used to read as 'not connected'."""
    _, result = _check()
    assert not any(f.severity in (Severity.CRITICAL, Severity.WARNING) for f in result.findings)
    assert any(f.data.get("check") == "backup_current" for f in result.findings)


def test_no_destination_configured_warns_only_when_tmutil_says_so():
    _, result = _check(dest=NONE_CONFIGURED)
    assert any(f.data.get("check") == "no_destination_configured" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)
    assert not any(f.severity == Severity.CRITICAL for f in result.findings)


def test_tmutil_failure_is_not_reported_as_no_backups():
    _, result = _check(dest="", dest_rc=1)
    assert result.supported is False and result.unsupported_reason
    assert not result.findings


def test_tmutil_timeout_is_not_reported_as_no_backups():
    import subprocess
    _, result = _check(dest_exc=subprocess.TimeoutExpired("tmutil", 15))
    assert result.supported is False


def test_unplugged_drive_warns_once():
    _, result = _check(dest=DEST(mounted=False))
    checks = [f.data.get("check") for f in result.findings]
    assert "destination_disconnected" in checks
    assert "backup_date_unknown" not in checks


def test_stale_backup_warns():
    _, result = _check(days_old=10)
    assert any(f.data.get("check") == "backup_stale" and f.severity == Severity.WARNING
               for f in result.findings)


def test_low_space_warns():
    _, result = _check(free=100_000_000)
    assert any(f.data.get("check") == "low_destination_space" for f in result.findings)


def test_unreadable_backup_date_is_info_not_warning():
    _, result = _check(latest="No machine directory found for host.\n", latest_rc=1)
    f = next(f for f in result.findings if f.data.get("check") == "backup_date_unknown")
    assert f.severity == Severity.INFO


def test_recent_errors_warn():
    _, result = _check(log="2026-10-23 E backupd [com.apple.TimeMachine] error: backup failed\n")
    assert any(f.data.get("check") == "recent_errors" for f in result.findings)


def test_backup_running_is_info():
    _, result = _check(status="Backup session status:\n{\n    Running = 1;\n}\n")
    assert any(f.data.get("check") == "backup_running" for f in result.findings)


def test_fix_actions_are_guidance():
    mod, result = _check(dest=NONE_CONFIGURED)
    fix = mod.fix(result, Mode.MANUAL)
    assert fix.actions and all(a.risk_level == RiskLevel.SAFE for a in fix.actions)


def test_time_machine_health_format_bytes():
    mod = _get_module()
    assert "B" in mod._format_bytes(512)
    assert "GB" in mod._format_bytes(1024 * 1024 * 1024 * 5)


def test_parse_real_destination_block():
    mod = _get_module()
    with patch("shutil.disk_usage", return_value=_Usage(5_000_000_000, 3_000_000_000, 2_000_000_000)):
        result = mod._parse_destination_info(DEST())
    assert result["name"] == "Example Backup"
    assert result["kind"] == "Local"
    assert result["connected"] is True
    assert result["bytes_available"] == 2_000_000_000
    assert mod._parse_destination_info(DEST(mounted=False))["connected"] is False


def test_unmounted_network_destination_is_normal_and_judged_by_backup_date():
    """NAS / Time Capsule are mounted only during a backup."""
    _, result = _check(dest=DEST(mounted=False, kind="Network"), days_old=2)
    checks = [f.data.get("check") for f in result.findings]
    assert "destination_disconnected" not in checks
    assert "backup_current" in checks
    _, result = _check(dest=DEST(mounted=False, kind="Network"), days_old=12)
    assert any(f.data.get("check") == "backup_stale" for f in result.findings)
