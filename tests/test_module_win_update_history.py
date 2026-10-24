import json
import sys
from datetime import datetime, timedelta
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
    return next(m for m in modules if m.name == "win_update_history")


def _day(days_ago):
    return (datetime.now() - timedelta(days=days_ago)).strftime("%Y-%m-%d")


def _hotfixes(*days_ago):
    return json.dumps([{"KB": f"KB50000{i}", "InstalledOn": _day(d)} for i, d in enumerate(days_ago)])


SC_QC = "[SC] QueryServiceConfig SUCCESS\n\nSERVICE_NAME: wuauserv\n        TYPE               : 20  WIN32_SHARE_PROCESS\n        START_TYPE         : {t}\n"
SC_MANUAL = SC_QC.format(t="3   DEMAND_START")
SC_DISABLED = SC_QC.format(t="4   DISABLED")


def _fake_run(sc=SC_MANUAL, sc_rc=0, hot=None, hot_rc=0, pending="0\n", pending_rc=0, failed="0\n", failed_rc=0):
    if hot is None:
        hot = _hotfixes(5, 20)

    def fake(cmd, **kwargs):
        r = MagicMock()
        r.stderr = ""
        r.returncode = 0
        r.stdout = ""
        if cmd[0] == "sc":
            r.stdout, r.returncode = sc, sc_rc
        elif cmd[0] == "powershell":
            c = cmd[-1]
            if "Get-HotFix" in c:
                r.stdout, r.returncode = hot, hot_rc
            elif "Microsoft.Update.Session" in c:
                r.stdout, r.returncode = pending, pending_rc
            elif "WindowsUpdateClient" in c:
                r.stdout, r.returncode = failed, failed_rc
            else:
                raise AssertionError(c)
        else:
            raise AssertionError(cmd)
        return r
    return fake


def _check(**kw):
    with patch("subprocess.run", side_effect=_fake_run(**kw)):
        return _get_module().check(_make_profile())


def _checks(result):
    return [f.data.get("check") for f in result.findings]


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_update_history"
    assert mod.category == "integrity"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_healthy_machine_with_stopped_on_demand_service():
    result = _check()
    assert not [f for f in result.findings if f.severity != Severity.INFO]
    assert "service_stopped" not in _checks(result)


def test_disabled_service_is_warning():
    f = next(f for f in _check(sc=SC_DISABLED).findings if f.data["check"] == "service_stopped")
    assert f.severity == Severity.WARNING


def test_service_unreadable_is_info_couldnt_check():
    result = _check(sc="", sc_rc=1)
    f = next(f for f in result.findings if f.data["check"] == "service_check_failed")
    assert f.severity == Severity.INFO and f.code == "integrity.win_update_history.couldnt_check"


def test_old_hotfix_list_is_warning_not_critical_and_hedged():
    f = next(f for f in _check(hot=_hotfixes(120)).findings if f.data["check"] == "no_updates_90_days")
    assert f.severity == Severity.WARNING
    assert "can miss some updates" in f.description


def test_30_day_gap_is_informational():
    f = next(f for f in _check(hot=_hotfixes(45)).findings if f.data["check"] == "no_updates_30_days")
    assert f.severity == Severity.INFO


def test_failed_search_is_not_zero_pending():
    result = _check(pending="", pending_rc=1)
    assert "pending_unreadable" in _checks(result)
    assert "all_healthy" not in _checks(result)


def test_pending_count_from_local_search():
    f = next(f for f in _check(pending="3\n").findings if f.data["check"] == "pending_updates")
    assert f.data["pending_count"] == 3


def test_search_is_local_not_online():
    seen = []

    def spy(cmd, **kw):
        seen.append(cmd[-1])
        return _fake_run()(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        _get_module().check(_make_profile())
    q = next(c for c in seen if "Microsoft.Update.Session" in c)
    assert "$s.Online = $false" in q


def test_failed_updates_counted_from_windowsupdateclient_event_20():
    f = next(f for f in _check(failed="2\n").findings if f.data["check"] == "failed_updates")
    assert f.data["failed_count"] == 2 and f.severity == Severity.WARNING


def test_unreadable_event_log_is_not_zero_failures():
    result = _check(failed="", failed_rc=1)
    assert "failed_unreadable" in _checks(result)
    assert "all_healthy" not in _checks(result)


def test_hotfix_failure_is_not_no_updates():
    result = _check(hot="", hot_rc=1)
    assert "history_unreadable" in _checks(result)
    assert "no_update_history" not in _checks(result)


def test_fix_actions_are_informational():
    mod = _get_module()
    for kw in ({}, {"sc": SC_DISABLED}, {"hot": _hotfixes(120)}, {"pending": "4\n"}):
        with patch("subprocess.run", side_effect=_fake_run(**kw)):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.AUTO)
        assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)


def test_subprocess_error_gives_only_couldnt_check_notes():
    def boom(cmd, **kw):
        raise OSError("x")

    with patch("subprocess.run", side_effect=boom):
        result = _get_module().check(_make_profile())
    assert all(f.severity == Severity.INFO for f in result.findings)
    assert "all_healthy" not in _checks(result)


def test_advice_does_not_disable_antivirus_or_delete_softwaredistribution():
    mod = _get_module()
    for kw in ({"hot": _hotfixes(120)}, {"failed": "2\n"}):
        with patch("subprocess.run", side_effect=_fake_run(**kw)):
            fix = mod.fix(mod.check(_make_profile()), Mode.AUTO)
        text = " ".join(a.description for a in fix.actions).lower()
        assert "disable antivirus" not in text and "softwaredistribution" not in text


def test_healthy_message_does_not_claim_recent_list_when_empty_or_old():
    r = _check(hot="[]")
    f = next(f for f in r.findings if f.data.get("check") == "all_healthy")
    assert "is recent" not in f.description
    r = _check(hot=_hotfixes(5))
    f = next(f for f in r.findings if f.data.get("check") == "all_healthy")
    assert "is recent" in f.description
