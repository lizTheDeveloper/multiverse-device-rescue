import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import Mode, Platform, RiskLevel, Severity, SystemProfile
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.WIN32,
        os_name="Windows",
        os_version="11",
        architecture="x86_64",
        cpu_model="Intel Core i7",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "win_windows_update_status")


def _res(stdout="", stderr="", returncode=0):
    r = MagicMock()
    r.stdout = stdout
    r.stderr = stderr
    r.returncode = returncode
    return r


# Real `sc query` / `sc qc` output (Microsoft docs: sc query, sc qc).
def _sc_query(state):
    names = {1: "STOPPED", 4: "RUNNING"}
    return (
        "\r\nSERVICE_NAME: wuauserv\r\n"
        "        TYPE               : 20  WIN32_SHARE_PROCESS\r\n"
        f"        STATE              : {state}  {names[state]}\r\n"
        "                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\r\n"
        "        WIN32_EXIT_CODE    : 0  (0x0)\r\n"
    )


def _sc_qc(start):
    names = {2: "AUTO_START", 3: "DEMAND_START", 4: "DISABLED"}
    return (
        "[SC] QueryServiceConfig SUCCESS\r\n\r\nSERVICE_NAME: wuauserv\r\n"
        "        TYPE               : 20  WIN32_SHARE_PROCESS\r\n"
        f"        START_TYPE         : {start}   {names[start]}\r\n"
        "        ERROR_CONTROL      : 1   NORMAL\r\n"
        "        BINARY_PATH_NAME   : C:\\Windows\\system32\\svchost.exe -k netsvcs -p\r\n"
        "        DISPLAY_NAME       : Windows Update\r\n"
    )


def _days_ago(n):
    return (datetime.now() - timedelta(days=n)).strftime("%Y-%m-%d") + "\r\n"


PENDING_MANDATORY = """[
  {"Title": "2024-06 Cumulative Update for Windows 11 (KB5000123)", "IsMandatory": true},
  {"Title": "2024-06 Security Update for Microsoft Defender (KB5000124)", "IsMandatory": true}
]"""

# `reg query ... /v PauseUpdatesExpiryTime` prints a REG_SZ ISO timestamp.
def _reg_paused(days_ahead):
    when = (datetime.now(timezone.utc) + timedelta(days=days_ahead)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings\r\n"
        f"    PauseUpdatesExpiryTime    REG_SZ    {when}\r\n\r\n"
    )


REG_ABSENT = "ERROR: The system was unable to find the specified registry key or value.\r\n"


def _fake(
    state=4, start=3, hotfix=None, pending="[]", failed="0\r\n", pause=None,
    fail=(),
):
    """Build a fake subprocess.run. ``fail`` names sources that exit non-zero."""
    hotfix = hotfix if hotfix is not None else _days_ago(2)

    def run(cmd, **kw):
        c = " ".join(cmd)
        if cmd[:2] == ["sc", "query"]:
            return _res(_sc_query(state), returncode=1 if "sc" in fail else 0)
        if cmd[:2] == ["sc", "qc"]:
            return _res(_sc_qc(start), returncode=1 if "sc" in fail else 0)
        if cmd[0] == "reg":
            if "reg" in fail:
                return _res("", "ERROR: Access is denied.", 1)
            if pause is None:
                return _res("", REG_ABSENT, 1)
            return _res(pause)
        if "Get-HotFix" in c:
            return _res(hotfix, returncode=1 if "hotfix" in fail else 0)
        if "IsInstalled=0" in c:
            return _res(pending, returncode=1 if "pending" in fail else 0)
        if "Get-WinEvent" in c:
            return _res(failed, returncode=1 if "failed" in fail else 0)
        return _res()

    return run


def _check(**kw):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake(**kw)):
        return mod, mod.check(_make_profile())


def test_win_windows_update_status_discovered():
    mod = _get_module()
    assert mod.name == "win_windows_update_status"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.WIN32 in mod.platforms


def test_healthy():
    _, result = _check()
    assert all(f.severity == Severity.INFO for f in result.findings)
    assert any(f.data.get("check") == "updates_current" for f in result.findings)
    assert not any(f.code for f in result.findings)


def test_service_disabled_is_critical():
    _, result = _check(state=1, start=4)
    crit = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert crit and "turned off" in crit[0].title.lower()


def test_stopped_on_demand_service_is_not_a_warning():
    """wuauserv is normally stopped (demand start); that is not a problem."""
    _, result = _check(state=1, start=3)
    assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_old_updates_warns_not_critical():
    _, result = _check(hotfix=_days_ago(100))
    f = [x for x in result.findings if x.data.get("check") == "no_recent_updates"]
    assert f and f[0].severity == Severity.WARNING


def test_forty_days_is_not_a_warning():
    _, result = _check(hotfix=_days_ago(40))
    assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_mandatory_updates_pending():
    _, result = _check(pending=PENDING_MANDATORY)
    w = [f for f in result.findings if f.severity == Severity.WARNING]
    assert w and "important updates" in w[0].title.lower()


def test_failed_updates_bare_count_and_table_count():
    for out in ("3\r\n", "\r\nCount\r\n-----\r\n    3\r\n\r\n"):
        _, result = _check(failed=out)
        w = [f for f in result.findings if f.data.get("check") == "failed_updates"]
        assert w and w[0].data["failure_count"] == 3


def test_active_pause_is_warned():
    _, result = _check(pause=_reg_paused(5))
    w = [f for f in result.findings if f.data.get("check") == "updates_paused"]
    assert w and "None" not in w[0].description and "unknown" not in w[0].description


def test_stale_pause_key_is_not_a_pause():
    """Regression: any PauseUpdatesExpiryTime value counted as paused, even a past one."""
    _, result = _check(pause=_reg_paused(-30))
    assert not [f for f in result.findings if f.data.get("check") == "updates_paused"]


def test_unreadable_sources_are_not_reported_healthy():
    _, result = _check(fail=("hotfix", "pending", "failed", "reg", "sc"))
    assert not any(f.data.get("check") == "status_healthy" for f in result.findings)
    cc = [f for f in result.findings if f.code == "integrity.win_windows_update_status.couldnt_check"]
    assert cc and "not the same as a clean result" in cc[0].description


def test_all_commands_missing_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=FileNotFoundError("x")):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") == "status_healthy" for f in result.findings)
    assert any(f.code and f.code.endswith("couldnt_check") for f in result.findings)


def test_fix_actions_are_safe():
    for kw in ({"state": 1, "start": 4}, {"pending": PENDING_MANDATORY}, {}):
        mod, check = _check(**kw)
        fix = mod.fix(check, Mode.AUTO)
        assert fix.actions
        assert all(a.risk_level == RiskLevel.SAFE and a.success for a in fix.actions)


def test_security_category_update_is_a_warning_even_when_not_mandatory():
    """Regression: IsMandatory is rarely set, so waiting security updates read as optional."""
    pending = json.dumps([{
        "Title": "2026-10 Cumulative Update for Windows 11 (KB5099999)",
        "IsMandatory": False, "MsrcSeverity": "Critical",
        "Categories": "Security Updates,Windows 11",
    }])
    _, result = _check(pending=pending)
    w = [f for f in result.findings if f.data.get("check") == "pending_mandatory_updates"]
    assert w and w[0].severity == Severity.WARNING


def test_optional_only_update_stays_information():
    pending = json.dumps({"Title": "Driver X", "IsMandatory": False, "MsrcSeverity": "",
                          "Categories": "Drivers"})
    _, result = _check(pending=pending)
    assert [f for f in result.findings if f.data.get("check") == "pending_optional_updates"]


def test_empty_queue_has_no_zero_optional_line_and_summary_shows():
    _, result = _check(pending="[]", hotfix=_days_ago(2))
    assert not any("optional update" in f.title for f in result.findings)
    assert not any(f.data.get("check", "").startswith("pending") for f in result.findings)
