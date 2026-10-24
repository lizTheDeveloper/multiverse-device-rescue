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
    return next(m for m in modules if m.name == "win_sfc_check")


def _ts(days_ago, minutes=0):
    return (datetime.now() - timedelta(days=days_ago) + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")


# Real CBS.log [SR] lines: "<time>, Info  CSI  <id> [SR] <message>". A real run writes
# "Beginning Verify and Repair transaction" ... "Verify complete" once per batch of 100
# components, so one run has many batches a minute or so apart. The corruption is put in
# the FIRST batch; the last batches are clean.
def _run_lines(days_ago, cannot=(), repaired=(), batches=4):
    out = []
    for b in range(batches):
        t = _ts(days_ago, minutes=b * 2)
        out.append(f"{t}, Info                  CSI    00000006 [SR] Verifying 100 components")
        out.append(f"{t}, Info                  CSI    00000007 [SR] Beginning Verify and Repair transaction")
        if b == 0:
            for f in cannot:
                out.append(
                    f"{t}, Info                  CSI    00000008 [SR] Cannot repair member file "
                    f"[l:{len(f)}]'{f}' of Microsoft-Windows-Foo, Version = 10.0.22621.1, Pkt = {{l:8 b:31bf3856ad364e35}}"
                )
            for f in repaired:
                out.append(
                    f"{t}, Info                  CSI    00000009 [SR] Repairing corrupted file "
                    f"\\??\\C:\\Windows\\System32\\{f} from store"
                )
        out.append(f"{t}, Info                  CSI    0000000a [SR] Verify complete")
    return "\n".join(out) + "\n"


REG_PENDING = (
    "\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\n"
    "    PendingFileRenameOperations    REG_MULTI_SZ    \\??\\C:\\Temp\\a.tmp\\0\\0\\??\\C:\\Temp\\b.tmp\\0\\0\n\n"
)


def _fake_run(cbs="", cbs_rc=0, reg=None, reg_rc=1):
    def fake(cmd, **kwargs):
        r = MagicMock()
        r.stderr = ""
        r.returncode = 0
        r.stdout = ""
        if cmd[0] == "powershell":
            r.stdout, r.returncode = cbs, cbs_rc
        elif cmd[0] == "reg":
            r.returncode = reg_rc
            r.stdout = reg or ""
        else:
            raise AssertionError(f"unexpected {cmd}")
        return r
    return fake


def _check(**kw):
    with patch("subprocess.run", side_effect=_fake_run(**kw)):
        return _get_module().check(_make_profile())


def _checks(result):
    return [f.data.get("check") for f in result.findings]


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_sfc_check"
    assert mod.category == "integrity"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_clean_run_is_not_reported_as_broken_files():
    result = _check(cbs=_run_lines(5))
    assert _checks(result) == ["no_violations"]
    assert result.findings[0].severity == Severity.INFO


def test_cannot_repair_counts_distinct_files_once():
    cbs = _run_lines(5, cannot=["a.dll", "b.dll", "a.dll"])
    result = _check(cbs=cbs)
    f = next(f for f in result.findings if f.data["check"] == "cannot_repair")
    assert f.data["count"] == 2
    assert f.data["files"] == ["a.dll", "b.dll"]
    assert f.severity == Severity.WARNING
    assert "(on " in f.description


def test_repaired_files_are_counted_and_informational():
    result = _check(cbs=_run_lines(5, repaired=["x.dll", "y.dll"]))
    f = next(f for f in result.findings if f.data["check"] == "repaired")
    assert f.data["count"] == 2
    assert f.severity == Severity.INFO
    assert not any(c == "cannot_repair" for c in _checks(result))


def test_only_the_latest_run_counts():
    old = _run_lines(80, cannot=["old.dll"])
    new = _run_lines(2)
    result = _check(cbs=old + new)
    assert "cannot_repair" not in _checks(result)
    assert "no_violations" in _checks(result)


def test_old_scan_is_informational_not_a_nag_warning():
    result = _check(cbs=_run_lines(120))
    f = next(f for f in result.findings if f.data["check"] == "stale_scan")
    assert f.severity == Severity.INFO


def test_output_contains_no_json_pattern_text():
    """The regex in the PowerShell command must never be mistaken for a log finding."""
    seen = []

    def spy(cmd, **kw):
        seen.append(cmd[-1] if cmd[0] == "powershell" else "")
        r = MagicMock()
        r.returncode = 1
        r.stdout = ""
        r.stderr = ""
        return r

    with patch("subprocess.run", side_effect=spy):
        _get_module().check(_make_profile())
    cmd = next(c for c in seen if c)
    assert "ConvertTo-Json" not in cmd and "ForEach-Object { $_.Line }" in cmd


def test_pattern_text_alone_is_not_a_finding():
    # What the old JSON of MatchInfo objects contained on every match
    junk = '"Pattern": "Cannot repair|successfully repaired|no integrity violations",\n'
    result = _check(cbs=junk * 5)
    assert not any(c in ("cannot_repair", "repaired") for c in _checks(result))


def test_unreadable_log_is_couldnt_check_not_fine():
    result = _check(cbs="", cbs_rc=1, reg_rc=1)
    f = next(f for f in result.findings if f.data["check"] == "cbs_log_failed")
    assert f.severity == Severity.INFO
    assert f.code == "integrity.win_sfc_check.couldnt_check"
    assert "no_violations" not in _checks(result)


def test_empty_log_says_nothing_not_all_clear():
    result = _check(cbs="")
    assert "no_violations" not in _checks(result)
    assert "cannot_repair" not in _checks(result)


def test_pending_file_operations_counted_from_real_multi_sz():
    result = _check(cbs=_run_lines(3), reg=REG_PENDING, reg_rc=0)
    f = next(f for f in result.findings if f.data["check"] == "pending_operations")
    assert f.data["count"] == 2
    assert f.severity == Severity.INFO


def test_no_pending_operations_when_value_missing():
    result = _check(cbs=_run_lines(3), reg_rc=1)
    assert "pending_operations" not in _checks(result)


def test_subprocess_error_is_unsupported():
    def boom(cmd, **kw):
        raise OSError("x")

    with patch("subprocess.run", side_effect=boom):
        result = _get_module().check(_make_profile())
    assert result.supported is False


def test_fix_actions_are_informational():
    mod = _get_module()
    for kw in (
        {"cbs": _run_lines(5, cannot=["a.dll"])},
        {"cbs": _run_lines(5, repaired=["a.dll"]), "reg": REG_PENDING, "reg_rc": 0},
        {"cbs": _run_lines(120)},
    ):
        with patch("subprocess.run", side_effect=_fake_run(**kw)):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.AUTO)
        assert len(fix.actions) > 0
        assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)


def test_corruption_in_an_early_batch_of_the_latest_run_is_not_lost():
    result = _check(cbs=_run_lines(2, cannot=["a.dll"]))
    assert "cannot_repair" in _checks(result)
    assert "no_violations" not in _checks(result)


def test_repair_prefix_is_stripped_from_names():
    from modules.integrity.win_sfc_check import _parse_cbs_results
    r = _parse_cbs_results(_run_lines(2, repaired=["x.dll"]))
    assert r["repaired_count"] == 1
