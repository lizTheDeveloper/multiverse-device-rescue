import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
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
    return next(m for m in modules if m.name == "win_dism_health")


_BANNER = """
Deployment Image Servicing and Management tool
Version: 10.0.22621.1

Image Version: 10.0.22621.2428

"""

# Strings from DISM /CheckHealth (Microsoft docs / real runs)
CHECK_HEALTHY = _BANNER + "No component store corruption detected.\nThe operation completed successfully.\n"
CHECK_REPAIRABLE = _BANNER + "The component store is repairable.\nThe operation completed successfully.\n"
CHECK_NOT_REPAIRABLE = _BANNER + "The component store is not repairable.\nThe operation completed successfully.\n"
# Not elevated: exit code 740
CHECK_NOT_ELEVATED = (
    "\nDeployment Image Servicing and Management tool\nVersion: 10.0.22621.1\n\n"
    "Error: 740\n\nElevated permissions are required to run DISM.\n"
    "Use an elevated command prompt to complete these tasks.\n"
)


def _analyze(explorer, actual, recommended):
    return _BANNER + f"""[==========================100.0%==========================]

Component Store (WinSxS) information:

Windows Explorer Reported Size of Component Store : {explorer}

Actual Size of Component Store : {actual}

    Shared with Windows : 5.32 GB
    Backups and Disabled Features : 1.07 GB
    Cache and Temporary Data : 125.10 MB

Date of Last Cleanup : 2023-03-01 14:28:54

Number of Reclaimable Packages : 1
Component Store Cleanup Recommended : {recommended}

The operation completed successfully.
"""


ANALYZE_NORMAL = _analyze("7.12 GB", "6.52 GB", "No")
ANALYZE_CLEANUP = _analyze("9.50 GB", "8.10 GB", "Yes")
# Explorer reports >10 GB because hard links are counted twice; actual size is normal.
ANALYZE_HARDLINKS = _analyze("12.40 GB", "7.00 GB", "No")
ANALYZE_BIG = _analyze("16.00 GB", "15.50 GB", "No")


def _result(stdout="", returncode=0):
    r = MagicMock()
    r.stdout = stdout
    r.stderr = ""
    r.returncode = returncode
    return r


def _fake_run(check=CHECK_HEALTHY, analyze=ANALYZE_NORMAL, check_rc=0, analyze_rc=0):
    def fake(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if "CheckHealth" in cmd_str:
            return _result(check, check_rc)
        if "AnalyzeComponentStore" in cmd_str:
            return _result(analyze, analyze_rc)
        raise AssertionError(f"unexpected command {cmd}")
    return fake


def _check(**kw):
    with patch("subprocess.run", side_effect=_fake_run(**kw)):
        return _get_module().check(_make_profile())


def _checks(result):
    return [f.data.get("check") for f in result.findings]


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_dism_health"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.WIN32 in mod.platforms


def test_healthy_store_is_reported_healthy():
    result = _check()
    assert _checks(result) == ["healthy"]
    assert result.findings[0].severity == Severity.INFO


def test_repairable_is_warning_not_critical():
    result = _check(check=CHECK_REPAIRABLE)
    f = next(f for f in result.findings if f.data["check"] == "repairable")
    assert f.severity == Severity.WARNING
    assert "repair" in f.title.lower()


def test_not_repairable_is_critical_damage():
    result = _check(check=CHECK_NOT_REPAIRABLE)
    f = next(f for f in result.findings if f.data["check"] == "corrupted")
    assert f.severity == Severity.CRITICAL
    assert "damaged" in f.title.lower()


def test_not_elevated_is_couldnt_check_not_silence():
    result = _check(check=CHECK_NOT_ELEVATED, check_rc=740,
                    analyze=CHECK_NOT_ELEVATED, analyze_rc=740)
    assert _checks(result) == ["health_check_failed", "analyze_failed"]
    assert all(f.severity == Severity.INFO for f in result.findings)
    assert "healthy" not in " ".join(f.title.lower() for f in result.findings)


def test_unrecognised_output_is_couldnt_check():
    # e.g. a non-English Windows: exit 0 but none of the English phrases
    result = _check(check=_BANNER + "Es wurde keine Beschädigung gefunden.\n")
    assert "health_check_failed" in _checks(result)
    assert "healthy" not in _checks(result)


def test_cleanup_recommended_parsed_from_real_line():
    result = _check(analyze=ANALYZE_CLEANUP)
    f = next(f for f in result.findings if f.data["check"] == "cleanup_recommended")
    assert f.data["store_size"] == "8.10 GB"
    assert f.severity == Severity.INFO


def test_explorer_reported_size_with_hard_links_is_not_large():
    result = _check(analyze=ANALYZE_HARDLINKS)
    assert "exceeds_10gb" not in _checks(result)
    assert "cleanup_recommended" not in _checks(result)


def test_actual_size_over_10gb_is_info():
    result = _check(analyze=ANALYZE_BIG)
    f = next(f for f in result.findings if f.data["check"] == "exceeds_10gb")
    assert f.severity == Severity.INFO


def test_no_unrelated_wmi_or_event_queries():
    seen = []

    def spy(cmd, **kw):
        seen.append(" ".join(cmd))
        return _fake_run()(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        _get_module().check(_make_profile())
    assert all("Dism.exe" in c for c in seen)


def test_fix_actions_are_informational():
    mod = _get_module()
    for kw in ({}, {"check": CHECK_REPAIRABLE, "analyze": ANALYZE_CLEANUP},
               {"check": CHECK_NOT_REPAIRABLE}):
        with patch("subprocess.run", side_effect=_fake_run(**kw)):
            check_result = mod.check(_make_profile())
        fix_result = mod.fix(check_result, Mode.AUTO)
        assert len(fix_result.actions) > 0
        for action in fix_result.actions:
            assert action.risk_level == RiskLevel.SAFE
            assert action.success is True


def test_subprocess_error_is_couldnt_check():
    def boom(cmd, **kw):
        raise OSError("missing")

    with patch("subprocess.run", side_effect=boom):
        result = _get_module().check(_make_profile())
    assert _checks(result) == ["health_check_failed", "analyze_failed"]


def test_cannot_be_repaired_wording_is_corrupted():
    result = _check(check=_BANNER + "The component store cannot be repaired.\n")
    assert "corrupted" in _checks(result)
