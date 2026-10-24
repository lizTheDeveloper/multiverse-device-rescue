import sys
import json
from pathlib import Path
from unittest.mock import patch, MagicMock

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
    return next(m for m in modules if m.name == "homebrew_health")


def _make_subprocess_result(stdout="", stderr="", returncode=0):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


# Real Homebrew 7 output, captured on a Mac: `brew list --json=v1` is rejected
# ("Error: needless argument: --json=v1"); `brew doctor` writes its warnings to
# stderr and exits 1; `brew outdated --json=v2` has name/installed_versions/current_version.
DOCTOR_STDERR = (
    "Please note that these warnings are just used to help the Homebrew maintainers\n"
    "with debugging if you file an issue.\n\n"
    "Warning: A newer Command Line Tools release is available.\n"
    "Update them from Software Update in System Settings.\n\n"
    "Warning: Some installed kegs have no formulae!\n"
    "This means they were installed with an API or a tap that is no longer available.\n\n"
    "Warning: You have unlinked kegs in your Cellar.\n"
)


def _outdated_json(n):
    return json.dumps({
        "formulae": [
            {"name": f"pkg{i}", "installed_versions": ["1.0"], "current_version": "2.0",
             "pinned": False, "pinned_version": None}
            for i in range(n)
        ],
        "casks": [],
    })


def _fake_brew(doctor=("Your system is ready to brew.\n", "", 0), outdated=None,
               formulae="git\npython\nnode\n", casks="chrome\n", installed=True):
    outdated = outdated if outdated is not None else _outdated_json(0)

    def fake_run(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if cmd_str == "which brew":
            return _make_subprocess_result("/opt/homebrew/bin/brew\n", "", 0 if installed else 1)
        if "doctor" in cmd_str:
            return _make_subprocess_result(*doctor)
        if "outdated --json=v2" in cmd_str:
            return _make_subprocess_result(outdated)
        if "outdated" in cmd_str:
            return _make_subprocess_result("Error: needless argument: --json=v1", "", 1)
        if "list --json" in cmd_str:
            return _make_subprocess_result("", "Error: needless argument: --json=v1", 1)
        if "list --formula -1" in cmd_str:
            return _make_subprocess_result(formulae)
        if "list --cask -1" in cmd_str:
            return _make_subprocess_result(casks)
        return _make_subprocess_result()
    return fake_run


def _check(fake):
    mod = _get_module()
    with patch("subprocess.run", side_effect=fake), \
         patch("os.path.exists", side_effect=lambda p: False if "bin/brew" in str(p) else True), \
         patch.object(type(mod), "_get_cache_size", lambda self: 0):
        return mod.check(_make_profile())


def test_homebrew_health_discovered():
    mod = _get_module()
    assert mod.name == "homebrew_health"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_homebrew_not_installed():
    result = _check(_fake_brew(installed=False))
    assert not result.has_issues


def test_homebrew_healthy_counts_packages():
    result = _check(_fake_brew())
    assert [f.data["check"] for f in result.findings] == ["homebrew_summary"]
    d = result.findings[0].data
    assert d["installed_count"] == 4  # 3 formulae + 1 cask
    assert d["outdated_count"] == 0
    assert d["doctor_issues_count"] == 0


def test_homebrew_doctor_warnings_are_read_from_stderr():
    """Regression: warnings are on stderr and the exit status is 1."""
    result = _check(_fake_brew(doctor=("", DOCTOR_STDERR, 1)))
    f = next(f for f in result.findings if f.data["check"] == "brew_doctor_issues")
    assert f.data["count"] == 3
    assert f.severity == Severity.INFO  # housekeeping notes, not a security risk
    summary = next(f for f in result.findings if f.data["check"] == "homebrew_summary")
    assert summary.data["doctor_issues_count"] == 3


def test_homebrew_many_outdated_uses_json_v2():
    result = _check(_fake_brew(outdated=_outdated_json(25)))
    f = next(f for f in result.findings if f.data["check"] == "outdated_packages")
    assert f.data["count"] == 25
    assert f.severity == Severity.WARNING


def test_homebrew_failed_reads_are_not_zero():
    """A failed doctor / outdated / list must say it couldn't check, never '0'."""
    def failing(cmd, **kwargs):
        cmd_str = " ".join(cmd)
        if cmd_str == "which brew":
            return _make_subprocess_result("/opt/homebrew/bin/brew\n")
        return _make_subprocess_result("", "Error: boom", 3)
    result = _check(failing)
    summary = next(f for f in result.findings if f.data["check"] == "homebrew_summary")
    assert summary.data["installed_count"] is None
    assert summary.data["outdated_count"] is None
    assert summary.data["doctor_issues_count"] is None
    assert "None" not in summary.title + summary.description
    cc = next(f for f in result.findings if f.data["check"] == "couldnt_check")
    assert cc.code == "integrity.homebrew_health.couldnt_check"
    assert len(cc.data["not_checked"]) == 3


def test_homebrew_never_updates_or_prompts():
    seen = []
    base = _fake_brew()

    def spy(cmd, **kwargs):
        seen.append(kwargs)
        return base(cmd, **kwargs)
    _check(spy)
    brew_calls = [k for k in seen if k.get("env")]
    assert brew_calls
    for k in brew_calls:
        assert k["env"]["HOMEBREW_NO_AUTO_UPDATE"] == "1"
        assert k["stdin"] is not None and k["timeout"]


def test_homebrew_fix_is_informational():
    mod = _get_module()
    check = _check(_fake_brew(doctor=("", DOCTOR_STDERR, 1)))
    fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert len(fix.actions) > 0


def test_homebrew_fix_multiple_issues():
    mod = _get_module()
    check = _check(_fake_brew(doctor=("", DOCTOR_STDERR, 1), outdated=_outdated_json(25)))
    fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert any("doctor" in a.title.lower() for a in fix.actions)
    assert any("outdated" in a.title.lower() for a in fix.actions)


def test_emitted_codes_are_declared():
    mod = _get_module()
    result = _check(_fake_brew(doctor=("", DOCTOR_STDERR, 1), outdated=_outdated_json(25)))
    for f in result.findings:
        assert f.code is None or f.code in mod.emits_codes


def test_total_brew_time_budget_turns_late_calls_into_couldnt_check():
    mod = _get_module()
    clock = {"t": 0.0}
    base = _fake_brew(doctor=("", DOCTOR_STDERR, 1))
    seen = []

    def run(cmd, **kw):
        if cmd[0] == "which" or "brew" not in cmd[0]:
            return base(cmd, **kw)
        seen.append(kw["timeout"])
        clock["t"] += 30.0
        return base(cmd, **kw)

    with patch("modules.integrity.homebrew_health.time.monotonic", side_effect=lambda: clock["t"]):
        result = _check(run)
    assert all(t <= 30 for t in seen)
    assert sum(seen) <= 45.0 + 1e-6 or len(seen) <= 2
    cc = next(f for f in result.findings if f.data["check"] == "couldnt_check")
    assert cc.data["not_checked"]
