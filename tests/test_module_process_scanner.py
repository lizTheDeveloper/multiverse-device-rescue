import json
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import (
    SystemProfile, Platform, ProcessInfo, Severity, RiskLevel, Mode,
)
from rescue.registry import discover_modules


def _make_profile(processes):
    return SystemProfile(
        platform=Platform.DARWIN,
        os_name="macOS",
        os_version="15.2",
        architecture="arm64",
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
        processes=processes,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "process_scanner")


def test_process_scanner_discovered():
    mod = _get_module()
    assert mod.name == "process_scanner"
    assert mod.risk_level == RiskLevel.MODERATE


def test_known_bloatware_data_file_valid():
    data_file = (
        Path(__file__).parent.parent
        / "modules" / "bloatware" / "process_scanner" / "data" / "known_bloatware.json"
    )
    with open(data_file) as f:
        data = json.load(f)
    assert len(data) >= 5
    for entry in data:
        assert "process_pattern" in entry
        assert "name" in entry
        assert "category" in entry
        assert "description" in entry


def test_process_scanner_healthy():
    mod = _get_module()
    profile = _make_profile([
        ProcessInfo(pid=1, name="Finder", cpu_percent=1.0, memory_bytes=50 * 1024**2,
                    command="/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"),
    ])
    result = mod.check(profile)
    assert not result.has_issues


def test_process_scanner_finds_scareware():
    mod = _get_module()
    profile = _make_profile([
        ProcessInfo(pid=42, name="MacKeeper Helper", cpu_percent=8.0,
                    memory_bytes=150 * 1024**2,
                    command="/Applications/MacKeeper.app/Contents/MacOS/MacKeeper Helper"),
        ProcessInfo(pid=1, name="Finder", cpu_percent=1.0, memory_bytes=50 * 1024**2,
                    command="/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"),
    ])
    result = mod.check(profile)
    assert result.has_issues
    assert len(result.findings) == 1
    assert result.findings[0].severity == Severity.CRITICAL
    assert result.findings[0].data["pid"] == 42


def test_process_scanner_fix_informational():
    """fix() is informational only: reports suspicious processes without executing kill commands."""
    mod = _get_module()
    profile = _make_profile([
        ProcessInfo(pid=42, name="MacKeeper Helper", cpu_percent=8.0,
                    memory_bytes=150 * 1024**2,
                    command="/Applications/MacKeeper.app/Contents/MacOS/MacKeeper Helper"),
    ])
    check = mod.check(profile)

    # Patch subprocess to verify it's NOT called
    with patch("subprocess.run") as mock_run:
        fix = mod.fix(check, Mode.MANUAL)

    # Verify no subprocess calls were made
    mock_run.assert_not_called()

    # Verify fix succeeded and produced informational actions
    assert fix.all_succeeded
    assert len(fix.actions) == 1
    action = fix.actions[0]
    assert "MacKeeper" in action.title or "MacKeeper" in action.description
    assert action.success is True
    assert action.error is None


def test_minecraft_spigot_server_is_not_spigot_adware():
    """A Minecraft server run as `java -jar spigot.jar` matched the 'Spigot' adware pattern."""
    mod = _get_module()
    profile = _make_profile([
        ProcessInfo(pid=9, name="java", cpu_percent=5.0, memory_bytes=2 * 1024**3,
                    command="/usr/bin/java -Xmx2G -jar /Users/example/server/spigot-1.20.jar nogui"),
        ProcessInfo(pid=10, name="python3", cpu_percent=1.0, memory_bytes=10 * 1024**2,
                    command="python3 /Users/example/notes/readme.py"),
        ProcessInfo(pid=11, name="vim", cpu_percent=0.0, memory_bytes=10 * 1024**2,
                    command="vim /Users/example/docs/MacKeeper review.txt"),
    ])
    assert not mod.check(profile).has_issues


def test_real_program_path_with_spaces_still_matches():
    mod = _get_module()
    profile = _make_profile([
        ProcessInfo(pid=7, name="Advanced Mac Cleaner", cpu_percent=1.0, memory_bytes=1,
                    command="/Applications/Advanced Mac Cleaner.app/Contents/MacOS/Advanced Mac Cleaner -psn_0_1"),
    ])
    assert len(mod.check(profile).findings) == 1


def test_critical_finding_does_not_say_you_can_ignore_it():
    mod = _get_module()
    profile = _make_profile([
        ProcessInfo(pid=5, name="xmrig", cpu_percent=300.0, memory_bytes=1,
                    command="/tmp/xmrig --donate-level 1"),
    ])
    f = mod.check(profile).findings[0]
    assert f.severity == Severity.CRITICAL
    assert "usually ignore" not in f.description


def test_interpreter_name_does_not_hide_a_miner():
    mod = _get_module()
    profile = _make_profile([
        ProcessInfo(pid=1, name="python3", cpu_percent=300.0, memory_bytes=1,
                    command="/tmp/.x/xmrig/python3 --donate-level 1"),
        ProcessInfo(pid=2, name="node", cpu_percent=300.0, memory_bytes=1,
                    command="node /tmp/.cache/xmrig.js"),
        ProcessInfo(pid=3, name="node", cpu_percent=1.0, memory_bytes=1,
                    command="node /Users/example/app/server.js"),
    ])
    pids = sorted(f.data["pid"] for f in mod.check(profile).findings)
    assert pids == [1, 2]


def test_interpreter_flags_with_values_do_not_hide_a_miner():
    # `node -r ./x.js /tmp/xmrig.js` and `python3 -m xmrig`: the flag's value
    # was taken for the script, so the miner's name was never looked at.
    mod = _get_module()
    profile = _make_profile([
        ProcessInfo(pid=1, name="node", cpu_percent=300.0, memory_bytes=1,
                    command="node -r ./preload.js /tmp/.cache/xmrig.js"),
        ProcessInfo(pid=2, name="python3", cpu_percent=300.0, memory_bytes=1,
                    command="python3 -m xmrig --donate-level 1"),
        ProcessInfo(pid=3, name="bash", cpu_percent=300.0, memory_bytes=1,
                    command="bash -c /var/tmp/kdevtmpfsi"),
    ])
    findings = mod.check(profile).findings
    assert sorted(f.data["pid"] for f in findings) == [1, 2, 3]
    assert all(f.severity == Severity.CRITICAL for f in findings)
