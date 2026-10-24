"""Tests for linux_journal_errors.

The classification is the product here: hardware signals must be CRITICAL, a
single application segfault must stay quiet, and an unreadable journal must
report "not checked" instead of a clean result.
"""

import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.command import CommandResult
from rescue.models import Mode, Platform, Severity, SystemProfile
from rescue.registry import discover_modules


def _get_module():
    modules = discover_modules(Path(__file__).parent.parent / "modules")
    return next(m for m in modules if m.name == "linux_journal_errors")


def _profile(platform=Platform.LINUX) -> SystemProfile:
    return SystemProfile(
        platform=platform,
        os_name="Debian 12",
        os_version="6.1.0",
        architecture="x86_64",
        cpu_model="Test",
        cpu_cores=4,
        ram_bytes=8 * 1024**3,
    )


def _journal(mod, stdout="", returncode=0, error=None):
    def fake(args, **kwargs):
        return CommandResult(
            args=list(args), returncode=returncode, stdout=stdout, stderr="",
            timed_out=False, error=error, duration_s=0.01, truncated=False,
        )

    return patch.object(sys.modules[type(mod).__module__], "run", side_effect=fake)


def _codes(result):
    return [f.code for f in result.findings]


def test_non_linux_is_unsupported():
    assert _get_module().check(_profile(Platform.DARWIN)).supported is False


def test_missing_journalctl_is_unsupported():
    mod = _get_module()
    with _journal(mod, error="No such file or directory"):
        result = mod.check(_profile())
    assert result.supported is False


def test_unreadable_journal_is_unsupported_not_healthy():
    """Non-root users cannot read the system journal on many distributions."""
    mod = _get_module()
    with _journal(mod, stdout="", returncode=1):
        result = mod.check(_profile())
    assert result.supported is False
    assert "sudo" in result.unsupported_reason


def test_quiet_journal_produces_no_findings():
    mod = _get_module()
    with _journal(mod, stdout="Jun 01 10:00:00 host systemd[1]: Started something.\n"):
        result = mod.check(_profile())
    assert not result.has_issues


def test_storage_io_errors_are_critical():
    mod = _get_module()
    lines = (
        "Jun 01 10:00:00 host kernel: blk_update_request: I/O error, dev sda, sector 12345\n"
        "Jun 01 10:00:01 host kernel: blk_update_request: I/O error, dev sda, sector 12346\n"
    )
    with _journal(mod, stdout=lines):
        result = mod.check(_profile())
    finding = next(f for f in result.findings if f.code.endswith("storage_io_error"))
    assert finding.severity is Severity.CRITICAL
    assert finding.data["count"] == 2


def test_memory_errors_are_critical():
    mod = _get_module()
    with _journal(mod, stdout="Jun 01 10:00:00 host kernel: mce: [Hardware Error]: CPU 0\n"):
        result = mod.check(_profile())
    finding = next(f for f in result.findings if f.code.endswith("memory_error"))
    assert finding.severity is Severity.CRITICAL


def test_filesystem_corruption_is_critical():
    mod = _get_module()
    line = "Jun 01 10:00:00 host kernel: EXT4-fs error (device sda1): htree_dirblock_to_tree\n"
    with _journal(mod, stdout=line):
        result = mod.check(_profile())
    assert "integrity.linux_journal_errors.filesystem_error" in _codes(result)


def test_oom_kills_are_reported_as_warnings():
    mod = _get_module()
    line = "Jun 01 10:00:00 host kernel: Out of memory: Killed process 1234 (firefox)\n"
    with _journal(mod, stdout=line):
        result = mod.check(_profile())
    finding = next(f for f in result.findings if f.code.endswith("oom_kill"))
    assert finding.severity is Severity.WARNING


def test_a_single_segfault_is_not_reported():
    """One crash is an application bug, not a machine problem."""
    mod = _get_module()
    line = "Jun 01 10:00:00 host kernel: gedit[999]: segfault at 0 ip 00007f\n"
    with _journal(mod, stdout=line):
        result = mod.check(_profile())
    assert "integrity.linux_journal_errors.segfault" not in _codes(result)


def test_repeated_segfaults_are_reported():
    mod = _get_module()
    lines = "".join(
        f"Jun 01 10:00:0{i} host kernel: gedit[99{i}]: segfault at 0 ip 00007f\n"
        for i in range(4)
    )
    with _journal(mod, stdout=lines):
        result = mod.check(_profile())
    assert "integrity.linux_journal_errors.segfault" in _codes(result)


def test_repeated_identical_errors_are_grouped_in_the_sample():
    mod = _get_module()
    lines = "".join(
        f"Jun 01 10:00:00 host kernel: blk_update_request: I/O error, dev sda, sector {i}\n"
        for i in range(10)
    )
    with _journal(mod, stdout=lines):
        result = mod.check(_profile())
    finding = next(f for f in result.findings if f.code.endswith("storage_io_error"))
    assert finding.data["count"] == 10
    # Sector numbers differ, so grouping only works if numbers are normalised.
    assert len(finding.data["samples"]) == 1


def test_fix_tells_you_to_back_up_before_diagnosing_a_failing_drive():
    mod = _get_module()
    line = "Jun 01 10:00:00 host kernel: blk_update_request: I/O error, dev sda, sector 1\n"
    with _journal(mod, stdout=line):
        check = mod.check(_profile())
    fix = mod.fix(check, Mode.CLI)
    assert fix.executed_mutations == []
    assert "Back up" in fix.actions[0].title


def _journal_calls(mod, by_call, stderr_first=""):
    """Fake `run` returning a different stdout for each journalctl invocation."""
    calls = []

    def fake(args, **kwargs):
        calls.append(list(args))
        idx = len(calls) - 1
        out = by_call[idx] if idx < len(by_call) else ""
        return CommandResult(
            args=list(args), returncode=0, stdout=out,
            stderr=stderr_first if idx == 0 else "", timed_out=False, error=None,
            duration_s=0.01, truncated=False,
        )

    return patch.object(sys.modules[type(mod).__module__], "run", side_effect=fake), calls


def test_pcie_corrected_error_noise_is_not_failing_ram():
    mod = _get_module()
    line = ("Jun 01 10:00:00 host kernel: pcieport 0000:00:1c.0: AER: Corrected error received: "
            "0000:00:1c.0\n"
            "Jun 01 10:00:01 host kernel: pcieport 0000:00:1c.0: PCIe Bus Error: severity=Corrected, "
            "type=Physical Layer\n")
    with _journal(mod, stdout=line):
        result = mod.check(_profile())
    assert not any(c.endswith("memory_error") for c in _codes(result))


def test_optical_drive_and_loop_io_errors_are_not_drive_failure():
    mod = _get_module()
    lines = ("Jun 01 10:00:00 host kernel: blk_update_request: I/O error, dev sr0, sector 0\n"
             "Jun 01 10:00:01 host kernel: blk_update_request: I/O error, dev loop3, sector 8\n")
    with _journal(mod, stdout=lines):
        result = mod.check(_profile())
    assert not any(c.endswith("storage_io_error") for c in _codes(result))


def test_one_oom_kill_is_one_entry_not_several_lines():
    mod = _get_module()
    lines = (
        "Jun 01 10:00:00 host kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),task=firefox,pid=1234\n"
        "Jun 01 10:00:00 host kernel: Out of memory: Killed process 1234 (firefox) total-vm:1kB\n"
        "Jun 01 10:00:00 host kernel: oom_reaper: reaped process 1234 (firefox)\n"
    )
    with _journal(mod, stdout=lines):
        result = mod.check(_profile())
    finding = next(f for f in result.findings if f.code.endswith("oom_kill"))
    assert finding.data["count"] == 1


def test_restricted_journal_hint_means_not_checked():
    mod = _get_module()
    patcher, _ = _journal_calls(
        mod, ["Jun 01 10:00:00 host myapp[1]: something\n"],
        stderr_first="Hint: You are currently not seeing messages from other users and the system.",
    )
    with patcher:
        result = mod.check(_profile())
    assert result.supported is False
    assert "systemd-journal" in result.unsupported_reason


def test_info_level_kernel_segfaults_are_read_separately():
    """segfault lines are logged at priority 6, which --priority=0..4 never returns."""
    mod = _get_module()
    segs = "".join(
        f"Jun 01 10:00:0{i} host kernel: gedit[99{i}]: segfault at 0 ip 00007f sp 00007ffc error 4\n"
        for i in range(4)
    )
    patcher, calls = _journal_calls(mod, ["", segs])
    with patcher:
        result = mod.check(_profile())
    assert "integrity.linux_journal_errors.segfault" in _codes(result)
    assert any("-k" in c and any(a.startswith("--grep=") for a in c) for c in calls)
    assert "--quiet" not in calls[0]


def test_failing_grep_is_reported_not_silent():
    mod = _get_module()
    calls = []

    def fake(args, **kwargs):
        calls.append(list(args))
        rc = 1 if any(a.startswith("--grep=") for a in args) else 0
        return CommandResult(args=list(args), returncode=rc, stdout="", stderr="",
                             timed_out=False, error=None, duration_s=0.01, truncated=False)

    with patch.object(sys.modules[type(mod).__module__], "run", side_effect=fake):
        result = mod.check(_profile())
    assert "integrity.linux_journal_errors.couldnt_check" in _codes(result)
