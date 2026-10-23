import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.DARWIN,
        os_name="macOS",
        os_version="14.5",
        architecture="arm64",
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "memory_pressure_check")


# Real macOS 26.3.1 output (Apple Silicon, 16 KB pages), numbers rounded.
def _vm_stat(free=829314, active=861224, inactive=963257, speculative=68108,
             wired=366482, compressor=1048856, pageouts=1040295, page=16384):
    return (
        f"Mach Virtual Memory Statistics: (page size of {page} bytes)\n"
        f"Pages free:                              {free}.\n"
        f"Pages active:                            {active}.\n"
        f"Pages inactive:                          {inactive}.\n"
        f"Pages speculative:                        {speculative}.\n"
        "Pages throttled:                              0.\n"
        f"Pages wired down:                        {wired}.\n"
        "Pages purgeable:                          34536.\n"
        '"Translation faults":               10955220573.\n'
        "Pages copy-on-write:                  607902809.\n"
        "Pages zero filled:                   5352807484.\n"
        "Pages reactivated:                    144943924.\n"
        "Pages purged:                          54440527.\n"
        "File-backed pages:                       564839.\n"
        "Anonymous pages:                        1327750.\n"
        "Pages stored in compressor:             2907814.\n"
        f"Pages occupied by compressor:           {compressor}.\n"
        "Decompressions:                       100372153.\n"
        "Compressions:                         564175134.\n"
        "Pageins:                             6895874610.\n"
        f"Pageouts:                               {pageouts}.\n"
        "Swapins:                                2169258.\n"
        "Swapouts:                               3432944.\n"
    )


SWAP_HIGH = "vm.swapusage: total = 9216.00M  used = 7843.50M  free = 1372.50M  (encrypted)\n"
SWAP_LOW = "vm.swapusage: total = 2048.00M  used = 100.00M  free = 1948.00M  (encrypted)\n"


def _make_run_result(level="1", memsize="68719476736", vm_stat_output=None,
                     swap_output=SWAP_HIGH, fail=()):
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = ""
        cmd_str = " ".join(cmd)
        if cmd[0] in fail:
            result.returncode = 1
            return result
        if "kern.memorystatus_vm_pressure_level" in cmd_str:
            result.stdout = level + "\n"
        elif "hw.memsize" in cmd_str:
            result.stdout = f"hw.memsize: {memsize}\n"
        elif cmd[0] == "vm_stat":
            result.stdout = vm_stat_output if vm_stat_output is not None else _vm_stat()
        elif "vm.swapusage" in cmd_str:
            result.stdout = swap_output
        return result
    return fake_run


def _check(**kw):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_make_run_result(**kw)):
        return mod, mod.check(_make_profile())


def test_memory_pressure_check_discovered():
    mod = _get_module()
    assert mod.name == "memory_pressure_check"
    assert mod.category == "performance"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.DARWIN in mod.platforms


def test_real_output_gives_real_wired_compressed_and_pageouts():
    _, result = _check()
    f = next(f for f in result.findings if f.data["check"] == "memory_breakdown")
    assert f.data["wired_bytes"] == 366482 * 16384
    assert f.data["compressed_bytes"] == 1048856 * 16384
    assert f.data["pageouts"] == 1040295
    assert "Memory pressure: normal" in f.description


def test_normal_mac_with_big_swap_and_old_pageouts_has_no_warning():
    """High swap use with normal pressure, and pageouts accumulated since boot, are normal."""
    _, result = _check()
    assert [f.severity for f in result.findings] == [Severity.INFO]


def test_pressure_level_is_read_not_defaulted():
    _, result = _check(level="4")
    assert any("running out of memory" in f.title.lower() for f in result.findings)
    _, result = _check(level="2")
    assert any(f.data["check"] == "critical_pressure" for f in result.findings)


def test_unreadable_pressure_is_said_not_called_normal():
    mod = _get_module()

    def fake(cmd, **kw):
        if "kern.memorystatus_vm_pressure_level" in " ".join(cmd):
            r = MagicMock(); r.returncode = 1; r.stdout = ""; r.stderr = ""
            return r
        return _make_run_result()(cmd, **kw)

    with patch("subprocess.run", side_effect=fake):
        result = mod.check(_make_profile())
    f = next(f for f in result.findings if f.data["check"] == "memory_breakdown")
    assert "could not be read" in f.description
    assert "normal" not in f.description.split("Memory pressure:")[1]


def test_heavy_swap_with_pressure_warns_and_does_not_say_memory_is_full():
    _, result = _check(level="2")
    swap = [f for f in result.findings if f.data["check"] == "high_swap_usage"]
    assert swap and swap[0].severity == Severity.WARNING
    assert "main memory is full" not in swap[0].description


def test_high_wired_memory_warns():
    total = 16 * 1024**3
    wired = int(total * 0.65 / 16384)
    _, result = _check(memsize=str(total), vm_stat_output=_vm_stat(wired=wired))
    assert any("system software" in f.title.lower() for f in result.findings)


def test_failed_vm_stat_is_not_clean():
    _, result = _check(fail=("vm_stat",))
    assert result.supported is False
    assert result.unsupported_reason


def test_unparseable_vm_stat_is_not_clean():
    _, result = _check(vm_stat_output="garbage\n")
    assert result.supported is False


def test_exception_in_every_command_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=OSError("boom")):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_fix_is_informational():
    mod, check = _check(level="4")
    fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded
    assert fix.actions
    assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)
