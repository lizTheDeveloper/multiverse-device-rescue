import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile(ram_bytes: int = 16 * 1024**3):
    return SystemProfile(
        platform=Platform.DARWIN,
        os_name="macOS",
        os_version="15.2",
        architecture="arm64",
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=ram_bytes,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "swap_memory_check")


class TestSwapMemoryCheckDiscovery:
    def test_module_discovered(self):
        mod = _get_module()
        assert mod.name == "swap_memory_check"
        assert mod.category == "performance"
        assert mod.risk_level == RiskLevel.SAFE
        assert Platform.DARWIN in mod.platforms

    def test_module_properties(self):
        mod = _get_module()
        assert mod.priority == 75
        assert mod.estimated_duration == "3s"
        assert mod.depends_on == []


class TestSwapMemoryCheckSwapUsage:
    def test_normal_swap_usage(self):
        """Test parsing of normal swap usage."""
        mod = _get_module()
        swap_output = "vm.swapusage: total = 4096.00M  used = 512.00M  free = 3584.00M  (encrypted)"
        info = {}
        mod._parse_swap_usage(swap_output, info)

        assert info["swap_total_bytes"] == 4096 * 1024 * 1024
        assert info["swap_used_bytes"] == 512 * 1024 * 1024

    def test_swap_usage_in_gigabytes(self):
        """Test parsing swap usage in gigabytes."""
        mod = _get_module()
        swap_output = "vm.swapusage: total = 4.0G  used = 1.5G  free = 2.5G  (encrypted)"
        info = {}
        mod._parse_swap_usage(swap_output, info)

        assert info["swap_total_bytes"] == int(4.0 * 1024 * 1024 * 1024)
        assert info["swap_used_bytes"] == int(1.5 * 1024 * 1024 * 1024)

    def test_critical_swap_exceeds_ram(self):
        """Test detection of swap usage exceeding physical RAM."""
        mod = _get_module()
        profile = _make_profile(ram_bytes=8 * 1024**3)  # 8GB RAM

        memory_info = {
            "swap_total_bytes": 16 * 1024**3,
            "swap_used_bytes": 10 * 1024**3,
            "page_size": 4096,
            "free_pages": 1_000_000,
            "active_pages": 500_000,
            "inactive_pages": 300_000,
            "wired_pages": 200_000,
            "compressed_pages": 0,
            "page_ins": 100_000,
            "page_outs": 500_000,
        }
        with patch.object(mod, "_get_memory_info", return_value=memory_info):
            result = mod.check(profile)

        assert result.has_issues
        critical_finding = next(
            (f for f in result.findings if f.severity == Severity.CRITICAL), None
        )
        assert critical_finding is not None
        assert "larger than your memory" in critical_finding.title.lower()


class TestSwapMemoryCheckPageOuts:
    def test_high_page_outs_detected(self):
        """Test detection of high page-out activity (>1M pages)."""
        mod = _get_module()
        profile = _make_profile()

        vm_stat_output = (
            "Mach Virtual Memory Statistics: (page size of 4096 bytes)\n"
            "Pages free:                       1000000.\n"
            "Pages active:                      500000.\n"
            "Pages inactive:                    300000.\n"
            "Pages wired down:                  200000.\n"
            "Pages occupied by compressor:                       0.\n"
            "Pageins:                    500000.\n"
            "Pageouts:                 1500000.\n"
        )
        swap_output = "vm.swapusage: total = 4096.00M  used = 100.00M  free = 3996.00M  (encrypted)"

        with patch("subprocess.run") as mock_run:
            mock_results = [
                MagicMock(returncode=0, stdout=swap_output),  # sysctl vm.swapusage
                MagicMock(returncode=0, stdout=vm_stat_output),  # vm_stat
                MagicMock(returncode=0, stdout="kern.memorystatus_vm_pressure_level: 0"),  # memory pressure
            ]
            mock_run.side_effect = mock_results

            result = mod.check(profile)

        # Pageouts is a total since boot; a big total alone is not a warning
        assert not [f for f in result.findings if f.severity == Severity.WARNING]
        assert next(f for f in result.findings if f.data.get("check") == "page_activity").data["page_outs"] == 1_500_000

    def test_normal_page_outs(self):
        """Test that normal page-out activity doesn't trigger warning."""
        mod = _get_module()
        profile = _make_profile()

        vm_stat_output = (
            "Mach Virtual Memory Statistics: (page size of 4096 bytes)\n"
            "Pages free:                       1000000.\n"
            "Pages active:                      500000.\n"
            "Pages inactive:                    300000.\n"
            "Pages wired down:                  200000.\n"
            "Pages occupied by compressor:                       0.\n"
            "Pageins:                     50000.\n"
            "Pageouts:                   100000.\n"
        )
        swap_output = "vm.swapusage: total = 4096.00M  used = 50.00M  free = 4046.00M  (encrypted)"

        with patch("subprocess.run") as mock_run:
            mock_results = [
                MagicMock(returncode=0, stdout=swap_output),  # sysctl vm.swapusage
                MagicMock(returncode=0, stdout=vm_stat_output),  # vm_stat
                MagicMock(returncode=0, stdout="kern.memorystatus_vm_pressure_level: 0"),  # memory pressure
            ]
            mock_run.side_effect = mock_results

            result = mod.check(profile)

        # Should not have warning for high page outs
        warning_finding = next(
            (f for f in result.findings if f.data.get("check") == "high_page_outs"), None
        )
        assert warning_finding is None


class TestSwapMemoryCheckMemoryPressure:
    def test_critical_memory_pressure_detected(self):
        """Test detection of critical memory pressure level."""
        mod = _get_module()
        profile = _make_profile()

        vm_stat_output = (
            "Mach Virtual Memory Statistics: (page size of 4096 bytes)\n"
            "Pages free:                        100000.\n"
            "Pages active:                      500000.\n"
            "Pages inactive:                    300000.\n"
            "Pages wired down:                  200000.\n"
            "Pages occupied by compressor:                 100000.\n"
            "Pageins:                    500000.\n"
            "Pageouts:                   500000.\n"
        )
        swap_output = "vm.swapusage: total = 4096.00M  used = 2048.00M  free = 2048.00M  (encrypted)"
        pressure_output = "kern.memorystatus_vm_pressure_level: 4"  # Critical (1 normal, 2 warn, 4 critical)

        with patch("subprocess.run") as mock_run:
            mock_results = [
                MagicMock(returncode=0, stdout=swap_output),  # sysctl vm.swapusage
                MagicMock(returncode=0, stdout=vm_stat_output),  # vm_stat
                MagicMock(returncode=0, stdout=pressure_output),  # memory pressure
            ]
            mock_run.side_effect = mock_results

            result = mod.check(profile)

        assert result.has_issues
        warning_finding = next(
            (f for f in result.findings if f.data.get("check") == "critical_memory_pressure"), None
        )
        assert warning_finding is not None
        assert warning_finding.severity == Severity.WARNING

    def test_normal_memory_pressure(self):
        """Test that normal memory pressure doesn't trigger warning."""
        mod = _get_module()
        profile = _make_profile()

        vm_stat_output = (
            "Mach Virtual Memory Statistics: (page size of 4096 bytes)\n"
            "Pages free:                       5000000.\n"
            "Pages active:                     3000000.\n"
            "Pages inactive:                   2000000.\n"
            "Pages wired down:                 1000000.\n"
            "Pages occupied by compressor:                       0.\n"
            "Pageins:                     50000.\n"
            "Pageouts:                    50000.\n"
        )
        swap_output = "vm.swapusage: total = 4096.00M  used = 10.00M  free = 4086.00M  (encrypted)"
        pressure_output = "kern.memorystatus_vm_pressure_level: 0"  # Normal

        with patch("subprocess.run") as mock_run:
            mock_results = [
                MagicMock(returncode=0, stdout=swap_output),
                MagicMock(returncode=0, stdout=vm_stat_output),
                MagicMock(returncode=0, stdout=pressure_output),
            ]
            mock_run.side_effect = mock_results

            result = mod.check(profile)

        # Should not have critical warnings
        warning_finding = next(
            (f for f in result.findings if f.severity == Severity.CRITICAL), None
        )
        assert warning_finding is None


class TestSwapMemoryCheckInfoFindings:
    def test_swap_status_info_finding(self):
        """Test that swap status is reported as INFO."""
        mod = _get_module()
        profile = _make_profile()

        vm_stat_output = (
            "Mach Virtual Memory Statistics: (page size of 4096 bytes)\n"
            "Pages free:                       1000000.\n"
            "Pages active:                      500000.\n"
            "Pages inactive:                    300000.\n"
            "Pages wired down:                  200000.\n"
            "Pages occupied by compressor:                       0.\n"
            "Pageins:                     50000.\n"
            "Pageouts:                    50000.\n"
        )
        swap_output = "vm.swapusage: total = 4096.00M  used = 512.00M  free = 3584.00M  (encrypted)"

        with patch("subprocess.run") as mock_run:
            mock_results = [
                MagicMock(returncode=0, stdout=swap_output),
                MagicMock(returncode=0, stdout=vm_stat_output),
                MagicMock(returncode=0, stdout="kern.memorystatus_vm_pressure_level: 0"),
            ]
            mock_run.side_effect = mock_results

            result = mod.check(profile)

        swap_finding = next(
            (f for f in result.findings if f.data.get("check") == "swap_status"), None
        )
        assert swap_finding is not None
        assert swap_finding.severity == Severity.INFO
        assert "512.0 MB" in swap_finding.description

    def test_memory_stats_info_finding(self):
        """Test that memory allocation stats are reported."""
        mod = _get_module()
        profile = _make_profile()

        vm_stat_output = (
            "Mach Virtual Memory Statistics: (page size of 4096 bytes)\n"
            "Pages free:                       1000000.\n"
            "Pages active:                     2000000.\n"
            "Pages inactive:                   1500000.\n"
            "Pages wired down:                  500000.\n"
            "Pages occupied by compressor:                  100000.\n"
            "Pageins:                    100000.\n"
            "Pageouts:                   100000.\n"
        )
        swap_output = "vm.swapusage: total = 4096.00M  used = 100.00M  free = 3996.00M  (encrypted)"

        with patch("subprocess.run") as mock_run:
            mock_results = [
                MagicMock(returncode=0, stdout=swap_output),
                MagicMock(returncode=0, stdout=vm_stat_output),
                MagicMock(returncode=0, stdout="kern.memorystatus_vm_pressure_level: 0"),
            ]
            mock_run.side_effect = mock_results

            result = mod.check(profile)

        stats_finding = next(
            (f for f in result.findings if f.data.get("check") == "memory_stats"), None
        )
        assert stats_finding is not None
        assert stats_finding.severity == Severity.INFO
        assert "Active:" in stats_finding.description
        assert "Compressed:" in stats_finding.description

    def test_page_activity_info_finding(self):
        """Test that page activity metrics are reported."""
        mod = _get_module()
        profile = _make_profile()

        vm_stat_output = (
            "Mach Virtual Memory Statistics: (page size of 4096 bytes)\n"
            "Pages free:                       1000000.\n"
            "Pages active:                      500000.\n"
            "Pages inactive:                    300000.\n"
            "Pages wired down:                  200000.\n"
            "Pages occupied by compressor:                       0.\n"
            "Pageins:                    500000.\n"
            "Pageouts:                   200000.\n"
        )
        swap_output = "vm.swapusage: total = 4096.00M  used = 100.00M  free = 3996.00M  (encrypted)"

        with patch("subprocess.run") as mock_run:
            mock_results = [
                MagicMock(returncode=0, stdout=swap_output),
                MagicMock(returncode=0, stdout=vm_stat_output),
                MagicMock(returncode=0, stdout="kern.memorystatus_vm_pressure_level: 0"),
            ]
            mock_run.side_effect = mock_results

            result = mod.check(profile)

        activity_finding = next(
            (f for f in result.findings if f.data.get("check") == "page_activity"), None
        )
        assert activity_finding is not None
        assert activity_finding.severity == Severity.INFO
        assert "page-ins: 500,000" in activity_finding.description
        assert "page-outs: 200,000" in activity_finding.description


class TestSwapMemoryCheckFix:
    def test_fix_critical_swap_exceeds_ram(self):
        """Test fix actions for critical swap exceeds RAM."""
        mod = _get_module()
        from rescue.models import CheckResult, Finding

        finding = Finding(
            title="Critical: Swap usage exceeds physical RAM",
            description="Test",
            severity=Severity.CRITICAL,
            category="performance",
            data={"check": "critical_swap_exceeds_ram"},
        )
        check = CheckResult(module_name=mod.name, findings=[finding])
        fix = mod.fix(check, Mode.MANUAL)

        assert len(fix.actions) > 0
        assert fix.actions[0].success
        assert fix.actions[0].risk_level == RiskLevel.SAFE
        assert "Activity Monitor" in fix.actions[0].description

    def test_fix_critical_memory_pressure(self):
        """Test fix actions for critical memory pressure."""
        mod = _get_module()
        from rescue.models import CheckResult, Finding

        finding = Finding(
            title="Warning: Critical memory pressure detected",
            description="Test",
            severity=Severity.WARNING,
            category="performance",
            data={"check": "critical_memory_pressure"},
        )
        check = CheckResult(module_name=mod.name, findings=[finding])
        fix = mod.fix(check, Mode.MANUAL)

        assert len(fix.actions) > 0
        assert fix.actions[0].success
        assert fix.actions[0].risk_level == RiskLevel.SAFE


class TestSwapMemoryCheckConversion:
    def test_convert_to_bytes_megabytes(self):
        """Test conversion from megabytes to bytes."""
        mod = _get_module()
        result = mod._convert_to_bytes(512.0, "M")
        assert result == 512 * 1024 * 1024

    def test_convert_to_bytes_gigabytes(self):
        """Test conversion from gigabytes to bytes."""
        mod = _get_module()
        result = mod._convert_to_bytes(2.0, "G")
        assert result == 2 * 1024 * 1024 * 1024

    def test_convert_to_bytes_no_unit(self):
        """Test conversion with no unit assumes bytes."""
        mod = _get_module()
        result = mod._convert_to_bytes(1024.0, "")
        assert result == 1024


class TestSwapMemoryCheckParseVmStat:
    def test_parse_vm_stat(self):
        """Test parsing of vm_stat output."""
        mod = _get_module()
        vm_stat_output = (
            "Mach Virtual Memory Statistics: (page size of 4096 bytes)\n"
            "Pages free:                       1000000.\n"
            "Pages active:                      500000.\n"
            "Pages inactive:                    300000.\n"
            "Pages wired down:                  200000.\n"
            "Pages occupied by compressor:                  100000.\n"
            "Pageins:                    150000.\n"
            "Pageouts:                   200000.\n"
        )
        info = {}
        mod._parse_vm_stat(vm_stat_output, info)

        assert info["page_size"] == 4096
        assert info["free_pages"] == 1000000
        assert info["active_pages"] == 500000
        assert info["inactive_pages"] == 300000
        assert info["wired_pages"] == 200000
        assert info["compressed_pages"] == 100000
        assert info["page_ins"] == 150000
        assert info["page_outs"] == 200000


# Captured from `vm_stat` on macOS 26 (Apple silicon, 16 KB pages).
REAL_VM_STAT = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                             1255652.
Pages active:                            669951.
Pages inactive:                          660813.
Pages speculative:                         7428.
Pages throttled:                              0.
Pages wired down:                        365946.
Pages purgeable:                          49383.
"Translation faults":               10967172409.
Pages stored in compressor:             3164214.
Pages occupied by compressor:           1177505.
Pageins:                             6903788025.
Pageouts:                               1041317.
Swapins:                                2169377.
Swapouts:                               3432944.
"""


def test_real_vm_stat_compressed_and_page_counters():
    mod = _get_module()
    info = {}
    mod._parse_vm_stat(REAL_VM_STAT, info)
    assert info["compressed_pages"] == 1177505
    assert info["page_ins"] == 6903788025
    assert info["page_outs"] == 1041317
    assert info["wired_pages"] == 365946
    assert info["page_size"] == 16384


def test_real_vm_stat_big_pageouts_total_is_not_a_warning_and_level_1_is_quiet():
    mod = _get_module()
    profile = _make_profile()
    with patch("subprocess.run") as mock_run:
        mock_run.side_effect = [
            MagicMock(returncode=0, stdout="vm.swapusage: total = 9216.00M  used = 7831.75M  free = 1384.25M  (encrypted)"),
            MagicMock(returncode=0, stdout=REAL_VM_STAT),
            MagicMock(returncode=0, stdout="kern.memorystatus_vm_pressure_level: 1"),
        ]
        result = mod.check(profile)
    assert not [f for f in result.findings if f.severity in (Severity.WARNING, Severity.CRITICAL)]
    stats = next(f for f in result.findings if f.data.get("check") == "memory_stats")
    assert stats.data["compressed_bytes"] == 1177505 * 16384


def test_pressure_level_2_is_info_not_critical():
    mod = _get_module()
    with patch("subprocess.run") as mock_run:
        mock_run.side_effect = [
            MagicMock(returncode=0, stdout="vm.swapusage: total = 1024.00M  used = 10.00M  free = 1014.00M"),
            MagicMock(returncode=0, stdout=REAL_VM_STAT),
            MagicMock(returncode=0, stdout="kern.memorystatus_vm_pressure_level: 2"),
        ]
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") == "critical_memory_pressure" for f in result.findings)
    assert any(f.data.get("check") == "elevated_memory_pressure" and f.severity == Severity.INFO for f in result.findings)


def test_unreadable_memory_commands_are_unsupported():
    mod = _get_module()
    with patch("subprocess.run", side_effect=OSError("nope")):
        result = mod.check(_make_profile())
    assert result.supported is False
