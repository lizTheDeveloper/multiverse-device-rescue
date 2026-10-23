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
        os_version="15.2",
        architecture="arm64",
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "disk_smart_check")


def _fake_run_healthy_disk():
    """Mock subprocess for healthy disk."""
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""

        if "diskutil" in cmd and "info" in cmd:
            result.stdout = """Device Identifier: disk0s1
Device Node: /dev/disk0s1
Whole Device: No
Part of Whole: disk0
Device / Media Name: Samsung 970 EVO 512GB
Volume Name: Macintosh HD
Mounted: Yes
Mount Point: /
Partition Type: Apple_APFS
File System Type: apfs
Owners: Disabled
OS Can Be Installed: Yes
Recovery Disk: disk0s3
Media Type: SSD
Protocol: NVMe
SMART Status: Verified
Disk Size: 512.1 GB
Device Block Size: 4096 Bytes
"""
        elif "system_profiler" in cmd and "SPStorageDataType" in cmd:
            result.stdout = """Storage:
    NVMe:
        Model: Samsung 970 EVO 512GB
        S.M.A.R.T. Status: Verified
        Wear Level: 15%
"""
        elif "system_profiler" in cmd and "SPNVMeDataType" in cmd:
            result.stdout = ""
        elif "df" in cmd:
            result.stdout = """Filesystem     1024-blocks      Used Available Capacity iused ifree %iused  Mounted on
/dev/disk0s1 536575272 378551836 158023924 71% 455008 498733840 0% /System/Volumes/Data"""
        elif "diskutil" in cmd and "apfs" in cmd:
            result.stdout = """APFS Container Reference:                 disk1
Name:                                     Container
Metadata Block Size:                      4096
Container Total Capacity:                 512.1 GB
Container Available Capacity:              161.8 GB
Container Used Capacity:                  350.3 GB
Physical Store /dev/disk0s2 (internal):
    SMART Status:                          Verified
"""
        return result
    return fake_run


def _fake_run_failing_disk():
    """Mock subprocess for disk with failing SMART status."""
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""

        if "diskutil" in cmd and "info" in cmd:
            result.stdout = """Device Identifier: disk0s1
Device Node: /dev/disk0s1
Device / Media Name: Seagate Barracuda 2TB
Mounted: Yes
Mount Point: /
Partition Type: Apple_APFS
SMART Status: Failing
Disk Size: 2.0 TB
Solid State: No
"""
        elif "system_profiler" in cmd and "SPStorageDataType" in cmd:
            result.stdout = """Storage:
    SATA/HDD:
        Model: Seagate Barracuda 2TB
        S.M.A.R.T. Status: Failing
"""
        elif "df" in cmd:
            result.stdout = """Filesystem     1024-blocks      Used Available Capacity iused ifree %iused  Mounted on
/dev/disk0s1 2147483648 1874121200 273362448 13% 455008 498733840 0% /System/Volumes/Data"""
        elif "diskutil" in cmd and "apfs" in cmd:
            result.stdout = ""
        return result
    return fake_run


def _fake_run_low_disk_space():
    """Mock subprocess for disk with low space."""
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""

        if "diskutil" in cmd and "info" in cmd:
            result.stdout = """Device Identifier: disk0s1
Device / Media Name: Apple SSD 256GB
SMART Status: Verified
Disk Size: 256.1 GB
Solid State: Yes
"""
        elif "system_profiler" in cmd:
            result.stdout = ""
        elif "df" in cmd:
            result.stdout = """Filesystem     1024-blocks      Used Available Capacity iused ifree %iused  Mounted on
/dev/disk0s1 268435456 251404080 17031376 6% 455008 498733840 0% /System/Volumes/Data"""
        elif "diskutil" in cmd and "apfs" in cmd:
            result.stdout = ""
        return result
    return fake_run


def _fake_run_ssd_high_wear():
    """Mock subprocess for SSD with high wear level."""
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""

        if "diskutil" in cmd and "info" in cmd:
            result.stdout = """Device / Media Name: Intel 860 QVO 512GB
SMART Status: Verified
Disk Size: 512.1 GB
Solid State: Yes
"""
        elif "system_profiler" in cmd and "SPStorageDataType" in cmd:
            result.stdout = """Storage:
    SSD:
        Model: Intel 860 QVO 512GB
        S.M.A.R.T. Status: Verified
        Wear Level: 85%
"""
        elif "df" in cmd:
            result.stdout = """Filesystem     1024-blocks      Used Available Capacity iused ifree %iused  Mounted on
/dev/disk0s1 536575272 449218750 87356522 16% 455008 498733840 0% /System/Volumes/Data"""
        elif "diskutil" in cmd and "apfs" in cmd:
            result.stdout = ""
        return result
    return fake_run


def test_disk_smart_check_discovered():
    mod = _get_module()
    assert mod.name == "disk_smart_check"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_disk_smart_check_healthy():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy_disk()):
        result = mod.check(_make_profile())

    # Should have findings (SMART healthy + wear level info)
    assert result.has_issues
    # Should have SMART healthy info
    assert any(f.data.get("check") == "smart_healthy" for f in result.findings)
    assert any(f.severity == Severity.INFO for f in result.findings)


def test_disk_smart_check_failing():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_failing_disk()):
        result = mod.check(_make_profile())

    assert result.has_issues
    assert any(f.data.get("check") == "smart_failing" for f in result.findings)
    assert any(f.severity == Severity.CRITICAL for f in result.findings)


def test_disk_smart_check_low_disk_space():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_low_disk_space()):
        result = mod.check(_make_profile())

    assert result.has_issues
    # Should flag low disk space
    assert any(f.data.get("check") == "low_disk_space" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_disk_smart_check_ssd_high_wear():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_ssd_high_wear()):
        result = mod.check(_make_profile())

    assert result.has_issues
    # Should flag high wear level
    assert any(f.data.get("check") == "ssd_wear" for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_disk_smart_check_fix_critical():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_failing_disk()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    assert fix.all_succeeded
    assert len(fix.actions) > 0
    # All actions should be informational
    assert all(a.success for a in fix.actions)


def test_disk_smart_check_fix_healthy():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_healthy_disk()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    assert fix.all_succeeded
    assert len(fix.actions) > 0
    assert all(a.success for a in fix.actions)


def test_disk_smart_check_fix_low_space():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_low_disk_space()):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)

    assert fix.all_succeeded
    assert any("Free up disk space" in a.title for a in fix.actions)


# --- Real macOS output ---
# `df -k /` on a sealed-system-volume Mac shows the 12 GB system volume as "Used";
# the user's data lives on /System/Volumes/Data. df -B1 does not exist on macOS (rc 64).
_REAL_DF_ROOT = """Filesystem     1024-blocks      Used Available Capacity iused ifree %iused  Mounted on
/dev/disk3s1s1   971350180  12168176  49873384    20% 455008 498733840    0%   /
"""
_REAL_DF_DATA = """Filesystem     1024-blocks      Used Available Capacity  iused ifree %iused  Mounted on
/dev/disk3s5     971350180 886771968  49873384    95% 13102559 498733840    3%   /System/Volumes/Data
"""
_REAL_DISKUTIL = """   Solid State:               Yes
   SMART Status:              Verified
"""


def _fake_run_real_mac(df_fails=False):
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.stderr = ""
        result.returncode = 0
        if cmd[0] == "df":
            if "-B1" in cmd:  # BSD df rejects this
                result.returncode = 64
                result.stdout = ""
            elif df_fails:
                result.returncode = 1
                result.stdout = ""
            else:
                result.stdout = _REAL_DF_DATA if cmd[-1] == "/System/Volumes/Data" else _REAL_DF_ROOT
        elif cmd[:2] == ["diskutil", "info"]:
            result.stdout = _REAL_DISKUTIL
        else:
            result.stdout = ""
        return result
    return fake_run


def test_disk_smart_check_low_space_on_real_mac_df():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_real_mac()):
        result = mod.check(_make_profile())
    low = [f for f in result.findings if f.data.get("check") == "low_disk_space"]
    assert len(low) == 1
    assert 5.0 < low[0].data["free_percent"] < 5.3
    assert 46 < low[0].data["free_gb"] < 48


def test_disk_smart_check_unreadable_space_is_said_not_skipped():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_run_real_mac(df_fails=True)):
        result = mod.check(_make_profile())
    assert any(f.code == "integrity.disk_smart_check.couldnt_check" for f in result.findings)
    good = next(f for f in result.findings if f.data.get("check") == "smart_healthy")
    assert "Unknown" not in good.description and "None" not in good.description


def test_disk_smart_check_nothing_readable_is_unsupported():
    mod = _get_module()
    def fake_run(cmd, **kwargs):
        r = MagicMock(); r.returncode = 1; r.stdout = ""; r.stderr = "x"; return r
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.supported is False and result.unsupported_reason


def test_disk_smart_check_not_supported_status_is_not_a_warning():
    mod = _get_module()
    def fake_run(cmd, **kwargs):
        r = MagicMock(); r.returncode = 0; r.stderr = ""
        r.stdout = "   SMART Status:              Not Supported\n" if cmd[:2] == ["diskutil", "info"] else (
            _REAL_DF_DATA if cmd[0] == "df" else "")
        return r
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert not any(f.data.get("check") == "smart_warning" for f in result.findings)
    assert any(f.code == "integrity.disk_smart_check.couldnt_check" for f in result.findings)
