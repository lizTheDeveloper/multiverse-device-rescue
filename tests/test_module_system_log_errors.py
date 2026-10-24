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
    return next(m for m in modules if m.name == "system_log_errors")


# Captured from `/usr/bin/log show --last 20s --predicate 'messageType == error'
# --style compact` on macOS 26 (messages trimmed). Note the header row and the
# continuation lines (which do not start with a timestamp).
REAL = """Timestamp               Ty Process[PID:TID]
2026-10-23 16:39:02.000 E  codesign[26790:2cf8ee7] [com.apple.libsqlite3:logging-persist] cannot open file at line 51044 of [f0ca7bba1c]
2026-10-23 16:39:02.000 E  codesign[26790:2cf8ee7] [com.apple.libsqlite3:logging-persist] os_unix.c:51044: (2) open(/private/var/db/DetachedSignatures
2026-10-23 16:39:02.222 E  com.opalcamera.Opal.v2.opalCameraExtension[73132:2b81af9] [com.apple.coreaudio:AMCP]          HALC_ProxyObjectMap.cpp:516
2026-10-23 16:39:05.197 E  audioanalyticsd[91201:2cf7667] [com.apple.audioanalytics:cars] Session not found! Abandoning message. { reporterID=29351806
    DefaultValue = 0;
    MaxValue = 1;
}
2026-10-23 16:39:06.000 E  codesign[26832:2cf8fae] [com.apple.libsqlite3:logging-persist] cannot open file at line 51044 of [f0ca7bba1c]
"""


def test_system_log_errors_discovered():
    mod = _get_module()
    assert mod.name == "system_log_errors"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_real_output_counts_records_and_names_real_processes():
    mod = _get_module()
    with patch.object(mod, "_get_recent_errors", return_value=REAL):
        result = mod.check(_make_profile())
    f = result.findings[0]
    assert f.data["error_count"] == 5  # not 9: header and continuation lines are not errors
    assert f.data["top_sources"]["codesign"] == 3
    assert list(f.data["top_sources"])[0] == "codesign"
    for junk in ("}", "2026-10-23", "DefaultValue", "Timestamp"):
        assert junk not in f.data["top_sources"]


def test_large_volume_is_not_a_warning():
    mod = _get_module()
    big = "\n".join(
        f"2026-10-23 16:39:02.{i:03d} E  mobileassetd[100:1f] [com.apple.x:y] msg" for i in range(999)
    )
    with patch.object(mod, "_get_recent_errors", return_value=big):
        result = mod.check(_make_profile())
    assert result.findings[0].data["error_count"] == 999
    assert all(f.severity == Severity.INFO for f in result.findings)
    assert "restart" not in result.findings[0].description.lower()


def test_kernel_word_is_not_a_known_issue():
    mod = _get_module()
    line = "2026-10-23 16:39:02.000 E  syslogd[1:2] [com.apple.x:y] kernel extension crashd xpc connection\n"
    with patch.object(mod, "_get_recent_errors", return_value=line):
        result = mod.check(_make_profile())
    assert len(result.findings) == 1


def test_header_only_means_no_errors():
    mod = _get_module()
    with patch.object(mod, "_get_recent_errors", return_value="Timestamp               Ty Process[PID:TID]\n"):
        result = mod.check(_make_profile())
    assert result.findings[0].data["error_count"] == 0


def test_log_failure_is_not_clean():
    mod = _get_module()
    with patch.object(mod, "_get_recent_errors", return_value=None):
        result = mod.check(_make_profile())
    assert result.supported is False and not result.findings


def test_command_failure_and_timeout():
    import subprocess
    mod = _get_module()
    bad = MagicMock(returncode=1, stdout="")
    with patch("subprocess.run", return_value=bad):
        assert mod._get_recent_errors() is None
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("log", 1)):
        assert mod._get_recent_errors() is None


def test_fix_is_informational():
    mod = _get_module()
    with patch.object(mod, "_get_recent_errors", return_value=REAL):
        check = mod.check(_make_profile())
    fix = mod.fix(check, Mode.MANUAL)
    assert fix.all_succeeded and fix.actions


def test_unrecognised_log_format_is_not_no_errors():
    mod = _get_module()
    out = "Timestamp               Ty Process[PID:TID]\n2026-10-23T16:39:02Z ERR something new here\nanother line\n"
    with patch.object(mod, "_get_recent_errors", return_value=out):
        result = mod.check(_make_profile())
    assert result.supported is False and not result.findings
