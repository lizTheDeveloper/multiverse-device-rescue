import sys
from pathlib import Path
from unittest.mock import patch, MagicMock, mock_open
from tempfile import TemporaryDirectory
import os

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
    return next(m for m in modules if m.name == "core_services_reset")


# Real macOS 26.3.1 `lsregister -dump`: 1778 "bundle id:" entries on a normal Mac,
# and no ~/Library/Caches/com.apple.LaunchServices-*.csstore files anywhere.
def _dump(n):
    return "".join(f"--------\nbundle id:  com.example.app{i}\npath: /Applications/A{i}.app\n" for i in range(n))


def _ok(stdout):
    r = MagicMock()
    r.returncode = 0
    r.stdout = stdout
    r.stderr = ""
    return r


def _check(stdout=None, exists=True, side_effect=None, returncode=0):
    mod = _get_module()
    result = _ok(stdout or "")
    result.returncode = returncode
    with patch("os.path.exists", return_value=exists), \
            patch("subprocess.run", side_effect=side_effect, return_value=result):
        return mod, mod.check(_make_profile())


def test_core_services_reset_discovered():
    mod = _get_module()
    assert mod.name == "core_services_reset"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE


def test_normal_mac_with_thousands_of_entries_is_not_a_warning():
    """The old '50-100 is healthy, >100 warns' rule would flag every real Mac."""
    _, result = _check(_dump(1778))
    assert [f.severity for f in result.findings] == [Severity.INFO]
    assert result.findings[0].data["registration_count"] == 1778
    assert "50-100" not in result.findings[0].description


def test_missing_csstore_files_is_not_reported_as_a_clean_system():
    _, result = _check(_dump(10))
    text = " ".join(f.description for f in result.findings)
    assert "clean system" not in text and "csstore" not in text


def test_lsregister_missing_is_not_clean():
    _, result = _check(exists=False)
    assert result.supported is False and result.unsupported_reason


def test_lsregister_error_is_not_clean():
    _, result = _check(side_effect=OSError("boom"))
    assert result.supported is False


def test_lsregister_nonzero_exit_is_not_clean():
    _, result = _check("", returncode=1)
    assert result.supported is False


def test_lsregister_timeout_is_not_clean():
    import subprocess
    _, result = _check(side_effect=subprocess.TimeoutExpired("lsregister", 90))
    assert result.supported is False


def test_fix_is_informational():
    mod, result = _check(_dump(5))
    fix = mod.fix(result, Mode.MANUAL)
    assert fix.all_succeeded and fix.actions
    assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)
