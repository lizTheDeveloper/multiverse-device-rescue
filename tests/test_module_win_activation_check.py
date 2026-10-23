import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import Mode, Platform, RiskLevel, Severity, SystemProfile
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
    return next(m for m in modules if m.name == "win_activation_check")


def _cim(status, description="Windows(R) Operating System, RETAIL channel"):
    """`Get-CimInstance SoftwareLicensingProduct ... | ConvertTo-Json` for the Windows product.
    LicenseStatus is numeric (Microsoft docs, SoftwareLicensingProduct.LicenseStatus)."""
    return json.dumps({"Name": "Windows(R), Professional edition", "Description": description,
                       "LicenseStatus": status})


def _run(stdout, returncode=0):
    def fake_run(cmd, **kwargs):
        r = MagicMock()
        r.returncode = returncode
        r.stderr = ""
        r.stdout = stdout
        return r
    return fake_run


def _check(stdout, returncode=0):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_run(stdout, returncode)):
        return mod, mod.check(_make_profile())


def test_win_activation_check_discovered():
    mod = _get_module()
    assert mod.name == "win_activation_check"
    assert mod.category == "integrity"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_licensed_is_information():
    _, result = _check(_cim(1))
    assert [f.data["check"] for f in result.findings] == ["activated"]
    assert result.findings[0].severity == Severity.INFO
    assert "Retail" in result.findings[0].description


def test_volume_kms_license_is_activated_in_any_language():
    """Regression: slmgr's English words made KMS / non-English Windows 'not activated' (CRITICAL)."""
    _, result = _check(_cim(1, "Windows(R) Operating System, VOLUME_KMSCLIENT channel"))
    assert [f.data["check"] for f in result.findings] == ["activated"]
    assert "Volume" in result.findings[0].description


def test_not_activated_is_a_warning_not_critical():
    _, result = _check(_cim(0))
    f = result.findings[0]
    assert f.data["check"] == "not_activated" and f.severity == Severity.WARNING
    assert "unlicensed" in f.description


def test_notification_mode_is_not_activated():
    _, result = _check(_cim(5))
    assert result.findings[0].data["check"] == "not_activated"


def test_grace_periods():
    for status in (2, 3, 4, 6):
        _, result = _check(_cim(status))
        assert result.findings[0].data["check"] == "grace_period"
        assert result.findings[0].severity == Severity.WARNING


def test_a_licensed_key_wins_over_other_windows_keys():
    out = json.dumps([
        {"Name": "Windows", "Description": "RETAIL channel", "LicenseStatus": 5},
        {"Name": "Windows", "Description": "OEM_DM channel", "LicenseStatus": 1},
    ])
    _, result = _check(out)
    assert result.findings[0].data["check"] == "activated"


def test_only_the_windows_product_is_queried():
    mod = _get_module()
    seen = []

    def run(cmd, **kw):
        seen.append(" ".join(cmd))
        return _run(_cim(1))(cmd, **kw)

    with patch("subprocess.run", side_effect=run):
        mod.check(_make_profile())
    assert "55c92734-d682-4d71-983e-d6ec3f16059f" in seen[0]
    assert "slmgr" not in seen[0]


def test_failure_is_information_and_not_blamed_on_administrator():
    for stdout, rc in (("", 1), ("", 0), ("not json", 0)):
        _, result = _check(stdout, rc)
        f = result.findings[0]
        assert f.code == "integrity.win_activation_check.couldnt_check"
        assert f.severity == Severity.INFO
        assert "administrator" not in f.description.lower()


def test_subprocess_error_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=OSError("powershell missing")):
        result = mod.check(_make_profile())
    assert result.findings[0].data["check"] == "activation_check_failed"


def test_fix_actions_exist_for_each_state():
    for status, word in ((0, "not activated"), (2, "grace"), (1, "activated"), ):
        mod, result = _check(_cim(status))
        fix = mod.fix(result, Mode.MANUAL)
        assert fix.actions and word in fix.actions[0].title.lower()
        assert all(a.risk_level == RiskLevel.SAFE and a.success for a in fix.actions)
    mod, result = _check("", 1)
    assert mod.fix(result, Mode.MANUAL).actions
