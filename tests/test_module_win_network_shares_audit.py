import json
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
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
    return next(m for m in modules if m.name == "win_network_shares_audit")


def _share(name, path, special=False, access=None):
    """One element of the JSON the module's single Get-SmbShare query prints.

    Enum fields are strings ("Full", "Allow") because the module casts them with
    [string] (Windows PowerShell 5.1 would otherwise print numbers).
    """
    if access is None:
        access = [("BUILTIN\\Administrators", "Full")]
    return {
        "name": name,
        "path": path,
        "special": special,
        "access": [
            {"account": a, "right": r, "type": "Allow"} for a, r in access
        ],
    }


DEFAULT_SHARES = [
    _share("ADMIN$", "C:\\Windows", special=True),
    _share("C$", "C:\\", special=True),
    _share("IPC$", "", special=True, access=[("Everyone", "Read")]),
]


def _run(shares=DEFAULT_SHARES, smb1="False", shares_fail=False, smb1_fail=False):
    def fake_run(cmd, **kwargs):
        r = MagicMock()
        r.returncode = 0
        r.stderr = ""
        r.stdout = ""
        cmd_str = " ".join(cmd)
        if "Get-SmbServerConfiguration" in cmd_str:
            if smb1_fail:
                r.returncode = 1
                r.stderr = "Access is denied"
            else:
                r.stdout = smb1
        elif "Get-SmbShare" in cmd_str:
            if shares_fail:
                r.returncode = 1
                r.stderr = "Access is denied"
            else:
                r.stdout = json.dumps(shares)
        else:
            raise AssertionError(f"unexpected command: {cmd}")
        return r

    return fake_run


def _check(**kw):
    with patch("subprocess.run", side_effect=_run(**kw)):
        return _get_module().check(_make_profile())


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_network_shares_audit"
    assert mod.category == "security"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_default_machine_only_has_info():
    result = _check()
    assert all(f.severity == Severity.INFO for f in result.findings)
    summary = next(f for f in result.findings if f.data["check"] == "shares_enumerated")
    assert summary.data["total_shares"] == 3
    assert summary.data["non_default_shares"] == 0


def test_smb1_enabled():
    result = _check(smb1="True")
    f = next(f for f in result.findings if f.data["check"] == "smb1_enabled")
    assert f.severity == Severity.CRITICAL


def test_smb1_disabled():
    result = _check(smb1="False")
    assert not any(f.data["check"] == "smb1_enabled" for f in result.findings)


def test_smb1_unreadable_is_not_reported_as_off():
    result = _check(smb1_fail=True)
    assert any(f.data["check"] == "smb1_unknown" for f in result.findings)
    assert not any(f.data["check"] == "smb1_enabled" for f in result.findings)


def test_everyone_full_access_flagged_from_real_shares():
    shares = DEFAULT_SHARES + [
        _share("OpenShare", "C:\\OpenShare", access=[("Everyone", "Full")]),
    ]
    result = _check(shares=shares)
    f = next(f for f in result.findings if f.data["check"] == "everyone_write_access")
    assert f.data["share"] == "OpenShare"
    assert f.severity == Severity.WARNING


def test_everyone_read_only_is_info_and_admin_share_ipc_ignored():
    shares = DEFAULT_SHARES + [
        _share("Pics", "D:\\Pics", access=[("Everyone", "Read")]),
    ]
    result = _check(shares=shares)
    reads = [f for f in result.findings if f.data["check"] == "everyone_read_access"]
    assert [r.data["share"] for r in reads] == ["Pics"]
    assert reads[0].severity == Severity.INFO


def test_users_folder_share_flagged_but_public_is_not():
    shares = DEFAULT_SHARES + [
        _share("Docs", "C:\\Users\\alex\\Documents"),
        _share("Public", "C:\\Users\\Public"),
    ]
    result = _check(shares=shares)
    flagged = [f.data["share"] for f in result.findings if f.data["check"] == "sensitive_directory"]
    assert flagged == ["Docs"]


def test_share_name_is_never_put_in_a_command_line():
    shares = DEFAULT_SHARES + [_share("x'; calc; '", "D:\\x")]
    seen = []

    def spy(cmd, **kw):
        seen.append(" ".join(cmd))
        return _run(shares=shares)(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        _get_module().check(_make_profile())
    assert not any("calc" in c for c in seen)


def test_single_share_object_not_array():
    # ConvertTo-Json -InputObject @(one) still prints an array, but be tolerant.
    result = _check(shares=DEFAULT_SHARES[0])
    assert any(f.data["check"] == "shares_enumerated" for f in result.findings)


def test_listing_failure_is_reported_not_clean():
    result = _check(shares_fail=True)
    assert any(f.data["check"] == "shares_list" for f in result.findings)
    assert not any(f.data["check"] == "shares_enumerated" for f in result.findings)


def test_subprocess_error_is_reported_not_clean():
    def error_run(cmd, **kwargs):
        raise OSError("Command failed")

    with patch("subprocess.run", side_effect=error_run):
        result = _get_module().check(_make_profile())
    assert any(f.data["check"] == "shares_list" for f in result.findings)


def test_fix_actions():
    shares = DEFAULT_SHARES + [_share("OpenShare", "C:\\OpenShare", access=[("Everyone", "Full")])]
    with patch("subprocess.run", side_effect=_run(shares=shares, smb1="True")):
        mod = _get_module()
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert any("SMBv1" in a.title for a in fix.actions)
    assert any("OpenShare" in a.title for a in fix.actions)
    assert all(not a.success for a in fix.actions)


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.win_network_shares_audit.") for c in declared)
