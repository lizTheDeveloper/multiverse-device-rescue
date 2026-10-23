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
    return next(m for m in modules if m.name == "win_startup_programs_audit")


def _run_key(entries):
    """Real `reg query ...\\Run` output: indented 'Name  REG_SZ  command' lines."""
    out = "\nHKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\n"
    for name, command in entries:
        out += f"    {name}    REG_SZ    {command}\n"
    return out + "\n"


def _result(stdout="", returncode=0, stderr=""):
    r = MagicMock()
    r.stdout = stdout
    r.stderr = stderr
    r.returncode = returncode
    return r


REG_MISSING = "ERROR: The system was unable to find the specified registry key or value.\r\n"


def _make_run_result(
    hkcu=(), hklm=(), folder=None, tasks=None, fail=(),
):
    """Fake subprocess.run. ``fail`` names sources that exit non-zero."""
    def fake_run(cmd, **kwargs):
        c = " ".join(cmd)
        if cmd[0] == "reg":
            if "HKCU" in c:
                if "hkcu" in fail:
                    return _result("", 1, "ERROR: Access is denied.")
                return _result(_run_key(hkcu))
            if "WOW6432Node" in c:
                return _result("", 1, REG_MISSING)
            if "hklm" in fail:
                return _result("", 1, "ERROR: Access is denied.")
            return _result(_run_key(hklm))
        if "GetFolderPath" in c:
            if "folder" in fail:
                return _result("", 1)
            return _result(json.dumps(folder if folder is not None else []))
        if "Get-ScheduledTask" in c:
            if "tasks" in fail:
                return _result("", 1)
            return _result(json.dumps(tasks if tasks is not None else []))
        return _result()
    return fake_run


def _check(**kw):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_make_run_result(**kw)):
        return mod, mod.check(_make_profile())


def _pf(n):
    return [(f"Program{i}", f"C:\\Program Files\\Program{i}\\app.exe") for i in range(n)]


def test_win_startup_programs_audit_discovered():
    mod = _get_module()
    assert mod.name == "win_startup_programs_audit"
    assert mod.category == "performance"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_no_items_found_is_a_real_empty_answer():
    _, result = _check()
    f = [f for f in result.findings if f.data.get("check") == "startup_programs_list"]
    assert f and f[0].data["total_count"] == 0


def test_every_source_failing_is_not_clean():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_make_run_result(fail=("hkcu", "hklm", "folder", "tasks"))):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_one_source_failing_is_reported_and_the_rest_kept():
    _, result = _check(hkcu=_pf(2), fail=("tasks",))
    assert any(f.data.get("check") == "startup_programs_list" for f in result.findings)
    cc = [f for f in result.findings if f.code == "performance.win_startup_programs_audit.couldnt_check"]
    assert cc and "Task Scheduler" in cc[0].description


def test_normal_count_has_no_excessive_finding():
    _, result = _check(hkcu=_pf(2))
    assert any(f.data.get("check") == "startup_programs_list" for f in result.findings)
    assert not any(f.data.get("check") == "excessive_count" for f in result.findings)


def test_excessive_count_is_information():
    _, result = _check(hkcu=_pf(25))
    f = [f for f in result.findings if f.data.get("check") == "excessive_count"]
    assert f and f[0].severity == Severity.INFO


def test_names_with_spaces_are_read_whole():
    _, result = _check(hkcu=[("Microsoft Teams Classic", "C:\\Program Files\\Teams\\t.exe")])
    items = [f for f in result.findings if f.data.get("check") == "startup_programs_list"][0].data["items"]
    assert items[0]["name"] == "Microsoft Teams Classic"


def test_optional_apps_are_information_and_security_software_is_never_listed():
    """Regression: Bitdefender/Kaspersky/McAfee/Avast/Avira (and drivers) were 'bloatware to disable'."""
    entries = [
        ("OneDrive", "C:\\Users\\u\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe /background"),
        ("Discord", "C:\\Users\\u\\AppData\\Local\\Discord\\Update.exe --processStart Discord.exe"),
        ("Bitdefender Agent", "C:\\Program Files\\Bitdefender\\Bitdefender Security\\bdagent.exe"),
        ("Kaspersky", "C:\\Program Files (x86)\\Kaspersky Lab\\avp.exe"),
        ("McAfee", "C:\\Program Files\\McAfee\\mcuicnt.exe"),
        ("NvBackend", "C:\\Program Files\\NVIDIA Corporation\\nvbackend.exe"),
        ("RtkAudUService", "C:\\Windows\\System32\\RtkAudUService64.exe"),
    ]
    _, result = _check(hkcu=entries)
    f = [f for f in result.findings if f.data.get("check") == "bloatware_detected"][0]
    assert f.severity == Severity.INFO
    assert sorted(i["name"] for i in f.data["items"]) == ["Discord", "OneDrive"]


def test_substring_names_do_not_match_apps():
    """'amd' inside 'Samdrive' or 'teams' inside 'steamsetup' is not that app."""
    _, result = _check(hkcu=[("Samdrive", "C:\\Program Files\\Samdrive\\s.exe")])
    assert not any(f.data.get("check") == "bloatware_detected" for f in result.findings)


def test_suspicious_paths():
    entries = [
        ("SuspiciousApp", "C:\\Users\\USER\\AppData\\Local\\Temp\\malware.exe"),
        ("AdwareApp", "C:\\Users\\USER\\Downloads\\adware.exe"),
        ("TemplateTool", "C:\\Program Files\\Templates\\tool.exe"),
    ]
    _, result = _check(hkcu=entries)
    f = [f for f in result.findings if f.data.get("check") == "suspicious_paths"][0]
    assert f.severity == Severity.WARNING
    assert sorted(i["name"] for i in f.data["items"]) == ["AdwareApp", "SuspiciousApp"]


def test_multiple_sources_are_combined():
    folder = [{"name": "shortcut.lnk", "path": "C:\\Users\\u\\Startup\\shortcut.lnk",
               "command": "C:\\Users\\u\\Startup\\shortcut.lnk"}]
    tasks = [{"name": "UpdaterTask", "path": "\\", "command": "C:\\Program Files\\U\\u.exe /run"}]
    _, result = _check(hkcu=[("OneNote", "C:\\Program Files\\OneNote.exe")], hklm=[("Hw", "C:\\Program Files\\hw.exe")],
                       folder=folder, tasks=tasks)
    info = [f for f in result.findings if f.data.get("check") == "startup_programs_list"][0]
    assert info.data["total_count"] == 4
    assert "Task Scheduler (at sign-in): 1" in info.description


def test_single_object_json_from_powershell_is_handled():
    """ConvertTo-Json prints a bare object, not an array, for one item."""
    mod = _get_module()
    base = _make_run_result()

    def run(cmd, **kw):
        if "Get-ScheduledTask" in " ".join(cmd):
            return _result(json.dumps({"name": "Solo", "path": "\\", "command": "C:\\Program Files\\S\\s.exe"}))
        return base(cmd, **kw)

    with patch("subprocess.run", side_effect=run):
        result = mod.check(_make_profile())
    info = [f for f in result.findings if f.data.get("check") == "startup_programs_list"][0]
    assert info.data["total_count"] == 1


def test_deduplication():
    _, result = _check(hkcu=[("Chrome", "C:\\x\\chrome.exe")], hklm=[("Chrome", "C:\\x\\chrome.exe")])
    info = [f for f in result.findings if f.data.get("check") == "startup_programs_list"][0]
    assert info.data["total_count"] == 1


def test_no_command_uses_powershell_7_only_flags():
    seen = []
    base = _make_run_result()

    def run(cmd, **kw):
        seen.append(" ".join(cmd))
        return base(cmd, **kw)

    mod = _get_module()
    with patch("subprocess.run", side_effect=run):
        mod.check(_make_profile())
    assert not any("-AsArray" in c for c in seen)


def test_fix_actions():
    mod, check = _check(hkcu=_pf(25) + [("Evil", "C:\\Users\\u\\AppData\\Local\\Temp\\e.exe"),
                                         ("OneDrive", "C:\\Users\\u\\OneDrive.exe")])
    fix = mod.fix(check, Mode.MANUAL)
    titles = " ".join(a.title.lower() for a in fix.actions)
    assert "reduce" in titles or "excessive" in titles
    assert "suspicious" in titles
    assert "disable" in titles
    assert not any("services.msc" in a.description for a in fix.actions)
