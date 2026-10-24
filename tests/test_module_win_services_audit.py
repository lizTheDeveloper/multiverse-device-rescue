import sys
from pathlib import Path
from unittest.mock import patch, MagicMock
import json

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


# Minimal healthy Windows services output
HEALTHY_SERVICES = [
    {
        "Name": "WinDefend",
        "DisplayName": "Windows Defender Antivirus Service",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
    },
    {
        "Name": "wuauserv",
        "DisplayName": "Windows Update",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": "C:\\Windows\\System32\\svchost.exe -k netsvcs",
    },
    {
        "Name": "AudioSrv",
        "DisplayName": "Windows Audio",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": "C:\\Windows\\System32\\svchost.exe -k netsvcs",
    },
]

# Services with bloatware
BLOATWARE_SERVICES = [
    {
        "Name": "WinDefend",
        "DisplayName": "Windows Defender Antivirus Service",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
    },
    {
        "Name": "hpqvfxs",
        "DisplayName": "HP Quick Functions Service",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": "C:\\Program Files\\HP\\HP OfficeJet\\Bin\\hpqvfxs.exe",
    },
    {
        "Name": "DellSystemDetect",
        "DisplayName": "Dell System Detect Service",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": "C:\\Program Files (x86)\\Dell\\DellSystemDetect\\bin\\DellSystemDetect.exe",
    },
]

# Services with suspicious paths
SUSPICIOUS_PATH_SERVICES = [
    {
        "Name": "WinDefend",
        "DisplayName": "Windows Defender Antivirus Service",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
    },
    {
        "Name": "MalwareService",
        "DisplayName": "Suspicious Service",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": "C:\\Windows\\Temp\\malware.exe",
    },
    {
        "Name": "UserFolderService",
        "DisplayName": "User Folder Service",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": "C:\\Users\\john\\AppData\\Local\\Temp\\service.exe",
    },
]

# Services that are stopped but set to auto-start
STOPPED_AUTOSTART_SERVICES = [
    {
        "Name": "WinDefend",
        "DisplayName": "Windows Defender Antivirus Service",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
    },
    {
        "Name": "ServiceA",
        "DisplayName": "Service A",
        "Status": "Stopped",
        "StartType": "Automatic",
        "PathName": "C:\\Program Files\\ServiceA\\service.exe",
    },
    {
        "Name": "ServiceB",
        "DisplayName": "Service B",
        "Status": "Stopped",
        "StartType": "Automatic",
        "PathName": "C:\\Program Files\\ServiceB\\service.exe",
    },
]

# Many auto-start services to exceed the 40 threshold
EXCESSIVE_AUTOSTART = [
    {
        "Name": f"Service{i}",
        "DisplayName": f"Service {i}",
        "Status": "Running",
        "StartType": "Automatic",
        "PathName": f"C:\\Program Files\\Service{i}\\service.exe",
    }
    for i in range(45)
]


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
    return next(m for m in modules if m.name == "win_services_audit")


def _fake_powershell_run(services_data):
    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        # Mock the PowerShell call
        if len(cmd) > 0 and "powershell" in cmd[0].lower():
            result.stdout = json.dumps(services_data)
        return result
    return fake_run


def test_win_services_audit_discovered():
    mod = _get_module()
    assert mod.name == "win_services_audit"
    assert mod.category == "security"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_win_services_audit_healthy():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(HEALTHY_SERVICES)):
        result = mod.check(_make_profile())
    assert not result.has_issues


def test_win_services_audit_detects_bloatware():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(BLOATWARE_SERVICES)):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any(f.code == "security.win_services_audit.bloatware_detected" for f in result.findings)
    assert any(f.severity == Severity.INFO for f in result.findings)


def test_win_services_audit_detects_suspicious_paths():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(SUSPICIOUS_PATH_SERVICES)):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any("unusual location" in f.title.lower() for f in result.findings)
    assert any(f.severity == Severity.WARNING for f in result.findings)


def test_win_services_audit_detects_stopped_autostart():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(STOPPED_AUTOSTART_SERVICES)):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any("currently off" in f.title.lower() for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)


def test_win_services_audit_detects_excessive_autostart():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(EXCESSIVE_AUTOSTART)):
        result = mod.check(_make_profile())
    assert result.has_issues
    assert any("start automatically" in f.title.lower() for f in result.findings)
    assert not any(f.severity == Severity.WARNING for f in result.findings)
    excessive_finding = next(
        f for f in result.findings if f.code == "security.win_services_audit.excessive_autostart"
    )
    assert excessive_finding.data["count"] == 45


def test_win_services_audit_fix_provides_bloatware_actions():
    mod = _get_module()
    with patch("subprocess.run", side_effect=_fake_powershell_run(BLOATWARE_SERVICES)):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert len(fix.actions) > 0
    assert all("services.msc" in a.description for a in fix.actions)
    assert all(a.success for a in fix.actions)


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.win_services_audit.") for c in declared)


def _svc(name, path, status="Running", start="Automatic"):
    return {"Name": name, "DisplayName": name, "Status": status, "StartType": start, "PathName": path}


def test_stock_windows_services_are_not_third_party_or_too_many():
    """A stock install has 60+ automatic services, all under C:\\Windows; none count."""
    mod = _get_module()
    stock = [_svc(f"Win{i}", "C:\\WINDOWS\\system32\\svchost.exe -k netsvcs") for i in range(80)]
    with patch("subprocess.run", side_effect=_fake_powershell_run(stock)):
        result = mod.check(_make_profile())
    assert result.findings == []


def test_service_named_like_windows_is_still_third_party_by_path():
    mod = _get_module()
    sneaky = [_svc("WindowsUpdateHelper", "C:\\ProgramData\\Helper\\h.exe")]
    with patch("subprocess.run", side_effect=_fake_powershell_run(sneaky)):
        result = mod.check(_make_profile())
    f = next(f for f in result.findings if f.code.endswith("non_microsoft_autostart"))
    assert f.data["services"] == ["WindowsUpdateHelper"]


def test_antivirus_services_are_not_listed_as_bloatware():
    mod = _get_module()
    av = [_svc("mfefire", "C:\\Program Files\\McAfee\\mfefire.exe"), _svc("avpsus", "C:\\Program Files\\Avast\\x.exe")]
    with patch("subprocess.run", side_effect=_fake_powershell_run(av)):
        result = mod.check(_make_profile())
    assert not any(f.code.endswith("bloatware_detected") for f in result.findings)


def test_template_folder_is_not_a_temp_folder():
    mod = _get_module()
    ok = [_svc("Tpl", "C:\\Program Files\\Vendor\\Templates\\tmpl-svc.exe")]
    with patch("subprocess.run", side_effect=_fake_powershell_run(ok)):
        result = mod.check(_make_profile())
    assert not any(f.code.endswith("suspicious_path") for f in result.findings)


def test_numeric_enum_values_do_not_crash():
    mod = _get_module()
    odd = [{"Name": "X", "DisplayName": "X", "Status": 4, "StartType": 2, "PathName": "C:\\Windows\\a.exe"}]
    with patch("subprocess.run", side_effect=_fake_powershell_run(odd)):
        mod.check(_make_profile())  # must not raise


def test_service_listing_failure_is_unsupported():
    mod = _get_module()

    def fail(cmd, **kw):
        r = MagicMock()
        r.returncode = 1
        r.stdout = ""
        return r

    with patch("subprocess.run", side_effect=fail):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_query_is_one_cim_call_not_one_per_service():
    mod = _get_module()
    seen = []

    def spy(cmd, **kw):
        seen.append(cmd[-1])
        return _fake_powershell_run(HEALTHY_SERVICES)(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        mod.check(_make_profile())
    assert len(seen) == 1 and "Win32_Service" in seen[0] and "Get-WmiObject" not in seen[0]


def test_stopped_security_services_stay_warning():
    mod = _get_module()
    svcs = [_svc("WinDefend", "C:\\ProgramData\\Microsoft\\Windows Defender\\x.exe", status="Stopped"),
            _svc("ServiceA", "C:\\Program Files\\A\\a.exe", status="Stopped")]
    with patch("subprocess.run", side_effect=_fake_powershell_run(svcs)):
        result = mod.check(_make_profile())
    sec = [f for f in result.findings if f.data.get("security")]
    assert len(sec) == 1 and sec[0].severity == Severity.WARNING
    other = [f for f in result.findings if f.code.endswith("stopped_autostart") and not f.data.get("security")]
    assert other and other[0].severity == Severity.INFO
