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
    return next(m for m in modules if m.name == "win_print_spooler_check")


SC_RUNNING = (
    "SERVICE_NAME: Spooler\n"
    "        TYPE               : 110  WIN32_OWN_PROCESS (interactive)\n"
    "        STATE              : 4  RUNNING\n"
    "                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)\n"
    "        WIN32_EXIT_CODE    : 0  (0x0)\n"
)
SC_STOPPED = "SERVICE_NAME: Spooler\n        TYPE               : 110  WIN32_OWN_PROCESS (interactive)\n        STATE              : 1  STOPPED\n"

# `reg query ...\Policies\...\Printers /v RegisterSpoolerRemoteRpcEndPoint`
REG_REMOTE_DISABLED = (
    "\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\n"
    "    RegisterSpoolerRemoteRpcEndPoint    REG_DWORD    0x2\n\n"
)
REG_REMOTE_ENABLED = REG_REMOTE_DISABLED.replace("0x2", "0x1")
# Not configured: reg exits 1 ("ERROR: The system was unable to find the specified registry key or value.")

# `reg query HKLM\SYSTEM\CurrentControlSet\Control\Print\Printers`
REG_PRINTERS = (
    "\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Print\\Printers\\Microsoft Print to PDF\n"
    "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Print\\Printers\\Microsoft Print to PDF\\DsDriver\n"
    "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Print\\Printers\\HP LaserJet\n"
)

PRINTERS = json.dumps([{"Name": "HP LaserJet", "DriverName": "HP Universal"},
                       {"Name": "Microsoft Print to PDF", "DriverName": "Microsoft Print To PDF"}])
JOBS_STUCK = json.dumps([
    {"PrinterName": "HP LaserJet", "JobStatus": "Error", "DocumentName": "a.pdf"},
    {"PrinterName": "HP LaserJet", "JobStatus": "Printing", "DocumentName": "b.pdf"},
    {"PrinterName": "HP LaserJet", "JobStatus": "Paused", "DocumentName": "c.pdf"},
])
JOBS_BUSY_ONLY = json.dumps({"PrinterName": "HP LaserJet", "JobStatus": "Printing", "DocumentName": "b.pdf"})


def _fake_run(running=True, printers=PRINTERS, jobs="", queue_bytes="", remote_reg=(1, ""),
              sc_fail=False, printers_fail=False):
    def fake(cmd, **kwargs):
        r = MagicMock()
        r.returncode = 0
        r.stderr = ""
        r.stdout = ""
        cmd_str = " ".join(cmd)
        if cmd[0] == "sc":
            if sc_fail:
                r.returncode = 1
            else:
                r.stdout = SC_RUNNING if running else SC_STOPPED
        elif cmd[0] == "reg":
            if "RegisterSpoolerRemoteRpcEndPoint" in cmd_str:
                r.returncode, r.stdout = remote_reg
            else:
                r.stdout = REG_PRINTERS
        elif cmd[0] == "powershell":
            c = cmd[-1]
            if "Get-PrintJob" in c:
                r.stdout = jobs
            elif "Get-PrinterDriver" in c:
                r.stdout = "7\n"
            elif "Get-Printer" in c:
                if printers_fail:
                    r.returncode = 1
                else:
                    r.stdout = printers
            elif "Get-ChildItem" in c:
                r.stdout = queue_bytes
            else:
                raise AssertionError(f"unexpected powershell: {c}")
        else:
            raise AssertionError(f"unexpected command {cmd}")
        return r
    return fake


def _check(**kw):
    with patch("subprocess.run", side_effect=_fake_run(**kw)):
        return _get_module().check(_make_profile())


def _by(result, check):
    return [f for f in result.findings if f.data.get("check") == check]


def test_discovered():
    mod = _get_module()
    assert mod.name == "win_print_spooler_check"
    assert mod.category == "integrity"
    assert mod.risk_level == RiskLevel.SAFE
    assert Platform.WIN32 in mod.platforms


def test_stock_windows_machine_has_no_warning_or_critical():
    # Spooler running, remote policy not configured (default), printers present.
    result = _check()
    assert not [f for f in result.findings if f.severity in (Severity.WARNING, Severity.CRITICAL)]


def test_default_remote_printing_is_informational_not_printnightmare_critical():
    result = _check()
    f = _by(result, "remote_spooler_running")[0]
    assert f.severity == Severity.INFO
    assert "since patched" in f.description


def test_policy_disabling_remote_connections_clears_the_note():
    result = _check(remote_reg=(0, REG_REMOTE_DISABLED))
    assert not _by(result, "remote_spooler_running")
    assert _by(result, "spooler_status_info")[0].data["accepts_remote"] is False


def test_policy_enabling_remote_connections_is_reported():
    result = _check(remote_reg=(0, REG_REMOTE_ENABLED))
    assert _by(result, "remote_spooler_running")


def test_listening_sockets_are_not_used_as_the_signal():
    seen = []

    def spy(cmd, **kw):
        seen.append(" ".join(cmd))
        return _fake_run()(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        _get_module().check(_make_profile())
    assert not any("Get-NetTCPConnection" in c for c in seen)


def test_stuck_jobs_only_count_error_paused_offline_states():
    result = _check(jobs=JOBS_STUCK)
    f = _by(result, "stuck_print_jobs")[0]
    assert f.data["count"] == 2
    assert f.severity == Severity.INFO


def test_a_job_that_is_printing_is_not_stuck():
    assert not _by(_check(jobs=JOBS_BUSY_ONLY), "stuck_print_jobs")


def test_job_query_lists_printers_first_and_casts_status():
    seen = []

    def spy(cmd, **kw):
        seen.append(cmd[-1] if cmd[0] == "powershell" else " ".join(cmd))
        return _fake_run()(cmd, **kw)

    with patch("subprocess.run", side_effect=spy):
        _get_module().check(_make_profile())
    q = next(c for c in seen if "Get-PrintJob" in c)
    assert "Get-Printer" in q and "-PrinterName $p" in q and "[string]$_.JobStatus" in q
    assert "-PrinterName *" not in q


def test_large_queue_is_informational():
    f = _by(_check(queue_bytes=str(150 * 1024 * 1024)), "queue_size_large")[0]
    assert f.severity == Severity.INFO


def test_drivers_are_not_called_outdated():
    result = _check()
    info = _by(result, "spooler_status_info")[0]
    assert "outdated" not in info.description.lower()
    assert "7 printer driver(s)" in info.description


def test_stopped_spooler_with_printers_counts_from_registry():
    result = _check(running=False)
    f = _by(result, "spooler_stopped_with_printers")[0]
    assert f.data["printer_count"] == 2
    assert f.severity == Severity.INFO


def test_printer_list_failure_is_not_zero_printers():
    result = _check(printers_fail=True)
    info = _by(result, "spooler_status_info")[0]
    assert "could not be read" in info.description
    assert "No printers installed" not in info.description


def test_service_query_failure_is_unsupported():
    result = _check(sc_fail=True)
    assert result.supported is False


def test_subprocess_error_is_unsupported():
    def boom(cmd, **kw):
        raise OSError("x")

    with patch("subprocess.run", side_effect=boom):
        result = _get_module().check(_make_profile())
    assert result.supported is False


def test_fix_actions_are_informational():
    mod = _get_module()
    for kw in ({}, {"jobs": JOBS_STUCK, "queue_bytes": str(200 * 1024 * 1024)}, {"running": False}):
        with patch("subprocess.run", side_effect=_fake_run(**kw)):
            check = mod.check(_make_profile())
            fix = mod.fix(check, Mode.MANUAL)
        assert len(fix.actions) > 0
        assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)
    with patch("subprocess.run", side_effect=_fake_run()):
        fix = mod.fix(mod.check(_make_profile()), Mode.MANUAL)
    text = " ".join(a.description for a in fix.actions)
    assert "interact with desktop" not in text
    assert "Allow Print Spooler to accept client connections" in text
