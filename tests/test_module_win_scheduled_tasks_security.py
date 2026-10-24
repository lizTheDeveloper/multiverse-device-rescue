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
    return next(m for m in modules if m.name == "win_scheduled_tasks_security")


def _make_csv_output(tasks=None, expect_empty=False):
    """Fake `Get-ScheduledTask | ... | ConvertTo-Json -Compress` output.

    Real shape (Windows PowerShell 5.1, ScheduledTasks module): one object per
    task with TaskName, TaskPath, State, the principal's UserId, the
    registration Date (ISO 8601), Settings.Hidden, the actions as
    "Execute Arguments" strings and the triggers by CIM class name with their
    repetition Interval as an ISO 8601 duration.
    """
    import json
    import re
    from datetime import datetime

    out = []
    for t in (tasks or []):
        sched = t.get("ScheduleType", "")
        triggers = []
        if "logon" in sched.lower():
            triggers.append({"Type": "MSFT_TaskLogonTrigger", "Interval": ""})
        m = re.search(r"every (\d+) min", sched.lower())
        if m:
            triggers.append({"Type": "MSFT_TaskTimeTrigger", "Interval": f"PT{m.group(1)}M"})
        created = t.get("Created", "")
        if created:
            created = datetime.strptime(created, "%m/%d/%Y %I:%M:%S %p").strftime("%Y-%m-%dT%H:%M:%S")
        out.append({
            "TaskName": t.get("TaskName", "Task"),
            "TaskPath": t.get("TaskPath", "\\"),
            "State": t.get("Status", "Ready"),
            "RunAs": t.get("RunAsUser", ""),
            "Created": created,
            "Hidden": bool(t.get("Attributes")),
            "Actions": [t.get("Task To Run", "")],
            "Triggers": triggers,
        })
    return json.dumps(out)


def _make_run_result(tasks=None, expect_empty=False):
    """Create a fake subprocess.run for the Get-ScheduledTask command."""

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stderr = ""
        result.stdout = _make_csv_output(tasks=tasks, expect_empty=expect_empty)
        return result

    return fake_run


def test_win_scheduled_tasks_security_discovered():
    mod = _get_module()
    assert mod.name == "win_scheduled_tasks_security"
    assert mod.category == "security"
    assert Platform.WIN32 in mod.platforms
    assert mod.risk_level == RiskLevel.SAFE


def test_win_scheduled_tasks_security_no_tasks():
    """Test when no scheduled tasks are found."""
    mod = _get_module()
    fake_run = _make_run_result(expect_empty=True)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    # Should have at least one INFO finding about inventory
    assert any(f.severity == Severity.INFO for f in result.findings)


def test_win_scheduled_tasks_security_encoded_powershell():
    """Test detection of encoded PowerShell commands (CRITICAL)."""
    mod = _get_module()
    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "MalwareTask",
            "TaskPath": "\\",
            "RunAsUser": "SYSTEM",
            "ScheduleType": "At logon",
            "Task To Run": "powershell -enc JABlAH4AeQBkAG8AZwBlAA==",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "",
        }
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(critical) > 0
    assert any("encoded" in f.title.lower() for f in critical)


def test_win_scheduled_tasks_security_temp_directory_system():
    """Test detection of temp directory execution as SYSTEM (CRITICAL)."""
    mod = _get_module()
    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "SuspiciousTask",
            "TaskPath": "\\",
            "RunAsUser": "SYSTEM",
            "ScheduleType": "At logon",
            "Task To Run": "C:\\Users\\User\\AppData\\Local\\Temp\\malware.exe",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "",
        }
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(critical) > 0
    assert any("temp" in f.title.lower() for f in critical)


def test_win_scheduled_tasks_security_system_task():
    """Test detection of non-Microsoft SYSTEM tasks (WARNING)."""
    mod = _get_module()
    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "CustomTask",
            "TaskPath": "\\",
            "RunAsUser": "SYSTEM",
            "ScheduleType": "At logon",
            "Task To Run": "C:\\ProgramData\\SomeApp\\app.exe",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "",
        }
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert any("SYSTEM" in f.title for f in warnings)


def test_win_scheduled_tasks_security_frequent_schedule():
    """Test detection of frequent execution schedules (WARNING)."""
    mod = _get_module()
    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "BeaconTask",
            "TaskPath": "\\",
            "RunAsUser": "user",
            "ScheduleType": "Every 3 minutes",
            "Task To Run": "C:\\Program Files\\App\\beacon.exe",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "",
        }
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert any("frequently" in f.title.lower() for f in warnings)


def test_win_scheduled_tasks_security_recent_boot_task():
    """A recently added logon task is reported as information, not a warning:
    installing an ordinary app does this."""
    mod = _get_module()
    from datetime import datetime, timedelta

    # Create a date string for 2 days ago
    two_days_ago = (datetime.now() - timedelta(days=2)).strftime("%m/%d/%Y %I:%M:%S %p")

    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "RecentTask",
            "TaskPath": "\\",
            "RunAsUser": "user",
            "ScheduleType": "At logon",
            "Task To Run": "C:\\Program Files\\App\\app.exe",
            "Created": two_days_ago,
            "Attributes": "",
        }
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    recent = [f for f in result.findings if "recent" in f.title.lower()]
    assert recent and recent[0].severity == Severity.INFO


def test_win_scheduled_tasks_security_hidden_task():
    """Test detection of hidden task attributes (INFO)."""
    mod = _get_module()
    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "HiddenTask",
            "TaskPath": "\\",
            "RunAsUser": "user",
            "ScheduleType": "At logon",
            "Task To Run": "C:\\Program Files\\App\\app.exe",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "H",
        }
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    # Should have hidden attributes info and inventory info
    assert any("hidden" in f.title.lower() for f in info_findings)


def test_win_scheduled_tasks_security_microsoft_task_ignored():
    """Test that Microsoft tasks are properly ignored."""
    mod = _get_module()
    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "UpdateTask",
            "TaskPath": "\\Microsoft\\Windows\\",
            "RunAsUser": "SYSTEM",
            "ScheduleType": "At logon",
            "Task To Run": "C:\\Windows\\System32\\update.exe",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "",
        }
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    # Should only have inventory finding (Microsoft task ignored)
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert len(warnings) == 0


def test_win_scheduled_tasks_security_multiple_issues():
    """Test when multiple issues are detected."""
    mod = _get_module()
    from datetime import datetime, timedelta

    two_days_ago = (datetime.now() - timedelta(days=2)).strftime("%m/%d/%Y %I:%M:%S %p")

    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "EncodedTask",
            "TaskPath": "\\",
            "RunAsUser": "SYSTEM",
            "ScheduleType": "At startup",
            "Task To Run": "powershell -enc JABkAGEAdABhAA==",
            "Created": two_days_ago,
            "Attributes": "",
        },
        {
            "HostName": "DESKTOP",
            "TaskName": "TempTask",
            "TaskPath": "\\",
            "RunAsUser": "SYSTEM",
            "ScheduleType": "At logon",
            "Task To Run": "C:\\Windows\\Temp\\payload.exe",
            "Created": two_days_ago,
            "Attributes": "",
        },
        {
            "HostName": "DESKTOP",
            "TaskName": "FreqTask",
            "TaskPath": "\\",
            "RunAsUser": "user",
            "ScheduleType": "Every 2 minutes",
            "Task To Run": "C:\\Program Files\\App\\beacon.exe",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "",
        },
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    assert result.has_issues
    # Should have CRITICAL for encoded and temp+SYSTEM
    critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert len(critical) >= 2
    # Should have WARNING for frequent schedule
    warnings = [f for f in result.findings if f.severity == Severity.WARNING]
    assert any("frequently" in f.title.lower() for f in warnings)


def test_win_scheduled_tasks_security_fix_critical():
    """Test fix recommendations for CRITICAL findings."""
    mod = _get_module()
    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "MalwareTask",
            "TaskPath": "\\",
            "RunAsUser": "SYSTEM",
            "ScheduleType": "At logon",
            "Task To Run": "powershell -enc JABlAH4AeQBkAG8AZwBlAA==",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "",
        }
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert len(fix.actions) > 0
    # Critical tasks should have delete recommendations
    assert any("remove" in a.title.lower() or "delete" in a.title.lower() for a in fix.actions)


def test_win_scheduled_tasks_security_fix_warning():
    """Test fix recommendations for WARNING findings."""
    mod = _get_module()
    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "CustomTask",
            "TaskPath": "\\",
            "RunAsUser": "SYSTEM",
            "ScheduleType": "At logon",
            "Task To Run": "C:\\ProgramData\\App\\app.exe",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "",
        }
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        check = mod.check(_make_profile())
        fix = mod.fix(check, Mode.MANUAL)
    assert len(fix.actions) > 0
    # Warning tasks should have review recommendations
    assert any("review" in a.title.lower() for a in fix.actions)


def test_win_scheduled_tasks_security_handles_subprocess_error():
    """Test graceful handling of subprocess errors."""
    mod = _get_module()

    def error_run(cmd, **kwargs):
        raise OSError("Command failed")

    with patch("subprocess.run", side_effect=error_run):
        result = mod.check(_make_profile())
    # Should still complete without crashing
    assert isinstance(result.findings, list)
    # Could not list the tasks: not "clean", the check did not run
    assert result.supported is False
    assert not result.findings


def test_win_scheduled_tasks_security_inventory_finding():
    """Test that inventory finding is always present."""
    mod = _get_module()
    tasks = [
        {
            "HostName": "DESKTOP",
            "TaskName": "Task1",
            "TaskPath": "\\",
            "RunAsUser": "user",
            "ScheduleType": "At startup",
            "Task To Run": "C:\\Program Files\\App\\app.exe",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "",
        },
        {
            "HostName": "DESKTOP",
            "TaskName": "Task2",
            "TaskPath": "\\",
            "RunAsUser": "user",
            "ScheduleType": "At startup",
            "Task To Run": "C:\\Program Files\\App2\\app2.exe",
            "Created": "1/1/2025 10:00:00 AM",
            "Attributes": "",
        },
    ]
    fake_run = _make_run_result(tasks=tasks)
    with patch("subprocess.run", side_effect=fake_run):
        result = mod.check(_make_profile())
    # Should have inventory info finding
    info_findings = [f for f in result.findings if f.severity == Severity.INFO]
    assert any("your scheduled tasks" in f.title.lower() for f in info_findings)
    # Inventory should have total_count data
    inventory = [f for f in info_findings if "your scheduled tasks" in f.title.lower()]
    assert inventory[0].data.get("total_count") >= 2


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(c.startswith("security.win_scheduled_tasks_security.") for c in declared)


def _run_tasks(tasks):
    mod = _get_module()
    with patch("subprocess.run", side_effect=_make_run_result(tasks=tasks)):
        return mod.check(_make_profile())


def test_task_named_windows_is_not_skipped():
    """Regression: any task with 'windows' in its name used to be skipped."""
    result = _run_tasks([{
        "TaskName": "WindowsUpdateHelper", "TaskPath": "\\", "RunAsUser": "SYSTEM",
        "ScheduleType": "At logon", "Task To Run": "powershell -enc JABlAH4AeQBkAG8AZwBlAA==",
        "Created": "1/1/2025 10:00:00 AM",
    }])
    assert any(f.severity == Severity.CRITICAL for f in result.findings)


def test_microsoft_folder_task_with_temp_path_is_still_examined():
    result = _run_tasks([{
        "TaskName": "Maintenance", "TaskPath": "\\Microsoft\\Windows\\Foo\\", "RunAsUser": "SYSTEM",
        "ScheduleType": "At logon", "Task To Run": "C:\\Users\\u\\AppData\\Local\\Temp\\x.exe",
    }])
    assert any(f.severity == Severity.CRITICAL for f in result.findings)


def test_system_task_in_program_files_is_not_a_warning():
    result = _run_tasks([{
        "TaskName": "VendorUpdater", "TaskPath": "\\", "RunAsUser": "SYSTEM",
        "ScheduleType": "At logon", "Task To Run": "C:\\Program Files\\Vendor\\upd.exe",
    }])
    assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_google_update_in_appdata_is_not_flagged():
    result = _run_tasks([{
        "TaskName": "GoogleUpdateTaskUserS-1-5-21-1-2-3-1001Core", "TaskPath": "\\", "RunAsUser": "user",
        "ScheduleType": "At logon",
        "Task To Run": "C:\\Users\\u\\AppData\\Local\\Google\\Update\\GoogleUpdate.exe /c",
    }])
    assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_repetition_interval_is_read_from_iso_duration():
    mod = _get_module()
    import json
    out = json.dumps([{
        "TaskName": "Beacon", "TaskPath": "\\", "State": "Ready", "RunAs": "user",
        "Created": "", "Hidden": False, "Actions": ["C:\\ProgramData\\b.exe"],
        "Triggers": [{"Type": "MSFT_TaskTimeTrigger", "Interval": "PT5M"}],
    }])
    r = MagicMock(); r.returncode = 0; r.stdout = out; r.stderr = ""
    with patch("subprocess.run", return_value=r):
        result = mod.check(_make_profile())
    assert any("frequently" in f.title.lower() for f in result.findings)


def test_disabled_task_is_not_flagged():
    result = _run_tasks([{
        "TaskName": "Old", "TaskPath": "\\", "RunAsUser": "SYSTEM", "Status": "Disabled",
        "ScheduleType": "At logon", "Task To Run": "C:\\ProgramData\\x\\x.exe",
    }])
    assert not [f for f in result.findings if f.severity != Severity.INFO]


def test_command_failure_is_not_clean():
    mod = _get_module()
    r = MagicMock(); r.returncode = 1; r.stdout = ""; r.stderr = "Access is denied"
    with patch("subprocess.run", return_value=r):
        result = mod.check(_make_profile())
    assert result.supported is False


def test_user_task_running_from_temp_is_a_warning():
    """Regression: only SYSTEM tasks from Temp were flagged; a user-level one got nothing."""
    for cmd in ("C:\\Users\\u\\AppData\\Local\\Temp\\x.exe", "C:\\Users\\u\\Downloads\\x.exe",
                "C:\\Users\\Public\\x.exe", "C:\\Users\\u\\AppData\\Roaming\\z\\x.exe"):
        result = _run_tasks([{"TaskName": "Helper", "TaskPath": "\\", "RunAsUser": "u",
                              "ScheduleType": "At logon", "Task To Run": cmd}])
        f = [x for x in result.findings if x.code == "security.win_scheduled_tasks_security.temp_path_user"]
        assert f and f[0].severity == Severity.WARNING, cmd


def test_microsoft_folder_task_running_a_foreign_binary_is_examined():
    """Tarrask-style: a task under \\Microsoft\\Windows\\ that runs something not in Windows/Program Files."""
    result = _run_tasks([{"TaskName": "Update", "TaskPath": "\\Microsoft\\Windows\\Foo\\", "RunAsUser": "SYSTEM",
                          "ScheduleType": "At logon", "Task To Run": "C:\\ProgramData\\x\\svc.exe"}])
    assert any(f.severity != Severity.INFO for f in result.findings)


def test_genuine_microsoft_task_in_system32_is_skipped():
    result = _run_tasks([{"TaskName": "Maint", "TaskPath": "\\Microsoft\\Windows\\Foo\\", "RunAsUser": "SYSTEM",
                          "ScheduleType": "At logon", "Task To Run": "C:\\Windows\\System32\\foo.exe"}])
    assert not [f for f in result.findings if f.severity != Severity.INFO]
