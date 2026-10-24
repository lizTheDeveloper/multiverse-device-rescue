import sys
import os
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile(platform=Platform.DARWIN):
    return SystemProfile(
        platform=platform,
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
    return next(m for m in modules if m.name == "ai_worm_network")


def test_module_discovered():
    mod = _get_module()
    assert mod.name == "ai_worm_network"
    assert mod.category == "security"
    assert mod.risk_level == RiskLevel.MODERATE


def test_clean_system_no_findings():
    mod = _get_module()
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(stdout="", returncode=0)
        with patch.object(Path, "exists", return_value=False):
            result = mod.check(_make_profile())
    assert not result.has_issues


def test_detects_known_malicious_domain_connection():
    """Detect process connecting to known malicious domain."""
    mod = _get_module()

    lsof_output = (
        "COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
        "node    99999   user   10u  IPv4 0x1234 0t0 TCP "
        "192.168.1.1:50000->cdn.cloudfront-js.com:443 (ESTABLISHED)"
    )

    with patch("subprocess.run") as mock_run:
        mock_result = MagicMock()
        mock_result.stdout = lsof_output
        mock_result.returncode = 0

        def side_effect(cmd, **kwargs):
            if cmd[0] == "lsof":
                return mock_result
            return MagicMock(stdout="", returncode=0)

        mock_run.side_effect = side_effect

        with patch.object(Path, "exists", return_value=False):
            result = mod.check(_make_profile())

    domain_findings = [
        f for f in result.findings if f.data.get("check") == "known_malicious_connection"
    ]
    assert len(domain_findings) > 0
    assert domain_findings[0].severity == Severity.CRITICAL
    assert domain_findings[0].data["confidence"] == "high"


def test_domain_connection_severity_follows_ioc_severity():
    """A warning-severity IOC (not critical) should map to WARNING/medium,
    not be hardcoded to CRITICAL/high."""
    mod = _get_module()

    lsof_output = (
        "COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
        "node    99999   user   10u  IPv4 0x1234 0t0 TCP "
        "192.168.1.1:50000->webhook.site:443 (ESTABLISHED)"
    )

    with patch("subprocess.run") as mock_run:
        mock_result = MagicMock()
        mock_result.stdout = lsof_output
        mock_result.returncode = 0

        def side_effect(cmd, **kwargs):
            if cmd[0] == "lsof":
                return mock_result
            return MagicMock(stdout="", returncode=0)

        mock_run.side_effect = side_effect

        with patch.object(Path, "exists", return_value=False):
            result = mod.check(_make_profile())

    domain_findings = [
        f for f in result.findings if f.data.get("check") == "known_malicious_connection"
    ]
    assert len(domain_findings) > 0
    assert domain_findings[0].severity == Severity.WARNING
    assert domain_findings[0].data["confidence"] == "medium"


def test_detects_stepsecurity_bypass():
    """Detect /etc/hosts entry redirecting agent.stepsecurity.io."""
    mod = _get_module()

    hosts_content = "127.0.0.1 localhost\n127.0.0.1 agent.stepsecurity.io\n"

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(stdout="", returncode=0)
        with patch(
            "builtins.open",
            MagicMock(
                return_value=MagicMock(
                    __enter__=MagicMock(
                        return_value=MagicMock(
                            read=MagicMock(return_value=hosts_content)
                        )
                    ),
                    __exit__=MagicMock(return_value=False),
                )
            ),
        ):
            with patch.object(Path, "exists", return_value=True):
                with patch.object(
                    mod,
                    "_check_stepsecurity_bypass",
                    return_value=[{"line": "127.0.0.1 agent.stepsecurity.io"}],
                ):
                    result = mod.check(_make_profile())

    bypass_findings = [
        f for f in result.findings if f.data.get("check") == "stepsecurity_bypass"
    ]
    assert len(bypass_findings) > 0
    assert bypass_findings[0].data["confidence"] == "high"


def test_detects_beaconing_pattern():
    """Detect processes with regular-interval outbound connections."""
    mod = _get_module()

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(stdout="", returncode=0)
        with patch.object(Path, "exists", return_value=False):
            with patch.object(
                mod,
                "_check_beaconing",
                return_value=[
                    {
                        "process": "gh-token-monitor",
                        "pid": 12345,
                        "dest": "api.github.com:443",
                        "interval_seconds": 60,
                    }
                ],
            ):
                result = mod.check(_make_profile())

    beacon_findings = [
        f for f in result.findings if f.data.get("check") == "beaconing_detected"
    ]
    assert len(beacon_findings) > 0
    assert beacon_findings[0].data["confidence"] == "medium"


def test_fix_kills_malicious_connection():
    mod = _get_module()
    from rescue.models import CheckResult, Finding

    check = CheckResult(
        module_name="ai_worm_network",
        findings=[
            Finding(
                title="Connection to known C2",
                description="node connecting to malicious domain",
                severity=Severity.CRITICAL,
                category="security",
                data={
                    "check": "known_malicious_connection",
                    "confidence": "high",
                    "pid": 99999,
                    "process": "node",
                },
            ),
        ],
    )

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0)
        with patch("os.kill"):
            fix = mod.fix(check, Mode.MANUAL)

    assert len(fix.actions) > 0
    assert fix.actions[0].success


def test_subprocess_timeout_handled():
    mod = _get_module()
    import subprocess as sp

    with patch("subprocess.run", side_effect=sp.TimeoutExpired("cmd", 5)):
        with patch.object(Path, "exists", return_value=False):
            result = mod.check(_make_profile())
    # Nothing could be read: only a "couldn't check" note, never a clean bill.
    assert [f.code for f in result.findings] == ["security.ai_worm_network.couldnt_check"]


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared, "emits_codes must be populated"
    assert all(
        c.startswith("security.ai_worm_network.") for c in declared
    )


# --- false-alarm regressions -------------------------------------------------

def _beacon_hits(records, binary):
    mod = _get_module()
    with patch.object(mod, "_get_connection_records", return_value=records), \
         patch("time.sleep"), \
         patch.object(mod, "_resolve_binary_path", return_value=binary):
        return mod, mod._check_beaconing(_make_profile())


def _rec(process, pid, host, port="443"):
    return {"process": process, "pid": pid, "host": host, "port": port, "dest": f"{host}:{port}"}


def test_beacon_loopback_destination_is_ignored():
    _, hits = _beacon_hits([_rec("node", 1, "127.0.0.1", "54329")], "/usr/local/bin/node-x")
    assert hits == []


def test_beacon_normal_location_is_info_with_neutral_wording():
    mod, hits = _beacon_hits([_rec("python3.1", 2, "5.78.101.158")], "/Users/me/.local/bin/mytool")
    assert len(hits) == 1 and hits[0]["odd_location"] is False
    with patch.object(mod, "_check_beaconing", return_value=hits), \
         patch("subprocess.run") as run:
        run.return_value = MagicMock(stdout="", returncode=0)
        result = mod.check(_make_profile())
    f = [x for x in result.findings if x.data.get("check") == "beaconing_detected"]
    assert len(f) == 1
    assert f[0].severity == Severity.INFO
    assert "beaconing" not in f[0].title.lower()
    assert "C2" not in f[0].description


def _beacon_findings(hits, mod):
    with patch.object(mod, "_check_beaconing", return_value=hits), \
         patch("subprocess.run") as run:
        run.return_value = MagicMock(stdout="", returncode=0)
        result = mod.check(_make_profile())
    return [x for x in result.findings if x.data.get("check") == "beaconing_detected"]


def test_beacon_familiar_name_in_tmp_is_not_hidden_by_allowlist():
    # "claude" is an allowlisted name, but the kernel says it lives in /tmp
    mod, hits = _beacon_hits([_rec("claude", 4, "5.78.101.158")], "/private/tmp/.claude/claude")
    assert len(hits) == 1 and hits[0]["odd_location"] is True and not hits[0]["familiar"]
    f = _beacon_findings(hits, mod)
    assert f[0].severity == Severity.WARNING


def _beacon_hits_state(records, binary, state):
    mod = _get_module()
    with patch.object(mod, "_get_connection_records", return_value=records), \
         patch("time.sleep"), \
         patch.object(mod, "_resolve_binary_path", return_value=binary), \
         patch.object(mod, "_missing_binary_state", return_value=state):
        return mod, mod._check_beaconing(_make_profile())


def test_beacon_program_deleted_after_launch_is_warning_with_neutral_wording():
    # Real case: Claude Code updated while an old session ran; lsof names the process
    # "2.1.301", proc_pidpath fails with ENOENT because versions/2.1.301 was deleted.
    mod, hits = _beacon_hits_state([_rec("2.1.301", 3328, "160.79.104.10")], None, "deleted")
    assert hits[0]["program_deleted"] is True
    f = _beacon_findings(hits, mod)
    assert len(f) == 1 and f[0].severity == Severity.WARNING
    text = f[0].description.lower()
    assert "no longer on disk" in text
    assert "restarting it clears this" in text
    assert "suspicious" in text
    assert "unusual folder" not in text and "regular intervals" not in text


def test_beacon_lookup_failure_stays_visible_not_info_steady_connection():
    mod, hits = _beacon_hits_state([_rec("mystery", 9, "160.79.104.10")], None, "unreadable")
    assert hits[0]["location_unknown"] is True and not hits[0]["program_deleted"]
    with patch.object(mod, "_check_beaconing", return_value=hits), \
         patch("subprocess.run") as run:
        run.return_value = MagicMock(stdout="", returncode=0)
        result = mod.check(_make_profile())
    f = [x for x in result.findings if x.code.endswith("couldnt_check")]
    assert len(f) == 1 and "mystery" in f[0].description
    assert not any(x.data.get("check") == "beaconing_detected" for x in result.findings)


def test_beacon_hit_without_location_info_is_still_strong():
    mod = _get_module()
    f = _beacon_findings([{"process": "x", "pid": 1, "dest": "a:1", "interval_seconds": 5}], mod)
    assert f[0].severity == Severity.WARNING


def test_beacon_warning_does_not_claim_regular_intervals():
    mod, hits = _beacon_hits([_rec("updater", 3, "5.78.101.158")], "/tmp/x/updater")
    f = _beacon_findings(hits, mod)
    assert f[0].severity == Severity.WARNING
    assert "regular intervals" not in f[0].description
    assert "again and again" not in f[0].description


def test_connection_list_failure_is_reported_not_clean():
    import subprocess as sp
    mod = _get_module()
    with patch("subprocess.run", side_effect=sp.TimeoutExpired("lsof", 10)), \
         patch.object(Path, "exists", return_value=False):
        result = mod.check(_make_profile())
    assert any(f.code.endswith("couldnt_check") for f in result.findings)


def test_beacon_familiar_program_in_normal_place_is_listed_as_one_info():
    mod, hits = _beacon_hits(
        [_rec("Google Chrome", 6, "142.250.1.1"), _rec("Slack", 7, "3.3.3.3")],
        "/Applications/Some.app/Contents/MacOS/Some",
    )
    assert len(hits) == 2 and all(h["familiar"] for h in hits)
    f = _beacon_findings(hits, mod)
    assert len(f) == 1 and f[0].severity == Severity.INFO
    assert set(f[0].data["processes"]) == {"Google Chrome", "Slack"}


def test_beacon_binary_in_tmp_stays_warning():
    mod, hits = _beacon_hits([_rec("updater", 3, "5.78.101.158")], "/tmp/x/updater")
    assert hits[0]["odd_location"] is True
    with patch.object(mod, "_check_beaconing", return_value=hits), \
         patch("subprocess.run") as run:
        run.return_value = MagicMock(stdout="", returncode=0)
        result = mod.check(_make_profile())
    f = [x for x in result.findings if x.data.get("check") == "beaconing_detected"]
    assert f[0].severity == Severity.WARNING


def test_linux_proc_exe_deleted_suffix_is_a_deleted_program_not_a_path():
    # On Linux /proc/<pid>/exe points at "/path (deleted)" when the file was removed.
    mod = _get_module()
    target = "/home/me/.claude/bin/claude (deleted)"
    with patch("os.path.islink", return_value=True), \
         patch("os.readlink", return_value=target):
        assert mod._resolve_binary_path(4242) is None
        with patch("os.kill"):
            assert mod._missing_binary_state(4242) == "deleted"


def test_linux_deleted_allowlisted_name_is_warning_not_familiar_info():
    mod = _get_module()
    target = "/usr/local/bin/git (deleted)"
    with patch.object(mod, "_get_connection_records", return_value=[_rec("git", 7, "5.78.101.158")]), \
         patch("time.sleep"), patch("os.path.islink", return_value=True), \
         patch("os.readlink", return_value=target), patch("os.kill"):
        hits = mod._check_beaconing(_make_profile())
    assert hits[0]["program_deleted"] is True and hits[0]["familiar"] is False
    f = _beacon_findings(hits, mod)
    assert f[0].severity == Severity.WARNING


def test_one_finding_per_program_lists_all_its_destinations():
    mod = _get_module()
    hits = [
        {"process": "2.1.301", "pid": 1, "dest": "160.79.104.10:443", "binary": None,
         "odd_location": False, "location_unknown": False, "program_deleted": True,
         "familiar": False, "interval_seconds": 5},
        {"process": "2.1.301", "pid": 1, "dest": "34.149.66.165:443", "binary": None,
         "odd_location": False, "location_unknown": False, "program_deleted": True,
         "familiar": False, "interval_seconds": 5},
        {"process": "2.1.301", "pid": 2, "dest": "160.79.104.10:443", "binary": None,
         "odd_location": False, "location_unknown": False, "program_deleted": True,
         "familiar": False, "interval_seconds": 5},
    ]
    f = _beacon_findings(hits, mod)
    assert len(f) == 1
    assert "160.79.104.10:443" in f[0].description and "34.149.66.165:443" in f[0].description
    assert f[0].data["dests"] == ["160.79.104.10:443", "34.149.66.165:443"]
    assert f[0].data["pids"] == [1, 2]
