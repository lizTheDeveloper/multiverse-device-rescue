import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import Mode, Platform, RiskLevel, Severity, SystemProfile
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.DARWIN, os_name="macOS", os_version="14.0",
        architecture="arm64", cpu_model="Apple M1", cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    return next(m for m in discover_modules(modules_dir) if m.name == "login_items_cleanup")


# Real output on macOS 26:
#  osascript ... 'get the path of every login item' ->
#    "/Applications/Amical.app, /Applications/Amical.app, /Applications/Dropbox.app, "
#    "/Applications/Speedify.app/Contents/PlugIns/PacketTunnelMac.appex, /Applications/Speedify.app"
#  (the same app can be listed twice; an app extension is listed by its real path)
#  launchctl list -> "PID\tStatus\tLabel" then "-\t0\tcom.apple.SafariHistoryServiceAgent" ...
REAL_PATHS = (
    "/Applications/Amical.app, /Applications/Amical.app, /Applications/Dropbox.app, "
    "/Applications/Speedify.app/Contents/PlugIns/PacketTunnelMac.appex, /Applications/Speedify.app\n"
)
LAUNCHCTL = (
    "PID\tStatus\tLabel\n"
    "6827\t0\tapplication.com.connectify.Speedify.730545830.730547234\n"
    "-\t0\tcom.example.loadedagent\n"
)


def _fake_run(paths=REAL_PATHS, osa_rc=0, launchctl=LAUNCHCTL, launchctl_rc=0):
    def run(cmd, **kw):
        r = MagicMock()
        r.stderr = ""
        if cmd[0] == "osascript":
            r.returncode = osa_rc
            r.stdout = paths if osa_rc == 0 else ""
        elif cmd[0] == "launchctl":
            r.returncode = launchctl_rc
            r.stdout = launchctl
        else:
            r.returncode = 1
            r.stdout = ""
        return r
    return run


def _check(tmp_home, paths_exist=True, **kw):
    mod = _get_module()
    exists = (lambda self: True) if paths_exist else (lambda self: False)
    with patch("subprocess.run", side_effect=_fake_run(**kw)), \
         patch.object(Path, "home", return_value=tmp_home):
        if callable(paths_exist):
            with patch.object(Path, "exists", paths_exist):
                return mod, mod.check(_make_profile())
        return mod, mod.check(_make_profile())


def _exists_except(missing):
    real = Path.exists
    return lambda self: False if str(self) in missing else (True if str(self).startswith("/Applications") else real(self))


def _agents(tmp_path, labels):
    d = tmp_path / "Library" / "LaunchAgents"
    d.mkdir(parents=True)
    import plistlib
    for lab in labels:
        with open(d / f"{lab}.plist", "wb") as fh:
            plistlib.dump({"Label": lab}, fh)


def test_discovered():
    mod = _get_module()
    assert mod.name == "login_items_cleanup" and mod.risk_level == RiskLevel.SAFE


def test_duplicates_collapse_and_extension_is_not_missing(tmp_path):
    _, r = _check(tmp_path, paths_exist=_exists_except(set()))
    lst = [f for f in r.findings if f.data["type"] == "login_items_list"][0]
    assert sorted(lst.data["items"]) == sorted(["Amical", "Speedify", "Packet" + "TunnelMac", "Drop" + "box"])
    assert lst.data["count"] == 4
    assert not [f for f in r.findings if f.data["type"] == "broken_login_items"]


def test_missing_item_is_judged_by_path(tmp_path):
    missing = {"/Applications/Dropbox.app"}
    _, r = _check(tmp_path, paths_exist=_exists_except(missing))
    b = [f for f in r.findings if f.data["type"] == "broken_login_items"]
    assert len(b) == 1 and b[0].data["items"] == ["Dropbox"]


def test_only_loaded_launch_agents_are_counted_and_not_as_apps(tmp_path):
    _agents(tmp_path, ["com.example.loadedagent", "com.example.notloaded"])
    _, r = _check(tmp_path, paths_exist=_exists_except(set()))
    lst = [f for f in r.findings if f.data["type"] == "login_items_list"][0]
    assert lst.data["launch_agents"] == ["com.example.loadedagent"]
    assert lst.data["count"] == 4  # apps only
    assert not [f for f in r.findings if f.data["type"] == "excessive_login_items"]


def test_many_apps_warns(tmp_path):
    paths = ", ".join(f"/Applications/App{i}.app" for i in range(9)) + "\n"
    _, r = _check(tmp_path, paths=paths, paths_exist=_exists_except(set()))
    ex = [f for f in r.findings if f.data["type"] == "excessive_login_items"]
    assert len(ex) == 1 and ex[0].severity == Severity.WARNING


def test_known_heavy_apps_are_info_and_apps_only(tmp_path):
    _agents(tmp_path, ["com.dropbox.DropboxUpdater.wake"])
    _, r = _check(tmp_path, launchctl=LAUNCHCTL + "-\t0\tcom.dropbox.DropboxUpdater.wake\n",
                  paths_exist=_exists_except(set()))
    h = [f for f in r.findings if f.data["type"] == "resource_heavy_items"][0]
    assert h.severity == Severity.INFO
    assert h.data["items"] == ["Dropbox"]
    assert "haven't measured" in h.description


def test_osascript_failure_is_couldnt_check_not_empty(tmp_path):
    _, r = _check(tmp_path, osa_rc=1)
    cc = [f for f in r.findings if f.code == "performance.login_items_cleanup.couldnt_check"]
    assert len(cc) == 1 and "open at login" in cc[0].description
    assert not [f for f in r.findings if f.data["type"] == "broken_login_items"]


def test_nothing_readable_is_unsupported(tmp_path):
    _, r = _check(tmp_path, osa_rc=1, launchctl_rc=1)
    assert r.supported is False and r.unsupported_reason


def test_timeout_is_not_clean(tmp_path):
    mod = _get_module()

    def boom(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 10)
    with patch("subprocess.run", side_effect=boom), patch.object(Path, "home", return_value=tmp_path):
        r = mod.check(_make_profile())
    assert r.supported is False


def test_fix_actions_are_safe(tmp_path):
    missing = {"/Applications/Dropbox.app"}
    mod, r = _check(tmp_path, paths_exist=_exists_except(missing))
    fix = mod.fix(r, Mode.MANUAL)
    assert fix.actions
    assert all(a.success and a.risk_level == RiskLevel.SAFE for a in fix.actions)
