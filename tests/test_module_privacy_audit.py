import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.command import CommandResult
from rescue.models import Mode, Platform, RiskLevel, Severity, SystemProfile
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.DARWIN, os_name="macOS", os_version="15.2",
        architecture="arm64", cpu_model="Apple M2", cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    return next(m for m in discover_modules(modules_dir) if m.name == "privacy_audit")


def _res(stdout="", rc=0, stderr=""):
    return CommandResult(args=[], returncode=rc, stdout=stdout, stderr=stderr,
                         timed_out=False, error=None, duration_s=0.0, truncated=False)


# Real macOS 26 behaviour: a missing key makes `defaults read` exit 1 and print
# "Domain ... does not exist" on stderr; the Analytics plist is read with
# `plutil -extract AutoSubmit raw -o - <plist>` which prints true/false.
MISSING = _res(rc=1, stderr="Domain com.example key does not exist")


def _run(ads=None, analytics=None, siri=None):
    def run(args, **kw):
        if args[0] == "defaults":
            key = args[3]
            val = {"allowApplePersonalizedAdvertising": ads,
                   "Siri Data Sharing Opt-In Status": siri}.get(key)
            return MISSING if val is None else _res(val + "\n")
        if args[0] == "plutil":
            return MISSING if analytics is None else _res(analytics + "\n")
        raise AssertionError(args)
    return run


def _check(**kw):
    mod = _get_module()
    m = sys.modules[type(mod).__module__]
    with patch.object(m, "run_command", _run(**kw)):
        return mod, mod.check(_make_profile())


def _codes(r):
    return {f.code for f in r.findings}


def test_discovered():
    assert _get_module().name == "privacy_audit"


def test_nothing_readable_is_unsupported_not_clean():
    _, r = _check()
    assert r.supported is False and r.unsupported_reason


def test_personalized_ads_on_is_reported():
    _, r = _check(ads="1", analytics="false", siri="2")
    assert "security.privacy_audit.personalized_ads" in _codes(r)
    assert "security.privacy_audit.analytics" not in _codes(r)
    assert "security.privacy_audit.siri_suggestions" not in _codes(r)


def test_analytics_sharing_on_is_reported():
    _, r = _check(ads="0", analytics="true", siri="2")
    assert "security.privacy_audit.analytics" in _codes(r)


def test_siri_sharing_opt_in_is_reported():
    _, r = _check(ads="0", analytics="false", siri="1")
    assert "security.privacy_audit.siri_suggestions" in _codes(r)


def test_location_services_is_said_to_be_unchecked_not_off():
    _, r = _check(ads="0", analytics="false", siri="2")
    cc = [f for f in r.findings if f.code == "security.privacy_audit.couldnt_check"]
    assert len(cc) == 1
    assert "Location Services" in cc[0].description
    assert cc[0].severity == Severity.INFO


def test_unreadable_setting_is_named():
    _, r = _check(ads=None, analytics="false", siri="2")
    cc = [f for f in r.findings if f.code == "security.privacy_audit.couldnt_check"][0]
    assert "Personalized Ads" in cc.description


def test_fix_is_informational_and_safe():
    mod, r = _check(ads="1", analytics="true", siri="1")
    fix = mod.fix(r, Mode.MANUAL)
    assert fix.actions
    assert all(a.risk_level == RiskLevel.SAFE and a.success for a in fix.actions)
    assert all(f.severity == Severity.INFO for f in r.findings)


def test_emitted_codes_are_declared():
    mod, r = _check(ads="1", analytics="true", siri="1")
    declared = set(mod.emits_codes)
    assert all(c.startswith("security.privacy_audit.") for c in declared)
    assert _codes(r) <= declared
