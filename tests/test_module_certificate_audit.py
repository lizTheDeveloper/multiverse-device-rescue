import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.command import CommandResult
from rescue.models import Mode, Platform, RiskLevel, Severity, SystemProfile
from rescue.registry import discover_modules

# Real formats captured on macOS 26 / LibreSSL:
#   security find-certificate -a -p <keychain>  -> concatenated PEM blocks
#   openssl x509 -noout -enddate -issuer -subject -> notAfter=/issuer=/subject= lines
#   security dump-trust-settings -> "Cert N: <name>" lines, or
#     "SecTrustSettingsCopyCertificates: No Trust Settings were found."
PEM = "-----BEGIN CERTIFICATE-----\nMIIBfake{n}\n-----END CERTIFICATE-----\n"
NO_TRUST = "SecTrustSettingsCopyCertificates: No Trust Settings were found.\n"


def _make_profile():
    return SystemProfile(
        platform=Platform.DARWIN, os_name="macOS", os_version="15.2",
        architecture="arm64", cpu_model="Apple M2", cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    return next(m for m in discover_modules(modules_dir) if m.name == "certificate_audit")


def _res(stdout="", rc=0, stderr=""):
    return CommandResult(args=[], returncode=rc, stdout=stdout, stderr=stderr,
                         timed_out=False, error=None, duration_s=0.0, truncated=False)


def _info(n, subject, issuer, enddate):
    return (f"notAfter={enddate}\nissuer={issuer}\nsubject={subject}\n")


def _fake(system=None, login=None, trust=NO_TRUST, openssl=None):
    """system/login: list of (subject, issuer, notAfter) or None for 'unreadable'."""
    openssl = openssl or {}

    def build(certs):
        return "".join(PEM.format(n=i) for i, _ in enumerate(certs))

    def run(self, args, input=None):
        # Real macOS: for a missing/invalid keychain `show-keychain-info` fails
        # (rc 49/50) but `find-certificate -a -p` exits 0 with EMPTY output.
        if args[0] == "security" and args[1] == "login-keychain":
            return _res('    "/Users/x/Library/Keychains/login.keychain-db"\n')
        if args[0] == "security" and args[1] == "show-keychain-info":
            certs = system if args[-1].endswith("System.keychain") else login
            if certs is None:
                return _res(rc=50, stderr="The specified keychain could not be found.")
            return _res(stderr='Keychain "x" no-timeout')
        if args[0] == "security" and args[1] == "find-certificate":
            certs = system if args[-1].endswith("System.keychain") else login
            if certs is None:
                return _res("")
            return _res(build(certs))
        if args[0] == "security" and args[1] == "dump-trust-settings":
            return _res(trust)
        if args[0] == "openssl":
            n = int(input.split("MIIBfake")[1].split("\n")[0])
            certs = system if "System" in self._cur else login
            return _res(_info(n, *certs[n]))
        raise AssertionError(args)

    return run


def _check(system=None, login=None, trust=NO_TRUST):
    mod = _get_module()
    seq = {"cur": None}

    orig_read = type(mod)._read_keychain

    def read(self, path):
        self._cur = path
        return orig_read(self, path)

    with patch.object(type(mod), "_run", _fake(system, login, trust)), \
         patch("os.path.isfile", return_value=True), patch("os.access", return_value=True), \
         patch.object(type(mod), "_read_keychain", read):
        return mod, mod.check(_make_profile())


GOOD = ("CN=Test Cert, O=Example", "CN=Test Root, O=Example", "Aug  4 17:38:19 2068 GMT")
OLD = ("CN=Old Leaf, O=Example", "CN=Test Root, O=Example", "Jan 23 00:55:34 2024 GMT")


def test_certificate_audit_discovered():
    assert _get_module().name == "certificate_audit"


def test_nothing_readable_is_unsupported_not_clean():
    _, r = _check(system=None, login=None)
    assert r.supported is False
    assert r.unsupported_reason


def test_healthy_system_keychain_only_counts():
    _, r = _check(system=[GOOD, GOOD], login=[])
    codes = [f.code for f in r.findings]
    assert codes == ["security.certificate_audit.total_certificates"]
    assert r.findings[0].data["count"] == 2


def test_expired_system_certificate_is_info_not_warning():
    _, r = _check(system=[GOOD, OLD], login=[])
    exp = [f for f in r.findings if f.data["check"] == "expired_certificates"]
    assert len(exp) == 1
    assert exp[0].severity == Severity.INFO
    assert exp[0].data["certificates"][0]["name"] == "Old Leaf"


def test_login_self_signed_without_trust_is_not_flagged():
    selfsigned = ("CN=Dev Root", "CN=Dev Root", "Aug  4 17:38:19 2068 GMT")
    _, r = _check(system=[GOOD], login=[selfsigned])
    assert not [f for f in r.findings if f.data["check"] == "user_root_cas"]


def test_login_self_signed_with_user_trust_is_flagged():
    selfsigned = ("CN=Dev Root", "CN=Dev Root", "Aug  4 17:38:19 2068 GMT")
    trust = "Number of trusted certs = 1\nCert 0: Dev Root\n   Number of trust settings : 1\n"
    _, r = _check(system=[GOOD], login=[selfsigned], trust=trust)
    ca = [f for f in r.findings if f.data["check"] == "user_root_cas"]
    assert len(ca) == 1 and ca[0].severity == Severity.WARNING


def test_unreadable_login_keychain_says_couldnt_check():
    _, r = _check(system=[GOOD], login=None)
    cc = [f for f in r.findings if f.code == "security.certificate_audit.couldnt_check"]
    assert len(cc) == 1
    assert "login keychain" in cc[0].description


def test_fix_actions_are_safe():
    mod, r = _check(system=[GOOD, OLD], login=[])
    fix = mod.fix(r, Mode.MANUAL)
    assert fix.actions
    assert all(a.success and a.risk_level == RiskLevel.SAFE for a in fix.actions)


def test_emitted_codes_are_declared():
    mod = _get_module()
    declared = set(mod.emits_codes)
    assert declared
    assert all(c.startswith("security.certificate_audit.") for c in declared)
    mod, r = _check(system=[GOOD, OLD], login=None)
    assert {f.code for f in r.findings} <= declared


def test_missing_keychain_file_is_couldnt_check_not_zero_certs():
    # Real: find-certificate on a nonexistent path exits 0 with no output; we
    # must notice the file isn't there / isn't a keychain (show-keychain-info rc 50).
    _, r = _check(system=[GOOD], login=None)
    cc = [f for f in r.findings if f.code == "security.certificate_audit.couldnt_check"]
    assert len(cc) == 1 and "login keychain" in cc[0].description


def test_nonexistent_path_is_not_read(tmp_path):
    mod = _get_module()
    assert mod._read_keychain(str(tmp_path / "nope.keychain-db")) is None


def test_login_keychain_path_comes_from_security():
    mod = _get_module()
    with patch.object(type(mod), "_run", _fake()):
        assert mod._login_keychain_path() == "/Users/x/Library/Keychains/login.keychain-db"
