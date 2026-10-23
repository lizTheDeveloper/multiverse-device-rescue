from unittest import mock

import pytest

from modules.integrity.win_winsock_check import Module
from rescue.models import Mode, Platform, Severity, SystemProfile


@pytest.fixture
def module():
    return Module()


@pytest.fixture
def sample_profile():
    return SystemProfile(
        platform=Platform.WIN32,
        os_name="Windows",
        os_version="10",
        architecture="x86_64",
        cpu_model="Intel Core i7",
        cpu_cores=8,
        ram_bytes=16 * 1024 * 1024 * 1024,
    )


# Real `netsh winsock show catalog` layout: one block per entry, with
# "Entry Type:", "Description:" and "Catalog Entry ID:" lines.
def _block(desc, entry_id, kind="Base Service Provider"):
    return (
        "Winsock Catalog Provider Entry\n"
        "------------------------------------------------------\n"
        f"Entry Type:                         {kind}\n"
        f"Description:                        {desc}\n"
        "Provider ID:                        {E70F1AA0-AB8B-11CF-8CA3-00805F48A192}\n"
        "Provider Path:                      %SystemRoot%\\system32\\mswsock.dll\n"
        f"Catalog Entry ID:                   {entry_id}\n"
        "Version:                            2\n"
        "Address Family:                     2\n"
        "Max Address Length:                 16\n\n"
    )


def _catalog(n, lsps=()):
    out = "\n".join(_block(f"MSAFD Provider {i} [TCP/IP]", 1000 + i) for i in range(n))
    for j, name in enumerate(lsps):
        out += _block(name, 2000 + j, kind="Layered Service Provider")
    return out


TCPIP_DEFAULT = (
    "\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\n"
    "    ICSDomain    REG_SZ    mshome.net\n"
    "    DhcpNameServer    REG_SZ    192.168.1.1 8.8.8.8\n"
    "    UseDomainNameDevolution    REG_DWORD    0x1\n"
)


def _run(winsock, tcpip, winsock_rc=0, tcpip_rc=0):
    return mock.patch(
        "subprocess.run",
        side_effect=[
            mock.Mock(returncode=winsock_rc, stdout=winsock),
            mock.Mock(returncode=tcpip_rc, stdout=tcpip),
        ],
    )


class TestWinsockCheck:
    def test_module_metadata(self, module):
        assert module.name == "win_winsock_check"
        assert module.category == "integrity"
        assert module.platforms == [Platform.WIN32]
        assert module.risk_level.value == "safe"

    def test_normal_machine_has_only_information(self, module, sample_profile):
        with _run(_catalog(24), TCPIP_DEFAULT):
            result = module.check(sample_profile)
        assert all(f.severity == Severity.INFO for f in result.findings)
        assert {f.data["check"] for f in result.findings} == {"winsock_healthy", "tcpip_normal"}

    def test_entries_are_counted_once_each(self, module, sample_profile):
        """Regression: 'Entry Type:' and 'Catalog Entry ID:' both matched, so the count doubled
        and every PC passed the '>30' threshold."""
        with _run(_catalog(24), TCPIP_DEFAULT):
            result = module.check(sample_profile)
        healthy = [f for f in result.findings if f.data["check"] == "winsock_healthy"][0]
        assert healthy.data["entry_count"] == 24

    def test_long_catalog_is_information(self, module, sample_profile):
        with _run(_catalog(60), TCPIP_DEFAULT):
            result = module.check(sample_profile)
        f = [f for f in result.findings if f.data["check"] == "excessive_winsock_entries"]
        assert f and f[0].severity == Severity.INFO and f[0].data["entry_count"] == 60

    def test_layered_service_providers_are_named_from_description(self, module, sample_profile):
        with _run(_catalog(10, lsps=("Acme VPN Filter",)), TCPIP_DEFAULT):
            result = module.check(sample_profile)
        f = [f for f in result.findings if f.data["check"] == "suspicious_lsps"]
        assert f and f[0].data["lsps"] == ["Acme VPN Filter"]
        assert f[0].severity == Severity.INFO
        assert "leftover" not in f[0].title.lower()

    def test_unusual_ttl_is_information(self, module, sample_profile):
        tcpip = TCPIP_DEFAULT + "    DefaultTTL    REG_DWORD    0x8\n"
        with _run(_catalog(5), tcpip):
            result = module.check(sample_profile)
        f = [f for f in result.findings if f.data["check"] == "unusual_tcpip_params"]
        assert f and "DefaultTTL=8" in f[0].data["parameters"]

    def test_disabled_components_does_not_mean_ipv4_is_off(self, module, sample_profile):
        """Regression: DisabledComponents 0x20/0xFF is an IPv6 setting; it never switches IPv4 off."""
        for value in ("0x20", "0xff"):
            tcpip = TCPIP_DEFAULT + f"    DisabledComponents    REG_DWORD    {value}\n"
            with _run(_catalog(5), tcpip):
                result = module.check(sample_profile)
            assert not any("ipv4" in f.title.lower() for f in result.findings)
            assert not [f for f in result.findings if f.severity != Severity.INFO]

    def test_registry_strings_with_spaces_are_kept_whole(self):
        from modules.integrity.win_winsock_check import _parse_tcpip_parameters
        params = _parse_tcpip_parameters(TCPIP_DEFAULT)
        assert params["DhcpNameServer"] == "192.168.1.1 8.8.8.8"

    def test_winsock_query_failed_is_not_clean(self, module, sample_profile):
        with _run("", TCPIP_DEFAULT, winsock_rc=1):
            result = module.check(sample_profile)
        cc = [f for f in result.findings if f.code == "integrity.win_winsock_check.couldnt_check"]
        assert cc and cc[0].severity == Severity.INFO
        assert not any(f.data["check"] == "winsock_healthy" for f in result.findings)

    def test_untranslatable_catalog_output_is_not_clean(self, module, sample_profile):
        german = "Winsock-Katalogbereitstellungseintrag\n-----\nEintragstyp: Basisdienstanbieter\n"
        with _run(german, TCPIP_DEFAULT):
            result = module.check(sample_profile)
        assert not any(f.data["check"] == "winsock_healthy" for f in result.findings)
        assert any(f.data["check"] == "winsock_catalog_failed" for f in result.findings)

    def test_tcpip_query_failed_is_not_clean(self, module, sample_profile):
        with _run(_catalog(5), "", tcpip_rc=1):
            result = module.check(sample_profile)
        assert any(f.data["check"] == "tcpip_query_failed" for f in result.findings)
        assert not any(f.data["check"] == "tcpip_normal" for f in result.findings)

    @pytest.mark.parametrize("exc", [TimeoutError(), OSError("Command not found")])
    def test_subprocess_errors_are_not_clean(self, module, sample_profile, exc):
        with mock.patch("subprocess.run", side_effect=exc):
            result = module.check(sample_profile)
        codes = [f.code for f in result.findings]
        assert codes.count("integrity.win_winsock_check.couldnt_check") == 2

    def test_fix_actions_succeed(self, module, sample_profile):
        with _run(_catalog(60, lsps=("Acme VPN Filter",)), TCPIP_DEFAULT + "    DefaultTTL    REG_DWORD    0x8\n"):
            check_result = module.check(sample_profile)
        fix_result = module.fix(check_result, Mode.AUTO)
        assert len(fix_result.actions) > 0
        assert all(a.success for a in fix_result.actions)
        assert any("reset" in a.title.lower() for a in fix_result.actions)
        assert not any("netsh winsock remove provider" in a.description for a in fix_result.actions)
