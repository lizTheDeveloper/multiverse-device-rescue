import re
import subprocess
from typing import Optional

from rescue.models import (
    Action,
    CheckResult,
    Finding,
    FixResult,
    Mode,
    Platform,
    RiskLevel,
    Severity,
    SystemProfile,
)
from rescue.module_base import ModuleBase


class Module(ModuleBase):
    name = "win_winsock_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "20s"

    emits_codes = ["integrity.win_winsock_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check Winsock catalog
        catalog_info = self._get_winsock_catalog()
        if catalog_info is None:
            findings.append(
                Finding(
                    title="We could not check your network settings (Winsock)",
                    description=(
                        "We tried to look at your computer's core network settings (called "
                        "the Winsock catalog), but the check did not run or its answer could "
                        "not be understood. This means we could not verify if your network "
                        "is configured correctly. This is not the same as saying everything "
                        "is fine; it just means we could not see the data.\n\n"
                        "What to do: Try running the checkup again."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_winsock_check.couldnt_check",
                    data={"check": "winsock_catalog_failed"},
                )
            )
        else:
            entry_count = catalog_info.get("entry_count", 0)
            lsps = catalog_info.get("lsps", [])

            # Check for an unusually long catalog
            if entry_count > 50:
                findings.append(
                    Finding(
                        title=f"Your network settings list is unusually long ({entry_count})",
                        description=(
                            "Your computer's network settings list (Winsock catalog) "
                            f"has {entry_count} entries. Most computers have fewer than "
                            "50. Software that adds its own network pieces and is later "
                            "removed can leave extra entries behind.\n\n"
                            "What to do: Nothing is urgent. If your internet is unreliable, "
                            "open an Administrator Command Prompt (search "
                            "for 'cmd', right-click, 'Run as administrator') and type: "
                            "netsh winsock reset. Then restart your computer."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "excessive_winsock_entries",
                            "entry_count": entry_count,
                        },
                    )
                )

            # Layered Service Providers: network add-ons placed in the traffic path
            if lsps:
                findings.append(
                    Finding(
                        title=(
                            "Software has added its own piece to your network path "
                            f"({len(lsps)} item{'s' if len(lsps) != 1 else ''})"
                        ),
                        description=(
                            f"Windows lists {len(lsps)} 'layered service provider' "
                            f"network add-on(s): {', '.join(lsps)}. Security programs, "
                            "VPNs and some adware install these. They sit in the path of "
                            "your network traffic, and ones left behind by software that "
                            "was removed can cause internet trouble.\n\n"
                            "What to do: If you recognize the software (for example your "
                            "antivirus or VPN), no action is needed. If your internet is "
                            "unreliable, open an Administrator Command Prompt and type: "
                            "netsh winsock reset. Then restart your computer."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "suspicious_lsps",
                            "lsps": lsps,
                        },
                    )
                )

            if entry_count <= 50 and not lsps:
                findings.append(
                    Finding(
                        title=f"Network settings: {entry_count} entries, none unusual",
                        description=(
                            f"The Winsock catalog has {entry_count} entries and none are "
                            "third-party network add-ons."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "winsock_healthy",
                            "entry_count": entry_count,
                        },
                    )
                )

        # Check TCP/IP parameters
        tcpip_info = self._get_tcpip_parameters()
        if tcpip_info is None:
            findings.append(
                Finding(
                    title="We could not check your TCP/IP settings",
                    description=(
                        "We tried to read your computer's basic network configuration "
                        "(TCP/IP parameters), but the check did not run. This means we "
                        "could not verify if your network settings are standard. This "
                        "is not the same as saying everything is fine; it just means we "
                        "could not see the data.\n\n"
                        "What to do: Try running the checkup again."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_winsock_check.couldnt_check",
                    data={"check": "tcpip_query_failed"},
                )
            )
        else:
            unusual_params = self._check_unusual_tcpip_params(tcpip_info)
            if unusual_params:
                findings.append(
                    Finding(
                        title=(
                            f"Your network settings differ from Windows defaults ({len(unusual_params)})"
                        ),
                        description=(
                            f"We found {len(unusual_params)} setting(s) in your network "
                            f"configuration that are not Windows defaults: {', '.join(unusual_params)}. "
                            "Network speed-up tools and some security guides set these on "
                            "purpose; malware rarely does.\n\n"
                            "What to do: If you did not set these and your internet is "
                            "unreliable, open an Administrator Command Prompt and type: "
                            "netsh int ip reset. Then restart your computer."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "unusual_tcpip_params",
                            "parameters": unusual_params,
                        },
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="Your network settings look normal",
                        description=(
                            "The TCP/IP timing settings it reads (DefaultTTL, KeepAliveTime) "
                            "are at Windows defaults or ordinary values."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "tcpip_normal"},
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "winsock_catalog_failed":
                actions.append(
                    Action(
                        title="Unable to assess Winsock catalog",
                        description=(
                            "The Winsock catalog query failed. "
                            "Ensure you have Administrator privileges. "
                            "You can manually check Winsock with: "
                            "netsh winsock show catalog"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "excessive_winsock_entries":
                entry_count = finding.data.get("entry_count", 0)
                actions.append(
                    Action(
                        title=f"Reset Winsock catalog ({entry_count} entries)",
                        description=(
                            f"Winsock catalog contains {entry_count} entries (normal: <30). "
                            "To reset the Winsock catalog: (1) Open Command Prompt as Administrator. "
                            "(2) Run: netsh winsock reset catalog (3) Run: ipconfig /all to verify. "
                            "(4) Restart your computer if issues persist."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "suspicious_lsps":
                lsps = finding.data.get("lsps", [])
                actions.append(
                    Action(
                        title=f"Remove suspicious LSPs ({len(lsps)} found)",
                        description=(
                            f"Found suspicious LSPs: {', '.join(lsps)}. "
                            "Layered Service Providers sit in the path of network traffic. "
                            "If your internet is unreliable: (1) Open Command Prompt as "
                            "Administrator. (2) Run: netsh winsock reset (3) Restart your "
                            "computer. This also removes add-ons from software you still "
                            "use, such as a VPN or security program; reinstall it if "
                            "something stops working."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "unusual_tcpip_params":
                params = finding.data.get("parameters", [])
                actions.append(
                    Action(
                        title=f"Review unusual TCP/IP parameters ({len(params)} found)",
                        description=(
                            f"Found unusual parameters: {', '.join(params)}. "
                            "Recommendations: (1) Document current values with: "
                            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters "
                            "(2) If values were added by software, uninstall the software. "
                            "(3) If values are unknown, consider resetting with: netsh int ip reset. "
                            "(4) Only reset if you're comfortable with network changes."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "ipv4_disabled":
                actions.append(
                    Action(
                        title="Re-enable IPv4",
                        description=(
                            "IPv4 appears to be disabled. "
                            "To re-enable IPv4: (1) Open Settings > Network & Internet > Advanced network settings. "
                            "(2) Scroll to 'More settings' and select 'Advanced options'. "
                            "(3) Find IPv4 and ensure it's enabled. "
                            "(4) Or use Command Prompt: netsh int ipv4 set interface <interface> disabled=0"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "winsock_healthy":
                actions.append(
                    Action(
                        title="Winsock catalog is healthy",
                        description=(
                            "Winsock catalog is in good condition with no excessive entries "
                            "or suspicious providers. Network stack should function normally."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "tcpip_normal":
                actions.append(
                    Action(
                        title="TCP/IP configuration is normal",
                        description=(
                            "TCP/IP stack is properly configured. "
                            "No unusual parameters or problematic settings detected. "
                            "Network connectivity should work as expected."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "tcpip_query_failed":
                actions.append(
                    Action(
                        title="Unable to assess TCP/IP parameters",
                        description=(
                            "TCP/IP parameter query failed. "
                            "Ensure you have Administrator privileges and run the diagnostic again. "
                            "You can manually check TCP/IP with: "
                            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_winsock_catalog(self) -> Optional[dict]:
        """Get Winsock catalog information; None if unreadable or not understood."""
        try:
            result = subprocess.run(
                ["netsh", "winsock", "show", "catalog"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        info = _parse_winsock_catalog(result.stdout)
        # No entries at all means the output was not in a format we understand
        # (for example a translated Windows).
        return info if info["entry_count"] > 0 else None

    def _get_tcpip_parameters(self) -> Optional[dict]:
        """Get TCP/IP parameters from registry; None if unreadable."""
        try:
            result = subprocess.run(
                [
                    "reg",
                    "query",
                    r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        return _parse_tcpip_parameters(result.stdout)

    def _check_unusual_tcpip_params(self, params: dict) -> list[str]:
        """Values that differ from Windows defaults. Absent values are defaults."""
        unusual = []

        def as_int(raw):
            try:
                return int(raw, 16) if str(raw).lower().startswith("0x") else int(raw)
            except (TypeError, ValueError):
                return None

        ttl = as_int(params.get("DefaultTTL"))
        if ttl is not None and (ttl < 32 or ttl > 255):
            unusual.append(f"DefaultTTL={ttl}")

        # KeepAliveTime is in milliseconds; the Windows default is 7,200,000 (2 hours)
        keep_alive = as_int(params.get("KeepAliveTime"))
        if keep_alive is not None and keep_alive < 60000:
            unusual.append(f"KeepAliveTime={keep_alive}ms (very short)")

        return unusual


def _parse_winsock_catalog(output: str) -> dict:
    """Parse ``netsh winsock show catalog``.

    Real output is a series of blocks::

        Winsock Catalog Provider Entry
        ------------------------------------------------------
        Entry Type:                         Base Service Provider
        Description:                        MSAFD Tcpip [TCP/IP]
        Provider ID:                        {E70F1AA0-...}
        Catalog Entry ID:                   1001

    Each block is one entry. A block whose ``Entry Type`` is
    ``Layered Service Provider`` is a third-party add-on; its ``Description`` names it.
    """
    info = {"entry_count": 0, "lsps": []}
    entry_type = None
    description = None

    def close_block():
        if entry_type is not None and "layered service provider" in entry_type.lower():
            name = description or "an unnamed provider"
            if name not in info["lsps"]:
                info["lsps"].append(name)

    for raw in output.splitlines():
        line = raw.strip()
        if line.lower().startswith("winsock catalog provider entry"):
            close_block()
            info["entry_count"] += 1
            entry_type = None
            description = None
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip().lower()
        if key == "entry type":
            entry_type = value.strip()
        elif key == "description":
            description = value.strip()
    close_block()
    return info


def _parse_tcpip_parameters(output: str) -> dict:
    """Parse ``reg query`` output: ``    DefaultTTL    REG_DWORD    0x40``."""
    params: dict = {}
    for line in output.splitlines():
        m = re.match(r"^\s+(\S+)\s+REG_\w+\s+(.*?)\s*$", line)
        if m:
            params[m.group(1)] = m.group(2)
    return params
