import subprocess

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
    name = "win_rdp_check"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.win_rdp_check.rdp_enabled_no_nla",
        "security.win_rdp_check.rdp_enabled_with_nla",
        "security.win_rdp_check.rdp_disabled",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check if RDP is enabled
        rdp_enabled = self._is_rdp_enabled()
        if rdp_enabled is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows would not say whether Remote Desktop is on, so it was "
                    "not checked. That is not the same as it being off."
                ),
            )
        rdp_port = self._get_rdp_port()
        nla_enabled = self._is_nla_enabled()

        if rdp_enabled:
            # RDP is enabled - check NLA status
            if nla_enabled is None:
                findings.append(
                    Finding(
                        title="Remote Desktop is turned on",
                        description=(
                            "Your computer is set up to allow Remote Desktop connections, "
                            "which lets someone control it from another device. This check "
                            "could not read whether a login check is required first, so "
                            "that part was not checked.\n\n"
                            "What to do: If you don't use Remote Desktop, open Settings "
                            "> System > Remote Desktop and turn it off."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_rdp_check.rdp_enabled_with_nla",
                        data={"rdp_enabled": True, "nla_enabled": None, "rdp_port": rdp_port},
                    )
                )
            elif not nla_enabled:
                # RDP enabled without NLA is a critical security risk (brute force vulnerable)
                findings.append(
                    Finding(
                        title="Remote Desktop is open and easy to attack",
                        description=(
                            "Your computer allows Remote Desktop connections, but it is "
                            "not requiring a login check before connecting. This makes "
                            "it much easier for strangers on the internet to try to guess "
                            "your password and break in. This is a serious risk if your "
                            "computer is connected to the internet.\n\n"
                            "What to do: Open Settings > System > Remote Desktop. If you "
                            "don't use it, turn it off. If you do, expand it and turn on "
                            "'Require devices to use Network Level Authentication to "
                            "connect'."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.win_rdp_check.rdp_enabled_no_nla",
                        data={
                            "rdp_enabled": True,
                            "nla_enabled": False,
                            "rdp_port": rdp_port,
                        },
                    )
                )
            else:
                # RDP is enabled with NLA - still warn since it's usually unnecessary on home PCs
                findings.append(
                    Finding(
                        title="Remote Desktop is turned on",
                        description=(
                            "Your computer is set up to allow Remote Desktop connections. "
                            "This lets someone control your computer from another device. "
                            "While it is currently protected by a login check, most people "
                            "don't need this feature on a personal computer. Leaving it "
                            "on can sometimes be a target for unwanted attention, though "
                            "it is less risky than if it were unprotected.\n\n"
                            "What to do: If you don't use Remote Desktop, open Settings "
                            "> System > Remote Desktop and turn it off. If you do use "
                            "it, you can leave it on, but keep your password strong."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_rdp_check.rdp_enabled_with_nla",
                        data={
                            "rdp_enabled": True,
                            "nla_enabled": True,
                            "rdp_port": rdp_port,
                        },
                    )
                )
        else:
            # RDP is disabled - this is secure
            findings.append(
                Finding(
                    title="Remote desktop access is turned off",
                    description=(
                        "Remote Desktop Protocol (RDP) is disabled. "
                        "This is the secure default configuration."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_rdp_check.rdp_disabled",
                    data={
                        "rdp_enabled": False,
                        "nla_enabled": nla_enabled,
                        "rdp_port": rdp_port,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            rdp_enabled = finding.data.get("rdp_enabled", False)
            nla_enabled = finding.data.get("nla_enabled", False)

            if rdp_enabled and nla_enabled is False:
                # Suggest enabling NLA
                actions.append(
                    Action(
                        title="Enable Network Level Authentication (NLA) for RDP",
                        description=(
                            "To secure RDP, Network Level Authentication should be enabled. "
                            "This requires authentication before a full RDP session is established. "
                            "Run: reg add "
                            '"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" '
                            '/v UserAuthentication /t REG_DWORD /d 1 /f'
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif rdp_enabled:
                # Suggest disabling RDP
                actions.append(
                    Action(
                        title="Disable Remote Desktop Protocol (RDP)",
                        description=(
                            "If RDP is not needed, it should be disabled to reduce the attack surface. "
                            "Run: reg add "
                            '"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" '
                            '/v fDenyTSConnections /t REG_DWORD /d 1 /f'
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            else:
                # RDP is already disabled - no action needed
                actions.append(
                    Action(
                        title="RDP is already disabled",
                        description="No action required; RDP is already in the secure state.",
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    @staticmethod
    def _reg_dword(key: str, name: str) -> int | None:
        """A REG_DWORD from ``reg query``, or None if it could not be read.

        ``reg query`` prints ``    fDenyTSConnections    REG_DWORD    0x0``.
        """
        try:
            result = subprocess.run(
                ["reg", "query", key, "/v", name],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        for line in result.stdout.splitlines():
            if name in line and "REG_DWORD" in line:
                try:
                    return int(line.split()[-1], 16)
                except (ValueError, IndexError):
                    return None
        return None

    def _is_rdp_enabled(self) -> bool | None:
        """True if RDP is on (fDenyTSConnections = 0), False if off (1), None if unreadable."""
        value = self._reg_dword(
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server", "fDenyTSConnections"
        )
        return None if value is None else value == 0

    def _is_nla_enabled(self) -> bool | None:
        """True if NLA is required (UserAuthentication = 1), None if unreadable."""
        value = self._reg_dword(
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
            "UserAuthentication",
        )
        return None if value is None else value == 1

    def _get_rdp_port(self) -> int | None:
        """The configured RDP port (3389 by default); None if it could not be read."""
        return self._reg_dword(
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
            "PortNumber",
        )
