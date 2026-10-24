import json
import subprocess

from rescue.models import (
    Action,
    ActionKind,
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


def _names(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


class Module(ModuleBase):
    name = "win_defender"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.MODERATE
    priority = 65
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.win_defender.antivirus_enabled",
        "security.win_defender.realtime_protection",
        "security.win_defender.signature_age",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        status = _parse_defender_status(self._run_get_status())

        if status is None:
            # Defender couldn't be read: service stopped, removed, blocked, or
            # another antivirus owns protection. Say so rather than stay silent.
            others = self._active_third_party_av()
            if others:
                # A name in Security Center isn't proof: malware can register
                # a fake antivirus there. Say what was seen and ask.
                findings.append(
                    Finding(
                        title="Couldn't read Windows Defender; another antivirus says it's active",
                        description=(
                            "Windows Defender didn't answer when asked for its status. "
                            + _names(others)
                            + " reports itself to Windows as the active antivirus, which "
                            "would explain that. Some malware registers a fake antivirus "
                            "to switch Defender off, so make sure "
                            + ("it is one" if len(others) == 1 else "these are ones")
                            + " you installed yourself.\n\n"
                            "What to do: Open Windows Security from the Start menu and look "
                            "at 'Virus & threat protection'. If you don't recognize the "
                            "product named there, run a Microsoft Defender Offline scan."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_defender.antivirus_enabled",
                        data={"check": "defender_off_other_av", "active_av": others},
                    )
                )
                return CheckResult(module_name=self.name, findings=findings)
            findings.append(
                Finding(
                    title="Couldn't read the state of Windows Defender",
                    description=(
                        "Windows Defender didn't answer when asked for its status, and "
                        "no other active antivirus was reported either. That can happen "
                        "when the Defender service is stopped or blocked, which some "
                        "malware does on purpose, but also on some work-managed or "
                        "older systems. It was not checked, so it isn't cleared.\n\n"
                        "What to do: Open Windows Security from the Start menu and look "
                        "at 'Virus & threat protection'. If it shows a red warning or "
                        "won't open, treat it as a sign to run a Microsoft Defender "
                        "Offline scan."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_defender.antivirus_enabled",
                    data={"check": "defender_unreadable"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        av_off = status.get("AntivirusEnabled") is False
        rtp_off = status.get("RealTimeProtectionEnabled") is False
        running_mode = str(status.get("AMRunningMode") or "")
        passive = "passive" in running_mode.lower()

        others: list[str] | None = None
        if (av_off or rtp_off) and not passive:
            others = self._active_third_party_av()

        if (av_off or rtp_off) and passive:
            findings.append(
                Finding(
                    title="Windows Defender is not your active antivirus",
                    description=(
                        "Windows Defender reports that it is in passive mode, which means "
                        "another antivirus is doing the scanning. That is normal when you "
                        "use another antivirus, and Windows switches Defender back on if "
                        "the other one is removed. This check does not look at how well "
                        "the other antivirus is working."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_defender.antivirus_enabled",
                    data={"check": "defender_passive", "active_av": []},
                )
            )
        elif (av_off or rtp_off) and others:
            # A name in Security Center isn't proof: malware can register a
            # fake antivirus there to keep Defender off.
            findings.append(
                Finding(
                    title="Windows Defender is off; another antivirus says it's active",
                    description=(
                        "Windows Defender is not scanning. "
                        + _names(others)
                        + " reports itself to Windows as the active antivirus, which is "
                        "normal if you chose to use it. Some malware registers a fake "
                        "antivirus to keep Defender off, so make sure "
                        + ("it is one" if len(others) == 1 else "these are ones")
                        + " you installed yourself.\n\n"
                        "What to do: Open Windows Security, go to 'Virus & threat "
                        "protection' and check the product named there. If you don't "
                        "recognize it, turn Defender's real-time protection back on and "
                        "run a Microsoft Defender Offline scan."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_defender.antivirus_enabled",
                    data={"check": "defender_off_other_av", "active_av": others},
                )
            )
        elif av_off:
            findings.append(
                Finding(
                    title="Your computer's built-in antivirus is turned off",
                    description=(
                        "Windows Defender, your computer's built-in antivirus, is currently "
                        "disabled, and no other antivirus was reported as active. This "
                        "means your computer may not be actively checking for malicious "
                        "software. If you use a different security product, it may "
                        "simply not have registered with Windows.\n\n"
                        "What to do: Open Windows Security by searching for it in the "
                        "Start menu, go to 'Virus & threat protection,' and ensure 'Real-time "
                        "protection' is turned on."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    code="security.win_defender.antivirus_enabled",
                    data={"check": "antivirus_enabled"},
                )
            )
        elif rtp_off:
            findings.append(
                Finding(
                    title="Your computer is not checking files as you use them",
                    description=(
                        "Real-time protection in Windows Defender is off. This feature "
                        "scans files the moment you open or save them to catch threats "
                        "immediately. Without it, your computer may not detect new malware "
                        "until you run a full scan manually. Windows turns it back on by "
                        "itself after a while if you paused it.\n\n"
                        "What to do: Open Windows Security, go to 'Virus & threat protection,' "
                        "and turn on 'Real-time protection'."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    code="security.win_defender.realtime_protection",
                    data={"check": "realtime_protection"},
                )
            )

        antivirus_age = status.get("AntivirusSignatureAge")
        if (
            isinstance(antivirus_age, (int, float))
            and antivirus_age > 7
            and not passive
            and not others
        ):
            findings.append(
                Finding(
                    title=f"Your antivirus definitions are {int(antivirus_age)} days old",
                    description=(
                        f"Windows Defender's list of known threats is {int(antivirus_age)} "
                        "days old. These definitions update automatically to recognize "
                        "new malware. If they are outdated, your computer might miss "
                        "recent threats.\n\n"
                        "What to do: Open Windows Security, go to 'Virus & threat protection,' "
                        "and click 'Check for updates' under 'Virus & threat protection "
                        "updates'."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_defender.signature_age",
                    data={"check": "signature_age"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "realtime_protection":
                title = "Enable real-time protection"
                ps_command = "Set-MpPreference -DisableRealtimeMonitoring $false"
            elif check == "antivirus_enabled":
                title = "Re-enable Windows Defender"
                ps_command = "Set-MpPreference -DisableRealtimeMonitoring $false"
            elif check == "signature_age":
                title = "Update virus definitions"
                ps_command = "Update-MpSignature"
            else:
                continue
            try:
                result = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps_command],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    stdin=subprocess.DEVNULL,
                )
                success = result.returncode == 0
                error = None if success else (
                    result.stderr.strip()
                    or "PowerShell command failed (may require Administrator privileges)"
                )
            except (OSError, subprocess.SubprocessError) as e:
                success = False
                error = str(e)
            actions.append(
                Action(
                title=title,
                description=f"Ran `{ps_command}`.",
                risk_level=RiskLevel.MODERATE,
                kind=ActionKind.MUTATION,
                executed=True,
                success=success,
                    error=error,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    def _run_get_status(self) -> str:
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-MpComputerStatus | ConvertTo-Json",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            return result.stdout if result.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _active_third_party_av(self) -> list[str] | None:
        """Names of non-Microsoft antivirus products whose scanner is on, per Security Center.

        productState bits 12-15 hold the scanner state (1 = on, 2 = snoozed,
        3 = expired). Returns [] if none, None if Security Center couldn't be
        read (for example on Windows Server).
        """
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct "
                    "-ErrorAction Stop | ForEach-Object { [pscustomobject]@{ "
                    "name = [string]$_.displayName; "
                    "scanner = (([int]$_.productState -shr 12) -band 0xF) } } | "
                    "ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        if not result.stdout.strip():
            return []
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return None
        names = []
        for item in data:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            if (
                item.get("scanner") == 1
                and name
                and "defender" not in name.lower()
            ):
                names.append(name)
        return names


def _parse_defender_status(output: str) -> dict | None:
    if not output or not output.strip():
        return None
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None
