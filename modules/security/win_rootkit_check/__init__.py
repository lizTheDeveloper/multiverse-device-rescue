import csv
import io
import json
import re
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
    name = "win_rootkit_check"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 75
    depends_on = []
    estimated_duration = "30s"

    emits_codes = [
        "security.win_rootkit_check.unsigned_drivers",
        "security.win_rootkit_check.alternate_data_streams",
        "security.win_rootkit_check.secure_boot_disabled",
        "security.win_rootkit_check.boot_tampering",
        "security.win_rootkit_check.all_passed",
        "security.win_rootkit_check.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        not_checked: list[str] = []
        checked: list[str] = []

        # Drivers that Windows reports as not signed
        unsigned_drivers = self._check_unsigned_drivers()
        if unsigned_drivers is None:
            not_checked.append("whether device drivers are signed (driverquery gave no usable answer)")
        else:
            checked.append("device driver signatures")
        if unsigned_drivers:
            findings.append(
                Finding(
                    title=(
                        f"{len(unsigned_drivers)} device driver(s) report no security signature"
                    ),
                    description=(
                        f"Windows lists {len(unsigned_drivers)} device driver(s) as unsigned. "
                        "Signatures prove a driver is from a known maker. Unsigned drivers "
                        "are often old or niche hardware, but a malicious driver would "
                        "also look like this, so it is worth a closer look. This only "
                        "covers drivers tied to a device; it is not a full driver audit.\n\n"
                        "Found: " + ", ".join(unsigned_drivers[:3]) + ("..." if len(unsigned_drivers) > 3 else "") + "\n\n"
                        "What to do: Look up each name. If it belongs to hardware or "
                        "software you use, it's probably fine. If not, run a Microsoft "
                        "Defender Offline scan: Windows Security > Virus & threat "
                        "protection > Scan options."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_rootkit_check.unsigned_drivers",
                    data={"check": "unsigned_drivers", "drivers": unsigned_drivers},
                )
            )

        # Alternate Data Streams on programs in System32
        ads_found = self._check_alternate_data_streams()
        if ads_found is None:
            not_checked.append("hidden data streams on System32 programs (the PowerShell query failed)")
        else:
            checked.append("hidden data streams on System32 programs")
        if ads_found:
            findings.append(
                Finding(
                    title=f"Found {len(ads_found)} system file(s) with hidden data streams",
                    description=(
                        f"We found {len(ads_found)} program(s) in the Windows System32 folder with "
                        "'Alternate Data Streams.' These are hidden sections inside files "
                        "that can store extra data. They are sometimes used for legitimate "
                        "purposes but are also used to hide malware.\n\n"
                        "Found in: " + ", ".join(ads_found[:3]) + ("..." if len(ads_found) > 3 else "") + "\n\n"
                        "What to do: Look up each name. If it belongs to hardware or "
                        "software you use, it's probably fine. If not, run a Microsoft "
                        "Defender Offline scan: Windows Security > Virus & threat "
                        "protection > Scan options."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_rootkit_check.alternate_data_streams",
                    data={"check": "alternate_data_streams", "files": ads_found},
                )
            )

        # Secure Boot
        secure_boot_status = self._check_secure_boot()
        if secure_boot_status is None:
            not_checked.append(
                "Secure Boot (this PC does not report it, which is normal for older BIOS-mode PCs)"
            )
        else:
            checked.append("Secure Boot")
        if secure_boot_status == "disabled":
            findings.append(
                Finding(
                    title="Your computer's Secure Boot protection is turned off",
                    description=(
                        "Secure Boot is a security feature that prevents unauthorized "
                        "software from running before Windows starts. It is currently "
                        "off, which makes it easier for certain types of malware "
                        "to hide on your computer. It is commonly turned off on "
                        "purpose, for example to run another operating system alongside "
                        "Windows.\n\n"
                        "What to do: Go to Settings > System > Recovery > Advanced "
                        "startup > Restart now, then Troubleshoot > Advanced options > "
                        "UEFI Firmware Settings, and turn Secure Boot on."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_rootkit_check.secure_boot_disabled",
                    data={"check": "secure_boot_disabled"},
                )
            )

        # Boot configuration
        boot_issues = self._check_boot_configuration()
        if boot_issues is None:
            not_checked.append("startup settings (bcdedit needs administrator rights)")
        else:
            checked.append("startup settings")
        if boot_issues:
            findings.append(
                Finding(
                    title=(
                        f"Found {len(boot_issues)} unusual entry(ies) in your startup settings"
                    ),
                    description=(
                        f"We found {len(boot_issues)} unusual entry(ies) in your computer's "
                        "startup configuration. These settings control what loads when "
                        "your computer turns on. They are sometimes switched on by "
                        "developers, but can also mean someone or something has "
                        "modified your system.\n\n"
                        "Found: " + ", ".join(boot_issues[:2]) + ("..." if len(boot_issues) > 2 else "") + "\n\n"
                        "What to do: Run a Microsoft Defender Offline scan: Windows "
                        "Security > Virus & threat protection > Scan options. If an "
                        "entry still looks wrong afterwards, ask a technical helper to "
                        "review it."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_rootkit_check.boot_tampering",
                    data={"check": "boot_tampering", "issues": boot_issues},
                )
            )

        if not checked:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "None of the rootkit warning-sign checks could run (they need "
                    "administrator rights or an English-language Windows). Nothing "
                    "was checked, which is not the same as a clean result."
                ),
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Some rootkit warning signs couldn't be checked",
                    description=(
                        "These were not checked, so they are not cleared: "
                        + "; ".join(not_checked) + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_rootkit_check.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        # If no warning signs were found, say what was and wasn't looked at
        if not any(f.severity != Severity.INFO for f in findings):
            findings.append(
                Finding(
                    title="No rootkit warning signs in the checks that ran",
                    description=(
                        "Looked at: " + ", ".join(checked) + ". Nothing unusual "
                        "turned up. This is not proof the computer is free of rootkits: "
                        "rootkits are built to hide from programs running inside "
                        "Windows. If you still suspect something, a Microsoft "
                        "Defender Offline scan looks from outside Windows."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_rootkit_check.all_passed",
                    data={"check": "all_passed", "checked": checked},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "secure_boot_disabled":
                actions.append(
                    Action(
                        title="Enable Secure Boot",
                        description=(
                            "Secure Boot is disabled. Enable it in UEFI/BIOS settings "
                            "(Settings > System > Recovery > Advanced Startup > Restart now > Troubleshoot > "
                            "Advanced options > UEFI Firmware Settings)."
                        ),
                        risk_level=RiskLevel.MODERATE,
                        success=False,
                        error="Manual action required in UEFI/BIOS",
                    )
                )
            elif check == "unsigned_drivers":
                drivers = finding.data.get("drivers", [])
                actions.append(
                    Action(
                        title=f"Review unsigned drivers: {', '.join(drivers[:2])}",
                        description=(
                            "Unsigned drivers may indicate rootkit infection. "
                            "Review with your IT security team or run offline malware scan "
                            "using Windows Defender Offline or Microsoft Safety Scanner."
                        ),
                        risk_level=RiskLevel.MODERATE,
                        success=False,
                        error="Manual investigation required",
                    )
                )
            elif check == "alternate_data_streams":
                files = finding.data.get("files", [])
                actions.append(
                    Action(
                        title=f"Review ADS on files: {', '.join(files[:2])}",
                        description=(
                            "Alternate Data Streams may hide malicious code. "
                            "Remove with: Remove-Item 'filepath' -Stream 'streamname' "
                            "(requires admin and careful verification)."
                        ),
                        risk_level=RiskLevel.MODERATE,
                        success=False,
                        error="Manual action required",
                    )
                )
            elif check == "boot_tampering":
                actions.append(
                    Action(
                        title="Review boot configuration",
                        description=(
                            "Boot configuration may have been modified. "
                            "Run 'bcdedit /enum' to review all entries and compare with "
                            "baseline or trusted system."
                        ),
                        risk_level=RiskLevel.MODERATE,
                        success=False,
                        error="Manual review required",
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run(self, cmd: list[str], timeout: int = 60):
        try:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None

    def _check_unsigned_drivers(self) -> list[str] | None:
        """Device drivers Windows reports as unsigned, or None if it couldn't be read.

        `driverquery /si /fo csv` prints "DeviceName","InfName","IsSigned",
        "Manufacturer" with IsSigned TRUE / FALSE (blank when unknown).
        """
        result = self._run(["driverquery", "/si", "/fo", "csv"])
        if result is None or result.returncode != 0 or not result.stdout.strip():
            return None
        lines = [ln for ln in result.stdout.splitlines() if ln.strip()]
        # Skip any banner line before the CSV header.
        start = next((i for i, ln in enumerate(lines) if "issigned" in ln.lower()), None)
        if start is None:
            return None
        unsigned = []
        for row in csv.DictReader(io.StringIO("\n".join(lines[start:]))):
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            if row.get("issigned", "").upper() == "FALSE":
                name = row.get("devicename") or row.get("infname") or "unknown device"
                inf = row.get("infname")
                label = f"{name} ({inf})" if inf and inf != name else name
                if label not in unsigned:
                    unsigned.append(label)
        return unsigned

    def _check_alternate_data_streams(self) -> list[str] | None:
        """Programs in System32 with extra data streams, or None if the query failed."""
        result = self._run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                (
                    "$files = @(Get-Item -Path 'C:\\Windows\\System32\\*.exe' -Stream * -ErrorAction SilentlyContinue | "
                    "Where-Object { $_.Stream -ne ':$DATA' -and $_.Stream -ne 'Zone.Identifier' } | "
                    "ForEach-Object { [System.IO.Path]::GetFileName($_.FileName) } | "
                    "Sort-Object -Unique); "
                    "ConvertTo-Json -InputObject $files -Compress"
                ),
            ],
            timeout=120,
        )
        if result is None or result.returncode != 0 or not result.stdout.strip():
            return None
        try:
            files = json.loads(result.stdout)
        except json.JSONDecodeError:
            return None
        if isinstance(files, str):
            files = [files]
        return files if isinstance(files, list) else None

    def _check_secure_boot(self) -> str | None:
        """'enabled' / 'disabled', or None when the PC doesn't report it.

        Reads HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State
        UEFISecureBootEnabled (REG_DWORD 0x0 / 0x1). The key is absent on
        BIOS-mode PCs.
        """
        result = self._run(
            [
                "reg", "query",
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                "/v", "UEFISecureBootEnabled",
            ],
            timeout=20,
        )
        if result is None or result.returncode != 0:
            return None
        m = re.search(r"UEFISecureBootEnabled\s+REG_DWORD\s+0x([0-9a-fA-F]+)", result.stdout)
        if not m:
            return None
        return "enabled" if int(m.group(1), 16) else "disabled"

    def _check_boot_configuration(self) -> list[str] | None:
        """Risky boot flags that are switched on, or None if bcdedit couldn't be read.

        `bcdedit /enum` lists "key<spaces>value" lines; flags only appear when
        set (e.g. "testsigning             Yes").
        """
        result = self._run(["bcdedit", "/enum"], timeout=30)
        if result is None or result.returncode != 0 or not result.stdout.strip():
            return None
        issues: list[str] = []
        for line in result.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            key, value = parts[0].lower(), parts[1].strip()
            on = value.lower() in ("yes", "on", "true")
            if key == "testsigning" and on:
                msg = "Test-signing mode is on (Windows accepts unsigned drivers)"
            elif key == "nointegritychecks" and on:
                msg = "Driver integrity checks are turned off"
            elif key == "debug" and on:
                msg = "Kernel debugging is turned on"
            elif key == "loadoptions" and "disable_integrity_checks" in value.lower():
                msg = "Startup load options turn off integrity checks"
            else:
                continue
            if msg not in issues:
                issues.append(msg)
        return issues
