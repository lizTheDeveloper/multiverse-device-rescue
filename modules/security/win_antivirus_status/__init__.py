import json
import subprocess
from datetime import datetime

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


class Module(ModuleBase):
    name = "win_antivirus_status"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.MODERATE
    priority = 60
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.win_antivirus_status.no_av_product",
        "security.win_antivirus_status.realtime_protection_disabled",
        "security.win_antivirus_status.stale_definitions",
        "security.win_antivirus_status.multiple_av_products",
        "security.win_antivirus_status.registered_products",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Query antivirus products from Security Center 2
        av_products = self._get_antivirus_products()
        if av_products is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows Security Center did not answer (it is missing on Windows "
                    "Server and can fail to respond), so installed antivirus programs "
                    "were not checked. That is not the same as having none."
                ),
            )
        defender_status = self._get_defender_status()
        for av in av_products:
            if "defender" in av["name"].lower() and defender_status:
                age = defender_status.get("AntivirusSignatureAge")
                if isinstance(age, (int, float)):
                    av["definition_age_days"] = int(age)

        # Check if any AV products are registered
        if not av_products:
            findings.append(
                Finding(
                    title="Your computer has no antivirus software installed",
                    description=(
                        "Windows does not see any antivirus program installed. This means "
                        "your computer is not actively checking for malware as you use "
                        "it.\n\n"
                        "What to do: Open Windows Security (search for it in the Start "
                        "menu) and check if it is turned on. If it is off, turn it on. "
                        "If you use a different antivirus, make sure it is installed and "
                        "running."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    code="security.win_antivirus_status.no_av_product",
                    data={"check": "no_av_product"},
                )
            )
        else:
            # Check for real-time protection in all AV products
            has_realtime_protection = any(
                av.get("real_time_enabled", False) for av in av_products
            )

            if not has_realtime_protection:
                findings.append(
                    Finding(
                        title="Your antivirus is installed but real-time protection is off",
                        description=(
                            "You have antivirus software, but its 'real-time protection' "
                            "feature is turned off. This means it is not checking files "
                            "as you open or download them, leaving you vulnerable to new "
                            "threats. Some malware switches this off, so turn it back on "
                            "even if you don't remember changing it.\n\n"
                            "What to do: Open your antivirus program and look for a setting "
                            "called 'Real-time protection' or 'Active protection.' Turn "
                            "it on. If you use Windows Security, go to Virus & threat "
                            "protection and ensure 'Real-time protection' is toggled on."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.win_antivirus_status.realtime_protection_disabled",
                        data={"check": "realtime_protection_disabled"},
                    )
                )

            # Check for stale definitions, but only for products that are scanning
            active = [av for av in av_products if av.get("real_time_enabled")]
            oldest_definition_age = None
            for av in active:
                if av.get("definition_age_days") is not None:
                    if oldest_definition_age is None:
                        oldest_definition_age = av["definition_age_days"]
                    else:
                        oldest_definition_age = max(
                            oldest_definition_age, av["definition_age_days"]
                        )
            flagged_out_of_date = [
                av["name"] for av in active if av.get("definitions_out_of_date")
            ]

            if (oldest_definition_age is not None and oldest_definition_age > 7) or (
                oldest_definition_age is None and flagged_out_of_date
            ):
                findings.append(
                    Finding(
                        title=(
                            f"Your antivirus definitions are {int(oldest_definition_age)} days old"
                            if oldest_definition_age is not None
                            else "Your antivirus definitions are out of date"
                        ),
                        description=(
                            "Your antivirus software has not updated its list of known "
                            "threats in over a week. This means it might not recognize "
                            "newer viruses or malware.\n\n"
                            "What to do: Open your antivirus program and look for an 'Update' "
                            "or 'Check for updates' button. Click it to download the latest "
                            "definitions. If it fails, check your internet connection "
                            "and try again."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_antivirus_status.stale_definitions",
                        data={
                            "check": "stale_definitions",
                            "age_days": oldest_definition_age,
                            "products": flagged_out_of_date,
                        },
                    )
                )

            # Check for multiple AV products (potential conflicts)
            # Windows Defender steps aside (passive / off) when another antivirus is
            # installed, so only several products scanning at once is a conflict.
            if len(active) > 1:
                findings.append(
                    Finding(
                        title=f"{len(active)} antivirus programs are scanning at once",
                        description=(
                            "Windows sees multiple antivirus programs actively scanning: "
                            + ", ".join(av["name"] for av in active) + ". "
                            "This can cause them to fight each other, slowing down your "
                            "computer and potentially creating gaps in protection. This "
                            "is usually the result of installing new software without "
                            "removing the old.\n\n"
                            "What to do: Open Windows Security or your antivirus settings. "
                            "Keep only one antivirus program active and uninstall the "
                            "others. If you are unsure which to keep, choose the one you "
                            "use most or the one pre-installed with your computer."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_antivirus_status.multiple_av_products",
                        data={"check": "multiple_av_products", "count": len(active)},
                    )
                )

            # Report all registered AV products
            product_list = ", ".join(av["name"] for av in av_products)

            def _describe(av):
                parts = [f"scanning: {'yes' if av['real_time_enabled'] else 'no'}"]
                if av.get("definition_age_days") is not None:
                    parts.append(f"definitions {av['definition_age_days']} days old")
                elif av.get("definitions_out_of_date") is True:
                    parts.append("definitions out of date")
                elif av.get("definitions_out_of_date") is False:
                    parts.append("definitions up to date")
                return f"{av['name']} ({', '.join(parts)})"

            findings.append(
                Finding(
                    title=f"Antivirus programs on your computer: {product_list}",
                    description=(
                        "The following antivirus products are registered in Windows Security Center: "
                        + ", ".join(_describe(av) for av in av_products)
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_antivirus_status.registered_products",
                    data={"check": "registered_products", "products": av_products},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "realtime_protection_disabled":
                title = "Enable real-time protection in Windows Defender"
                ps_command = "Set-MpPreference -DisableRealtimeMonitoring $false"
                description = (
                    "Runs PowerShell command to enable real-time protection in Windows Defender. "
                    "Note: You may need to manually enable real-time protection for non-Microsoft "
                    "antivirus products through their respective settings."
                )
            elif check == "stale_definitions":
                title = "Update antivirus definitions"
                ps_command = "Update-MpSignature"
                description = (
                    "Runs PowerShell command to update Windows Defender definitions. "
                    "Non-Microsoft antivirus products should update automatically or through "
                    "their own update mechanisms."
                )
            elif check == "no_av_product":
                title = "No action: install an antivirus product"
                description = (
                    "No registered antivirus product detected. Please install and enable a "
                    "reputable antivirus solution (Windows Defender is built-in and enabled by default)."
                )
                actions.append(
                    Action(
                        title=title,
                        description=description,
                        risk_level=RiskLevel.MODERATE,
                        success=False,
                        error="Manual installation of antivirus product required",
                    )
                )
                continue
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
                description=description,
                risk_level=RiskLevel.MODERATE,
                kind=ActionKind.MUTATION,
                executed=True,
                success=success,
                    error=error,
                )
            )

        return FixResult(module_name=self.name, actions=actions)

    def _get_antivirus_products(self) -> list[dict] | None:
        """Antivirus products registered in Security Center 2.

        Returns [] when Security Center answered with no products, and None when
        it could not be queried at all (missing on Windows Server, errors).
        """
        ps_command = (
            "$ErrorActionPreference = 'Stop'; "
            "ConvertTo-Json -Compress -InputObject @(Get-CimInstance -Namespace root/SecurityCenter2 "
            "-ClassName AntiVirusProduct | ForEach-Object { [pscustomobject]@{ "
            "displayName = [string]$_.displayName; productState = [int64]$_.productState } })"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_command],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0 or not result.stdout.strip():
                return None

            data = json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError):
            return None

        products = data if isinstance(data, list) else [data]
        av_list = []
        for product in products:
            if not isinstance(product, dict):
                continue
            state = product.get("productState", 0)
            state = state if isinstance(state, int) else 0
            scanner_on = self._is_realtime_protection_enabled(state)
            av_list.append(
                {
                    "name": product.get("displayName") or "Unknown",
                    "enabled": scanner_on,
                    "real_time_enabled": scanner_on,
                    "definitions_out_of_date": self._definitions_out_of_date(state),
                    "definition_age_days": None,
                }
            )
        return av_list

    def _get_defender_status(self) -> dict | None:
        """Windows Defender's signature age in days (AntivirusSignatureAge)."""
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-MpComputerStatus | Select-Object AntivirusSignatureAge | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )

            if result.returncode != 0 or not result.stdout.strip():
                return None

            data = json.loads(result.stdout)
            return data if isinstance(data, dict) else None
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            return None

    @staticmethod
    def _is_product_enabled(product_state: int) -> bool:
        """Same as the real-time state: whether the scanner is on."""
        return Module._is_realtime_protection_enabled(product_state)

    @staticmethod
    def _is_realtime_protection_enabled(product_state: int) -> bool:
        """Decode Security Center's productState: bits 12-15 are the scanner state.

        0 = off, 1 = on, 2 = snoozed, 3 = expired. For example 0x41000 (Avast,
        on) and 0x61100 (Defender, on) are on; 0x40000 and 0x60100 are off.
        """
        return ((product_state >> 12) & 0xF) == 1

    @staticmethod
    def _definitions_out_of_date(product_state: int) -> bool:
        """Bits 4-7 of productState: 0 = definitions up to date, 1 = out of date."""
        return ((product_state >> 4) & 0xF) == 1
