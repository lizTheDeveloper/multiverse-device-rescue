import re
import subprocess
from datetime import datetime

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


# macOS major versions in release order. Apple jumped from 15 to 26, so "how many
# versions behind" has to count releases, not subtract numbers. Update when a new
# major release ships.
_MACOS_MAJORS = [10, 11, 12, 13, 14, 15, 26, 27]


def _versions_behind(major: int) -> int:
    """Releases between this major version and the newest one this tool knows."""
    if major in _MACOS_MAJORS:
        return len(_MACOS_MAJORS) - 1 - _MACOS_MAJORS.index(major)
    if major > _MACOS_MAJORS[-1]:
        return 0  # newer than this tool knows about
    return len(_MACOS_MAJORS) - 1  # older than anything listed


class Module(ModuleBase):
    name = "system_age_check"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get hardware info
        hardware_info = self._run_system_profiler_hardware()
        if not hardware_info:
            findings.append(
                Finding(
                    title="We couldn't check your Mac's age",
                    description=(
                        "We tried to look up your Mac's model and year, but the system "
                        "tool didn't return any information. "
                        "This means we can't tell if your Mac is too old to get security updates. "
                        "This is not the same as everything being fine; it just means "
                        "we couldn't verify it.\n\n"
                        "What to do: Nothing urgent. You can see your Mac's model and year "
                        "in the Apple menu > About This Mac."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.system_age_check.couldnt_check",
                    data={"error": "No hardware info available"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Parse hardware info
        model = _extract_model(hardware_info)
        model_year = _extract_model_year(hardware_info)
        system_serial = _extract_serial(hardware_info)

        # Get macOS version and build
        try:
            version_str, build = self._run_sw_vers()
        except (subprocess.CalledProcessError, OSError, subprocess.SubprocessError):
            version_str = None
            build = None

        # Get original install date
        try:
            install_date = self._run_install_date()
        except (subprocess.CalledProcessError, OSError):
            install_date = None

        # Calculate hardware age
        hardware_age_years = None
        if model_year:
            try:
                year = int(model_year)
                current_year = datetime.now().year
                hardware_age_years = current_year - year
            except (ValueError, TypeError):
                hardware_age_years = None

        # Determine vintage/obsolete status
        is_obsolete = hardware_age_years is not None and hardware_age_years > 10
        is_vintage = hardware_age_years is not None and hardware_age_years > 7

        # Parse macOS version
        major_version = _parse_version(version_str) if version_str else 0
        current_major = _MACOS_MAJORS[-1]

        # Check macOS version lag (only when the version could be read)
        version_lag = _versions_behind(major_version) if major_version else 0
        if not major_version:
            findings.append(
                Finding(
                    title="We couldn't read which macOS version you have",
                    description=(
                        "The system tool that reports your macOS version didn't answer, so "
                        "this check didn't compare it with the newest release. That is not "
                        "the same as being up to date.\n\n"
                        "What to do: Open the Apple menu > About This Mac to see your version."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.system_age_check.couldnt_check",
                    data={"error": "macOS version not readable"},
                )
            )

        # Create findings
        if is_obsolete:
            findings.append(
                Finding(
                    title=f"Your {model} is too old for security updates",
                    description=(
                        f"Your {model} from {model_year} is over 10 years old. Apple classifies "
                        "this as 'obsolete,' "
                        "which means it no longer receives security updates. This makes "
                        "your Mac more vulnerable to "
                        "malware and data theft, especially if you use it for banking "
                        "or email.\n\n"
                        "What to do: If you must keep using it, avoid entering passwords "
                        "or financial information on this "
                        "device. Consider replacing it with a newer Mac that still receives "
                        "updates."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    data={
                        "model": model,
                        "year": model_year,
                        "age_years": hardware_age_years,
                        "status": "obsolete",
                        "serial": system_serial,
                        "version": version_str,
                        "build": build,
                    },
                )
            )
        elif is_vintage:
            findings.append(
                Finding(
                    title=f"Your {model} is approaching end of support",
                    description=(
                        f"Your {model} from {model_year} is 7-10 years old. Apple classifies "
                        "this as 'vintage,' "
                        "meaning it may stop receiving security updates soon. While it "
                        "is still supported today, "
                        "you should plan for an upgrade soon to stay safe.\n\n"
                        "What to do: Check Apple's support page for your specific model "
                        "to see if it can run the latest "
                        "macOS. If it can, upgrade via System Settings > General > Software "
                        "Update."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "model": model,
                        "year": model_year,
                        "age_years": hardware_age_years,
                        "status": "vintage",
                        "serial": system_serial,
                        "version": version_str,
                        "build": build,
                    },
                )
            )
        elif hardware_age_years is not None:
            findings.append(
                Finding(
                    title=f"{model} is within supported age range",
                    description=(
                        f"This {model} ({model_year}) is within Apple's supported product lifecycle. "
                        "Full security updates and support are typically available."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "model": model,
                        "year": model_year,
                        "age_years": hardware_age_years,
                        "status": "current",
                        "serial": system_serial,
                        "version": version_str,
                        "build": build,
                    },
                )
            )
        elif re.search(r"Chip:\s*Apple", hardware_info):
            # macOS no longer prints a model year. Apple silicon Macs first shipped in
            # late 2020, so none is old enough to be on Apple's vintage/obsolete lists.
            findings.append(
                Finding(
                    title=f"{model} has an Apple chip, so it isn't an old model",
                    description=(
                        f"This {model} has an Apple silicon chip. Those Macs first shipped "
                        "in late 2020, so it is too new to be on Apple's vintage or obsolete "
                        "lists. This check couldn't read the exact year, and doesn't tell you "
                        "whether your macOS is up to date."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "model": model,
                        "year": None,
                        "status": "current",
                        "serial": system_serial,
                        "version": version_str,
                        "build": build,
                    },
                )
            )
        else:
            findings.append(
                Finding(
                    title="We couldn't tell how old your Mac is",
                    description=(
                        f"The system tool didn't say what year this {model} was made, so this "
                        "check couldn't tell if it is too old to get security updates. That "
                        "is not the same as it being fine.\n\n"
                        "What to do: Apple menu > About This Mac shows the model and year; "
                        "support.apple.com/vintage lists the models Apple no longer supports."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.system_age_check.couldnt_check",
                    data={"error": "model year not available", "model": model},
                )
            )

        # Check macOS version lag
        if version_lag > 2:
            findings.append(
                Finding(
                    title=f"Your macOS is {version_lag} versions behind",
                    description=(
                        f"You are running macOS {major_version}, but the newest version "
                        f"is {current_major}. "
                        "Being this far behind means you are missing important security "
                        "fixes that protect your data. "
                        "Older versions can be easier for attackers to exploit.\n\n"
                        "What to do: Open System Settings > General > Software Update "
                        "to see if you can upgrade. "
                        "If your Mac is too old to support the latest version, see the "
                        "finding above about your hardware age."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "current_version": major_version,
                        "latest_version": current_major,
                        "lag": version_lag,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        # Track which findings we've already handled
        handled_statuses = set()

        for finding in findings.findings:
            status = finding.data.get("status")
            lag = finding.data.get("lag")

            if status == "obsolete" and status not in handled_statuses:
                handled_statuses.add(status)
                model = finding.data.get("model", "Mac")
                year = finding.data.get("year", "Unknown")
                actions.append(
                    Action(
                        title=f"{model} ({year}) is obsolete",
                        description=(
                            f"This {model} from {year} is over 10 years old and classified as obsolete. "
                            "Apple no longer provides security updates. Evaluate repair costs against "
                            "replacement costs. If keeping the device, ensure it is not connected to "
                            "sensitive networks and do not use for financial transactions or sensitive data."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif status == "vintage" and status not in handled_statuses:
                handled_statuses.add(status)
                model = finding.data.get("model", "Mac")
                year = finding.data.get("year", "Unknown")
                actions.append(
                    Action(
                        title=f"{model} ({year}) is vintage",
                        description=(
                            f"This {model} from {year} is 7-10 years old and classified as vintage. "
                            "Verify the product support status with Apple for your region at "
                            "support.apple.com/vintage. Security updates may be limited. Consider "
                            "upgrading to a newer model if replacement is feasible."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif status == "current" and status not in handled_statuses:
                handled_statuses.add(status)
                model = finding.data.get("model", "Mac")
                year = finding.data.get("year", "Unknown")
                actions.append(
                    Action(
                        title=f"{model} ({year}) is within supported lifecycle",
                        description=(
                            f"This {model} from {year} is within Apple's standard support lifecycle. "
                            "Continue to keep macOS and all software updated with the latest security patches."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif lag is not None and lag not in handled_statuses:
                handled_statuses.add(lag)
                current_v = finding.data.get("current_version")
                latest_v = finding.data.get("latest_version")
                actions.append(
                    Action(
                        title=f"Upgrade macOS to latest version",
                        description=(
                            f"Your macOS {current_v} is {lag} major versions behind macOS {latest_v}. "
                            "Check if your hardware is compatible with newer macOS versions at "
                            "support.apple.com/macos. If supported, back up your data and upgrade "
                            "through System Settings > General > Software Update."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_system_profiler_hardware(self) -> str:
        """Run system_profiler SPHardwareDataType and return output."""
        try:
            result = subprocess.run(
                ["system_profiler", "SPHardwareDataType"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=30,
            )
            return result.stdout
        except Exception:
            return ""

    def _run_sw_vers(self) -> tuple[str, str]:
        """Run sw_vers to get version and build."""
        result = subprocess.run(
            ["sw_vers", "-productVersion"],
            capture_output=True,
            text=True,
            check=True,
            stdin=subprocess.DEVNULL,
            timeout=15,
        )
        version = result.stdout.strip()

        result = subprocess.run(
            ["sw_vers", "-buildVersion"],
            capture_output=True,
            text=True,
            check=True,
            stdin=subprocess.DEVNULL,
            timeout=15,
        )
        build = result.stdout.strip()

        return version, build

    def _run_install_date(self) -> str:
        """Try to get original install date via stat command."""
        try:
            result = subprocess.run(
                ["stat", "-f", "%SB", "/var/db/.AppleSetupDone"],
                capture_output=True,
                text=True,
                check=True,
            )
            return result.stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return None


def _extract_model(hardware_info: str) -> str:
    """Extract Mac model from system_profiler output."""
    match = re.search(r"Model Name:\s*(.+?)(?:\n|$)", hardware_info)
    if match:
        return match.group(1).strip()
    return "Unknown Mac"


def _extract_model_year(hardware_info: str) -> str:
    """Extract model year from system_profiler output."""
    match = re.search(r"Model Year:\s*(.+?)(?:\n|$)", hardware_info)
    if match:
        year_str = match.group(1).strip()
        # Extract just the year (e.g., "2017" from "2017")
        year_match = re.search(r"(\d{4})", year_str)
        if year_match:
            return year_match.group(1)
    return None


def _extract_serial(hardware_info: str) -> str:
    """Extract serial number from system_profiler output."""
    match = re.search(r"Serial Number \(system\):\s*(.+?)(?:\n|$)", hardware_info)
    if match:
        return match.group(1).strip()
    return None


def _parse_version(version_str: str) -> int:
    """Extract major version from version string."""
    parts = version_str.strip().split(".")
    if len(parts) >= 1:
        try:
            return int(parts[0])
        except ValueError:
            return 0
    return 0
