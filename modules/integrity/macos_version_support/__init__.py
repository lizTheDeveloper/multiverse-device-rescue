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


# macOS version support mapping. Apple publishes no official list; in practice
# it fixes security problems in the newest macOS and the two before it, and may
# send a last update to the one before those when a new version ships. As of
# macOS 27 (October 2026) that means 27, 26 and 15 are supported, 14 may still
# get an occasional fix ("limited"), and 13 and older do not.
LATEST_KNOWN_MAJOR = 27
MACOS_SUPPORT_STATUS = {
    "27": {"name": "macOS 27", "status": "current", "security_updates": True},
    "26": {"name": "Tahoe", "status": "supported", "security_updates": True},
    "15": {"name": "Sequoia", "status": "supported", "security_updates": True},
    "14": {"name": "Sonoma", "status": "limited", "security_updates": True},
    "13": {"name": "Ventura", "status": "unsupported", "security_updates": False},
    "12": {"name": "Monterey", "status": "unsupported", "security_updates": False},
    "11": {"name": "Big Sur", "status": "unsupported", "security_updates": False},
}


class Module(ModuleBase):
    name = "macos_version_support"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "3s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get macOS version and build
        version_info = self._get_version_info()
        if not version_info:
            findings.append(
                Finding(
                    title="We couldn't check your macOS version",
                    description=(
                        "The checkup couldn't read your Mac's operating system version, "
                        "so we can't confirm it's still supported. That isn't the same as "
                        "everything being fine.\n\n"
                        "What to do: See your version in the Apple menu > About This Mac, "
                        "and check System Settings > General > Software Update."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "version_unavailable"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        macos_version = version_info.get("version", "")
        macos_build = version_info.get("build", "")
        major_version = macos_version.split(".")[0] if macos_version else ""

        # Get hardware info
        hardware_info = self._get_hardware_info()
        mac_model = hardware_info.get("model", "Unknown")
        model_name = hardware_info.get("model_name", "Unknown")
        architecture = hardware_info.get("architecture", "Unknown")

        # Add INFO finding with system information
        findings.append(
            Finding(
                title="macOS Version Information",
                description=(
                    f"macOS {macos_version} ({macos_build}), "
                    f"Model: {model_name} ({mac_model}), "
                    f"Architecture: {architecture}"
                ),
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "version_info",
                    "version": macos_version,
                    "build": macos_build,
                    "model": mac_model,
                    "model_name": model_name,
                    "architecture": architecture,
                },
            )
        )

        # Check support status
        support_info = MACOS_SUPPORT_STATUS.get(major_version)

        if support_info is None:
            # Newer or older version not in the map
            try:
                major_number = int(major_version)
            except ValueError:
                major_number = 0
            if major_number > LATEST_KNOWN_MAJOR:
                # Newer than anything this table knows about
                support_info = {"name": f"macOS {major_version}", "status": "current", "security_updates": True}
            else:
                # Older than Big Sur
                support_info = {"name": f"macOS {major_version}", "status": "unsupported", "security_updates": False}

        # Check for unsupported versions (macOS 11 or older)
        if not support_info.get("security_updates", False):
            findings.append(
                Finding(
                    title=(
                        f"Your Mac ({support_info.get('name', f'macOS {major_version}')}) "
                        "no longer gets security fixes"
                    ),
                    description=(
                        f"Your Mac is running {support_info.get('name', f'macOS {major_version}')}. "
                        "Apple no longer provides security updates for this version. "
                        "This means new vulnerabilities won't be patched, which can make "
                        "your Mac easier for bad actors to exploit.\n\n"
                        "What to do: Open System Preferences > Software Update (System "
                        "Settings > General > Software Update on newer Macs) and install "
                        "the newest version offered. If none is offered, this Mac is too "
                        "old for newer versions: avoid banking and other sensitive "
                        "accounts on it, and plan to replace it."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    data={
                        "check": "unsupported_version",
                        "version": major_version,
                        "name": support_info.get("name"),
                    },
                )
            )

        # Older version that may still get an occasional security fix
        elif support_info.get("status") == "limited":
            name = support_info.get("name", f"macOS {major_version}")
            findings.append(
                Finding(
                    title=f"Your Mac ({name}) gets few security updates now",
                    description=(
                        f"Your Mac is running macOS {major_version} ({name}). Apple "
                        "usually fixes security problems only in the newest three "
                        "versions of macOS, so this one may get only an occasional "
                        "fix, and none at all soon.\n\n"
                        "What to do: Open System Settings > General > Software Update "
                        "and install the newest macOS offered for your Mac."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "limited_updates",
                        "version": major_version,
                        "name": name,
                    },
                )
            )

        # Check for Intel Macs approaching end of support
        if architecture == "x86_64":
            findings.append(
                Finding(
                    title="Your Mac uses older Intel hardware",
                    description=(
                        "Your Mac uses an Intel chip. Apple has moved to its own chips "
                        "(Apple Silicon) and will eventually stop supporting Intel Macs. "
                        "That means your Mac may stop receiving updates sooner than newer "
                        "models.\n\n"
                        "What to do: Nothing urgent. Just keep your Mac updated to the "
                        "latest version it supports via System Settings > General > Software "
                        "Update."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "intel_mac",
                        "architecture": architecture,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "version_unavailable":
                actions.append(
                    Action(
                        title="Unable to check macOS version",
                        description=(
                            "The system could not retrieve macOS version information. "
                            "Try restarting your Mac if the issue persists."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "version_info":
                actions.append(
                    Action(
                        title="macOS version information",
                        description=(
                            f"{finding.description}\n\n"
                            "No action required. This is informational."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "unsupported_version":
                actions.append(
                    Action(
                        title="Upgrade to a supported macOS version",
                        description=(
                            "This Mac is running an unsupported version of macOS that no longer "
                            "receives security updates. To upgrade:\n"
                            "1. Go to System Settings > General > Software Update\n"
                            "2. Follow the prompts to download and install the latest macOS\n\n"
                            "Note: Check Apple's website for the latest macOS version supported by "
                            "your Mac model."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "limited_updates":
                actions.append(
                    Action(
                        title="Consider upgrading to a newer macOS",
                        description=(
                            f"macOS {finding.data.get('name', 'on this Mac')} gets few security "
                            "updates now. To upgrade to a fully supported macOS:\n"
                            "1. Go to System Settings > General > Software Update\n"
                            "2. If an update is available, follow the prompts to install\n\n"
                            "Upgrading will provide regular security updates. If no newer "
                            "macOS is offered, this Mac may be too old for one."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "intel_mac":
                actions.append(
                    Action(
                        title="Intel Mac support guidance",
                        description=(
                            "Your Mac uses an Intel processor. Apple has transitioned all new Macs "
                            "to Apple Silicon. While Intel Macs continue to receive support, eventually "
                            "this will end. Ensure your Mac is running the latest compatible macOS:\n"
                            "1. Go to System Settings > General > Software Update\n"
                            "2. Install any available updates\n\n"
                            "Check Apple's support site for the maximum macOS version your model can run."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_version_info(self) -> dict:
        """Get macOS version and build info."""
        info = {}

        try:
            version_result = subprocess.run(
                ["sw_vers", "-productVersion"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if version_result.returncode == 0:
                info["version"] = version_result.stdout.strip()
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass

        try:
            build_result = subprocess.run(
                ["sw_vers", "-buildVersion"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if build_result.returncode == 0:
                info["build"] = build_result.stdout.strip()
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass

        return info if info.get("version") else None

    def _get_hardware_info(self) -> dict:
        """Get Mac model, model name, and architecture."""
        info = {}

        # Get model via sysctl
        try:
            model_result = subprocess.run(
                ["sysctl", "hw.model"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if model_result.returncode == 0:
                match = re.search(r"hw\.model:\s*(.+)", model_result.stdout)
                if match:
                    info["model"] = match.group(1).strip()
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass

        # Get model name via system_profiler
        try:
            profiler_result = subprocess.run(
                ["system_profiler", "SPHardwareDataType"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if profiler_result.returncode == 0:
                match = re.search(r"Model Name:\s*(.+?)(?:\n|$)", profiler_result.stdout)
                if match:
                    info["model_name"] = match.group(1).strip()
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass

        # Get architecture via uname
        try:
            arch_result = subprocess.run(
                ["uname", "-m"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if arch_result.returncode == 0:
                info["architecture"] = arch_result.stdout.strip()
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass

        return info
