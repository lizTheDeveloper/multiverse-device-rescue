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
    name = "win_dism_health"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 58
    depends_on = []
    estimated_duration = "30s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check DISM component store health
        health_status = self._check_health()
        if health_status is None or health_status.get("unknown"):
            health_status = None
            findings.append(
                Finding(
                    title="We could not check your Windows system files",
                    description=(
                        "We tried to check the health of your Windows system files, but "
                        "the check could not run (Windows' DISM tool needs administrator "
                        "rights and an English-language Windows). "
                        "This is not the same as saying everything is fine; it just means "
                        "we couldn't look.\n\n"
                        "What to do: Close the app, then right-click it and choose Run as "
                        "administrator, and run the checkup again."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "health_check_failed"},
                )
            )
        else:
            # Process health status
            if health_status.get("corrupted"):
                findings.append(
                    Finding(
                        title="Your Windows system files are damaged",
                        description=(
                            "Windows reports damage in the core files that it uses to run "
                            "and says it cannot repair them by itself. "
                            "This can stop Windows Update from working and may cause other "
                            "system issues. "
                            "This is a serious problem that usually requires a system "
                            "reset or professional help to fix."
                            "\n\n"
                            "What to do: Back up your important files immediately. Then, "
                            "consider using the Windows Reset tool or contacting a technician."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        data={"check": "corrupted"},
                    )
                )
            elif health_status.get("repairable"):
                findings.append(
                    Finding(
                        title="Your Windows system files have damage that Windows can repair",
                        description=(
                            "We found some damage in your Windows system files, but it "
                            "is repairable. "
                            "If left alone, this can stop Windows Update from working. "
                            "The repair process downloads fresh copies of the damaged "
                            "files from Microsoft."
                            "\n\n"
                            "What to do: Open Command Prompt as Administrator and run: "
                            "DISM /Online /Cleanup-Image /RestoreHealth. It can take a while."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"check": "repairable"},
                    )
                )
            elif health_status.get("healthy"):
                findings.append(
                    Finding(
                        title="Windows reports its system file store is healthy",
                        description=(
                            "Windows reports no corruption in its component store (the "
                            "files Windows uses to update and repair itself)."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "healthy",
                            "store_size": health_status.get("store_size"),
                        },
                    )
                )

        # Analyze component store size and cleanup status
        store_info = self._analyze_component_store()
        if store_info is None:
            findings.append(
                Finding(
                    title="We could not check the size of your Windows files",
                    description=(
                        "We tried to measure the size of your Windows system files, but "
                        "the check could not run. "
                        "This usually happens if the app doesn't have permission to do "
                        "a deep scan. "
                        "This is not the same as saying everything is fine; it just means "
                        "we couldn't look.\n\n"
                        "What to do: Close the app, then right-click it and choose Run as "
                        "administrator, and run the checkup again."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "analyze_failed"},
                )
            )
        else:
            # Check if cleanup is recommended
            if store_info.get("cleanup_recommended"):
                findings.append(
                    Finding(
                        title=(
                            f"Your Windows files are taking up extra space ({store_info.get('store_size', 'large')})"
                        ),
                        description=(
                            f"Your Windows system files are currently {store_info.get('store_size', 'large')}. "
                            "Windows keeps old versions of files for safety, but this "
                            "can use a lot of disk space. "
                            "Cleaning this up is safe and will free up room on your drive."
                            "\n\n"
                            "What to do: Open Command Prompt as Administrator and run: "
                            "DISM /Online /Cleanup-Image /StartComponentCleanup"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "cleanup_recommended",
                            "store_size": store_info.get("store_size"),
                        },
                    )
                )

            # Check if component store exceeds 10GB
            elif store_info.get("exceeds_10gb"):
                findings.append(
                    Finding(
                        title=(
                            f"Your Windows files are larger than usual ({store_info.get('store_size')})"
                        ),
                        description=(
                            f"Your Windows system files are {store_info.get('store_size')}. "
                            "This is larger than typical, which means you might be running "
                            "low on disk space. "
                            "It is not dangerous, but cleaning it up can help your computer "
                            "run smoother."
                            "\n\n"
                            "What to do: If you are low on space, open Command Prompt "
                            "as Administrator and run: DISM /Online /Cleanup-Image /StartComponentCleanup"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "exceeds_10gb",
                            "store_size": store_info.get("store_size"),
                        },
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "corrupted":
                actions.append(
                    Action(
                        title="Component store is corrupted and unrepairable",
                        description=(
                            "The Windows component store is corrupted and cannot be repaired using DISM. "
                            "This is a serious system issue. Recommendations: "
                            "(1) First try running 'DISM /Online /Cleanup-Image /RestoreHealth' from "
                            "Administrator command prompt to attempt recovery. "
                            "(2) If that fails, consider using Windows Reset or System Image recovery. "
                            "(3) As a last resort, professional support or clean Windows reinstall may be needed. "
                            "(4) Back up important data immediately before attempting major system changes."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "repairable":
                actions.append(
                    Action(
                        title="Component store corruption can be repaired",
                        description=(
                            "The Windows component store has corruption that can be repaired using DISM. "
                            "Recommendations: "
                            "(1) Open Command Prompt as Administrator. "
                            "(2) Run: DISM /Online /Cleanup-Image /RestoreHealth "
                            "(3) This will download and restore corrupted components from Windows Update. "
                            "(4) Ensure a stable internet connection as this may take 15-30 minutes. "
                            "(5) Restart Windows after the operation completes. "
                            "(6) If the operation fails, you may need to run Windows Reset."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "cleanup_recommended":
                store_size = finding.data.get("store_size", "bloated")
                actions.append(
                    Action(
                        title=f"Component store cleanup recommended ({store_size})",
                        description=(
                            f"The WinSxS component store is {store_size} and consuming significant disk space. "
                            "Recommendations: "
                            "(1) Open Command Prompt as Administrator. "
                            "(2) Run: DISM /Online /Cleanup-Image /StartComponentCleanup "
                            "(3) This will remove superseded components and free disk space. "
                            "(4) Allow 15-30 minutes for the operation to complete. "
                            "(5) System restart is usually recommended after cleanup. "
                            "(6) For more aggressive cleanup (if this doesn't free enough space), use: "
                            "DISM /Online /Cleanup-Image /StartComponentCleanup /ResetBase"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "exceeds_10gb":
                store_size = finding.data.get("store_size", "10GB or more")
                actions.append(
                    Action(
                        title=f"Component store optimization recommended ({store_size})",
                        description=(
                            f"The WinSxS component store is {store_size}. While not necessarily problematic, "
                            "this indicates optimization opportunities. Recommendations: "
                            "(1) Monitor disk usage to ensure adequate free space remains. "
                            "(2) If disk space is limited, run component store cleanup: "
                            "DISM /Online /Cleanup-Image /StartComponentCleanup "
                            "(3) Regular system maintenance and old update cleanup helps prevent excessive growth. "
                            "(4) If you rarely install new features, aggressive cleanup with /ResetBase may help."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "pending_repairs":
                actions.append(
                    Action(
                        title="Component store has pending repairs",
                        description=(
                            "The component store has pending repair operations from a previous DISM attempt. "
                            "Recommendations: "
                            "(1) Restart Windows to allow pending operations to complete. "
                            "(2) After restart, run this diagnostic again to verify status. "
                            "(3) If repairs still show as pending, run DISM again: "
                            "DISM /Online /Cleanup-Image /RestoreHealth "
                            "(4) Check Windows Update to ensure updates are installing correctly."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_wu_source":
                actions.append(
                    Action(
                        title="Windows Update source files unavailable",
                        description=(
                            "Windows Update source files are not available for DISM repair operations. "
                            "This can prevent automatic repair of corrupted components. Recommendations: "
                            "(1) Ensure a stable, unrestricted internet connection. "
                            "(2) Check that Windows Update is enabled and functioning: Settings > Update & Security. "
                            "(3) Try running: DISM /Online /Cleanup-Image /RestoreHealth "
                            "with a confirmed internet connection. "
                            "(4) If issues persist, you may need to use Windows installation media "
                            "or contact Microsoft Support."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "health_check_failed":
                actions.append(
                    Action(
                        title="Unable to check component store health",
                        description=(
                            "The DISM health check command could not be executed. "
                            "Recommendations: "
                            "(1) Ensure you have Administrator privileges. "
                            "(2) Open Command Prompt as Administrator (right-click, Run as administrator). "
                            "(3) Try running manually: DISM /Online /Cleanup-Image /CheckHealth "
                            "(4) Check the output for error messages. "
                            "(5) If errors persist, verify Windows is fully updated and try again."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "analyze_failed":
                actions.append(
                    Action(
                        title="Unable to analyze component store",
                        description=(
                            "The DISM AnalyzeComponentStore command could not be executed. "
                            "Component store size analysis is unavailable. Recommendations: "
                            "(1) Ensure you have Administrator privileges. "
                            "(2) Try running manually: DISM /Online /Cleanup-Image /AnalyzeComponentStore "
                            "(3) This will show the current size of the WinSxS folder and cleanup recommendations."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "healthy":
                store_size = finding.data.get("store_size", "unknown")
                actions.append(
                    Action(
                        title=f"Component store is healthy ({store_size})",
                        description=(
                            "The Windows component store is healthy with no corruption detected. "
                            "No immediate action needed. "
                            "Recommendations: "
                            "(1) Continue regular system maintenance and updates. "
                            "(2) Monitor disk space usage to ensure adequate free space remains. "
                            "(3) Run this diagnostic periodically to ensure ongoing health."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_dism(self, switch: str, timeout: int) -> Optional[str]:
        """Run `Dism.exe /Online /Cleanup-Image <switch>`; None if it did not succeed.

        Without administrator rights DISM prints "Error: 740 ... Elevated
        permissions are required" and exits non-zero.
        """
        try:
            result = subprocess.run(
                ["Dism.exe", "/Online", "/Cleanup-Image", switch],
                capture_output=True,
                text=True,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        return (result.stdout or "") + (result.stderr or "")

    def _check_health(self) -> Optional[dict]:
        """Run DISM /CheckHealth. None if it could not run."""
        output = self._run_dism("/CheckHealth", 300)
        return _parse_health_output(output) if output is not None else None

    def _analyze_component_store(self) -> Optional[dict]:
        """Run DISM /AnalyzeComponentStore. None if it could not run."""
        output = self._run_dism("/AnalyzeComponentStore", 600)
        if output is None:
            return None
        info = _parse_analyze_output(output)
        return None if info.get("unknown") else info


def _parse_health_output(output: str) -> dict:
    """Parse DISM /CheckHealth output (English).

    Real strings: "No component store corruption detected.",
    "The component store is repairable.", "The component store is not repairable."
    ("unknown" is set when none of them appears, for example non-English Windows.)
    """
    result = {
        "healthy": False,
        "repairable": False,
        "corrupted": False,
        "unknown": False,
    }
    lowered = " ".join(output.lower().split())
    if "no component store corruption detected" in lowered:
        result["healthy"] = True
    elif "not repairable" in lowered or "cannot be repaired" in lowered or "component store is corrupt" in lowered:
        result["corrupted"] = True
    elif "component store is repairable" in lowered:
        result["repairable"] = True
    else:
        result["unknown"] = True
    return result


def _parse_analyze_output(output: str) -> dict:
    """Parse DISM /AnalyzeComponentStore output.

    Real layout::

        Windows Explorer Reported Size of Component Store : 7.12 GB
        Actual Size of Component Store : 6.52 GB
        ...
        Component Store Cleanup Recommended : Yes

    The "Explorer reported" size counts hard links twice, so only the actual
    size is used.
    """
    result = {
        "store_size": "unknown",
        "cleanup_recommended": False,
        "exceeds_10gb": False,
        "unknown": False,
    }
    m = re.search(
        r"Actual Size of Component Store\s*:\s*([\d.,]+)\s*(KB|MB|GB|TB)",
        output,
        re.IGNORECASE,
    )
    cleanup = re.search(r"Component Store Cleanup Recommended\s*:\s*(\w+)", output, re.IGNORECASE)
    if not m and not cleanup:
        result["unknown"] = True
        return result
    if cleanup:
        result["cleanup_recommended"] = cleanup.group(1).lower() == "yes"
    if m:
        number, unit = m.group(1), m.group(2).upper()
        result["store_size"] = f"{number} {unit}"
        try:
            gb = float(number.replace(",", ""))
            gb = {"KB": gb / 1024**2, "MB": gb / 1024, "GB": gb, "TB": gb * 1024}[unit]
            result["exceeds_10gb"] = gb > 10
        except ValueError:
            pass
    return result
