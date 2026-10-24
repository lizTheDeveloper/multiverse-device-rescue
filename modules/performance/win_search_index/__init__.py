import subprocess
from pathlib import Path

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

HIGH_CPU_THRESHOLD = 25  # percent
MAX_INDEX_SIZE_GB = 5


class Module(ModuleBase):
    name = "win_search_index"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "10s"

    def check(self, profile: SystemProfile) -> CheckResult:
        service_status = self._get_service_status()
        cpu_usage = self._get_search_indexer_cpu()
        index_size_gb = self._get_index_size_gb()

        findings = []

        if service_status is None and cpu_usage is None and index_size_gb is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows did not report anything about the Search indexer, so it "
                    "was not checked."
                ),
            )

        # Check if service is stopped
        if service_status == "Stopped":
            findings.append(
                Finding(
                    title="Your computer's search indexing is turned off",
                    description=(
                        "The background service that keeps your files searchable is currently "
                        "stopped (some people turn it off on purpose to save resources). This means the Windows Search bar won't find your files "
                        "or apps.\n\n"
                        "What to do: Open the Start menu, type 'Services', and press Enter. "
                        "Find 'Windows Search' in the list, right-click it, and select "
                        "'Start'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "service_stopped", "service_status": service_status},
                )
            )

        # Check CPU usage
        if cpu_usage is not None and cpu_usage > HIGH_CPU_THRESHOLD:
            findings.append(
                Finding(
                    title=f"Search tool is using a lot of computer power ({cpu_usage:.1f}%)",
                    description=(
                        f"Over a couple of seconds the program that indexes your files used {cpu_usage:.1f}% "
                        "of your computer's processing power. This usually happens when "
                        "it is first setting up or fixing a list of your files. It can "
                        "make your computer feel slow.\n\n"
                        "What to do: Wait for the activity to settle down. If it stays "
                        "high for a long time, rebuild it: Settings > Privacy & security > Searching Windows > Advanced "
                        "indexing options, then Advanced > Rebuild."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "high_cpu", "cpu_percent": cpu_usage},
                )
            )

        # Check index size
        if index_size_gb is not None and index_size_gb > MAX_INDEX_SIZE_GB:
            findings.append(
                Finding(
                    title=f"Your search list is very large ({index_size_gb:.1f} GB)",
                    description=(
                        "The file that helps Windows find your documents has grown to "
                        f"{index_size_gb:.1f} GB. This is larger than usual and might "
                        "be slowing down your computer.\n\n"
                        "What to do: Rebuild it: Settings > Privacy & security > Searching Windows > Advanced "
                        "indexing options, then Advanced > Rebuild."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "index_bloated", "index_size_gb": index_size_gb},
                )
            )

        # Report index state if nothing stands out (only what was actually read)
        if not any(f.data.get("check") for f in findings):
            parts = []
            parts.append(f"Search service is {service_status}" if service_status else "Search service state could not be read")
            parts.append(f"index size: {index_size_gb:.1f} GB" if index_size_gb is not None else "index size could not be read")
            parts.append(f"SearchIndexer CPU: {cpu_usage:.1f}%" if cpu_usage is not None else "SearchIndexer CPU could not be measured (it may not be running)")
            findings.append(
                Finding(
                    title="Windows Search index looks normal",
                    description=". ".join(p[0].upper() + p[1:] for p in parts) + ".",
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "service_status": service_status,
                        "index_size_gb": index_size_gb,
                        "cpu_percent": cpu_usage,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if finding.data.get("check") == "service_stopped":
                actions.append(
                    Action(
                        title="Restart Windows Search service",
                        description=(
                            "Run in PowerShell (as Administrator): "
                            "Start-Service WSearch"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.data.get("check") == "high_cpu":
                actions.append(
                    Action(
                        title="Allow indexing to complete or rebuild index",
                        description=(
                            "Open Settings > Privacy > Search > Advanced > "
                            "Delete index and rebuild. Or wait for current indexing to complete "
                            "by monitoring SearchIndexer.exe in Task Manager."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.data.get("check") == "index_bloated":
                actions.append(
                    Action(
                        title="Rebuild Search index",
                        description=(
                            "Open Settings > Privacy > Search > Advanced > "
                            "Delete index and rebuild to shrink the index and improve performance."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
        return FixResult(module_name=self.name, actions=actions)

    def _get_service_status(self) -> str | None:
        """Get Windows Search service status ("Running" / "Stopped"), None if unreadable."""
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", "Get-Service WSearch | Select-Object -ExpandProperty Status"],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        status = result.stdout.strip()
        return status if result.returncode == 0 and status else None

    def _get_search_indexer_cpu(self) -> float | None:
        """SearchIndexer.exe CPU use in percent of the whole machine, over a 2 s sample.

        Process.CPU is cumulative CPU *seconds* since the process started, so it
        is sampled twice and the difference is turned into a percentage.
        """
        script = (
            "$p = Get-Process SearchIndexer -ErrorAction SilentlyContinue | Select-Object -First 1; "
            "if ($p) { $a = $p.CPU; Start-Sleep -Seconds 2; $p.Refresh(); $b = $p.CPU; "
            "[math]::Round((($b - $a) / 2 / [Environment]::ProcessorCount) * 100, 1)"
            ".ToString([cultureinfo]::InvariantCulture) }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", script],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            cpu_str = result.stdout.strip()
            if result.returncode == 0 and cpu_str:
                return max(0.0, float(cpu_str))
            return None
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired, ValueError):
            return None

    def _get_index_size_gb(self) -> float | None:
        """Get Windows Search index size in GB."""
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    '(Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows Search" -Name DataDirectory -ErrorAction SilentlyContinue).DataDirectory',
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
            index_path = result.stdout.strip()
            if result.returncode != 0 or not index_path:
                return None

            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    f'[math]::Round(((Get-ChildItem -LiteralPath "{index_path}" -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum) / 1GB, 2).ToString([cultureinfo]::InvariantCulture)',
                ],
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
            size_str = result.stdout.strip()
            if result.returncode == 0 and size_str:
                return float(size_str)
            return None
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired, ValueError):
            return None
