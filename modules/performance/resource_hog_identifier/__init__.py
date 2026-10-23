import re

from rescue.models import (
    Action,
    CheckResult,
    Finding,
    FixResult,
    Mode,
    Platform,
    ProcessInfo,
    RiskLevel,
    Severity,
    SystemProfile,
)
from rescue.module_base import ModuleBase

CPU_WARNING_PCT = 50.0
CPU_CRITICAL_PCT = 90.0
MEM_WARNING_RATIO = 0.10
MEM_CRITICAL_RATIO = 0.25


class Module(ModuleBase):
    name = "resource_hog_identifier"
    category = "performance"
    platforms = [Platform.DARWIN, Platform.WIN32, Platform.LINUX]
    risk_level = RiskLevel.MODERATE
    priority = 70
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        mem_warning_bytes = profile.ram_bytes * MEM_WARNING_RATIO
        mem_critical_bytes = profile.ram_bytes * MEM_CRITICAL_RATIO
        cores = max(1, int(getattr(profile, "cpu_cores", 1) or 1))
        for proc in profile.processes:
            # `ps` reports CPU per core: 100% is one whole core, so a process can show
            # 122% on a 16-core Mac while using under a tenth of the machine. Compare
            # the thresholds with the share of the WHOLE processor.
            share = proc.cpu_percent / cores
            is_critical = (
                share >= CPU_CRITICAL_PCT
                or proc.memory_bytes >= mem_critical_bytes
            )
            is_warning = (
                share >= CPU_WARNING_PCT
                or proc.memory_bytes >= mem_warning_bytes
            )
            if is_critical:
                findings.append(self._make_finding(proc, Severity.CRITICAL, cores))
            elif is_warning:
                findings.append(self._make_finding(proc, Severity.WARNING, cores))
        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """
        Provide informational actions about resource hogs.
        This is a diagnostic tool - it reports which processes are resource hogs
        and suggests actions, but does NOT actually kill processes.
        """
        actions = []
        for finding in findings.findings:
            pid = finding.data.get("pid")
            name = finding.data.get("name", "unknown")
            cpu_share = finding.data.get("cpu_share_of_machine", 0)
            memory_bytes = finding.data.get("memory_bytes", 0)

            actions.append(
                Action(
                    title=f"Resource hog detected: {name} (pid {pid})",
                    description=(
                        f"{name} (pid {pid}) is consuming excessive resources:\n"
                        f"  CPU: about {cpu_share:.0f}% of the whole processor\n"
                        f"  RAM: {_fmt_bytes(memory_bytes)}\n"
                        f"Quit it only if it is an app you chose to run and don't need right now."
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    def _make_finding(self, proc: ProcessInfo, severity: Severity, cores: int = 1) -> Finding:
        name = _display_name(proc)
        share = proc.cpu_percent / cores
        is_macos = proc.command.startswith(("/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/"))
        advice = (
            "This is part of macOS, so don't quit it. If your Mac stays slow, restart it."
            if is_macos
            else "If your computer feels sluggish, you can close the app. Open Activity "
            "Monitor (search for it in Spotlight) and quit the process if it is not "
            "essential."
        )
        return Finding(
            title=f"{name} is using a lot of your computer's power",
            description=(
                f"{name} is currently using about {share:.0f}% of your whole processor "
                f"({proc.cpu_percent:.0f}% of one core, out of {cores} cores) and "
                f"{_fmt_bytes(proc.memory_bytes)} of your memory. This can make your "
                "computer feel slow or hot.\n\n"
                f"What to do: {advice}"
            ),
            severity=severity,
            category=self.category,
            data={
                "pid": proc.pid,
                "name": name,
                "cpu_percent": proc.cpu_percent,
                "cpu_share_of_machine": round(share, 1),
                "cpu_cores": cores,
                "memory_bytes": proc.memory_bytes,
                "command": proc.command,
            },
        )


def _display_name(proc: ProcessInfo) -> str:
    """A readable name: the innermost .app in the path ("Google Chrome Helper
    (Renderer)"), not the first word of the command line."""
    apps = re.findall(r"/([^/]+)\.app/", proc.command or "")
    if apps:
        return apps[-1]
    return proc.name


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
