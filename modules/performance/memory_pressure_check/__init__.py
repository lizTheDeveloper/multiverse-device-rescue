import subprocess
import re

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
    name = "memory_pressure_check"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 80
    depends_on = []
    estimated_duration = "3s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        memory_info = self._get_memory_info()
        if memory_info is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "This Mac's memory figures couldn't be read (vm_stat or "
                    "sysctl failed or gave output that wasn't understood), so "
                    "memory was not checked."
                ),
            )

        pressure_level = memory_info.get("pressure_level")  # None = couldn't be read
        total_bytes = memory_info["total_bytes"]
        page_size = memory_info["page_size"]

        free_pages = memory_info["free_pages"]
        active_pages = memory_info["active_pages"]
        inactive_pages = memory_info["inactive_pages"]
        speculative_pages = memory_info.get("speculative_pages", 0)
        wired_pages = memory_info.get("wired_pages", 0)
        compressed_pages = memory_info.get("compressed_pages", 0)
        pageouts = memory_info.get("pageouts", 0)

        swap_total_mb = memory_info.get("swap_total_mb", 0)
        swap_used_mb = memory_info.get("swap_used_mb", 0)
        swap_known = "swap_total_mb" in memory_info

        # Calculate available memory
        available_pages = free_pages + inactive_pages + speculative_pages
        available_bytes = available_pages * page_size

        # Calculate percentages
        wired_bytes = wired_pages * page_size
        wired_pct = (wired_bytes / total_bytes * 100) if total_bytes > 0 else 0

        available_pct = (available_bytes / total_bytes * 100) if total_bytes > 0 else 0

        # WARNING: macOS itself reports memory pressure at the yellow/red level
        if pressure_level in ("warning", "critical"):
            findings.append(
                Finding(
                    title=(
                        "Your computer is running out of memory"
                        if pressure_level == "critical"
                        else "Your computer's memory is under pressure"
                    ),
                    description=(
                        "macOS reports that memory is "
                        + ("critically low" if pressure_level == "critical" else "getting tight")
                        + " right now. This often makes apps slow or unresponsive.\n\n"
                        "What to do: Close any apps you are not using. If this happens "
                        "often, your computer may need more memory."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "critical_pressure",
                        "pressure_level": pressure_level,
                    },
                )
            )

        # WARNING: lots of swap in use while memory is actually short. macOS grows
        # its swap files on demand, so "used of total" being high is normal on its
        # own; it only matters when macOS also reports pressure or little is free.
        swap_used_pct = (swap_used_mb / swap_total_mb * 100) if swap_total_mb > 0 else 0
        memory_is_short = pressure_level in ("warning", "critical") or (
            pressure_level is None and available_pct < 10
        )
        if swap_known and swap_total_mb > 0 and swap_used_pct > 50 and memory_is_short:
            findings.append(
                Finding(
                    title=(
                        f"Your computer is leaning heavily on disk as extra memory "
                        f"({_fmt_bytes(swap_used_mb * 1024 * 1024)} in use)"
                    ),
                    description=(
                        f"{_fmt_bytes(swap_used_mb * 1024 * 1024)} of "
                        f"{_fmt_bytes(swap_total_mb * 1024 * 1024)} of swap (memory "
                        "borrowed from the disk) is in use while memory is short. "
                        "That can make your computer feel sluggish.\n\n"
                        "What to do: Close some apps to free up space. If this happens "
                        "often, consider restarting your computer."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "high_swap_usage",
                        "swap_used_pct": swap_used_pct,
                        "swap_used_mb": swap_used_mb,
                    },
                )
            )

        # WARNING: wired memory > 60% of total RAM
        if wired_pct > 60:
            findings.append(
                Finding(
                    title=f"System software is using a lot of your memory ({wired_pct:.1f}%)",
                    description=(
                        f"Your computer's core system software is using {wired_pct:.1f}% "
                        f"of your total memory ({_fmt_bytes(wired_bytes)} of {_fmt_bytes(total_bytes)}). "
                        "This leaves less room for your apps.\n\n"
                        "What to do: Restart your computer to clear this memory. If it "
                        "happens often, check Activity Monitor to see which apps are "
                        "using the most."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "high_wired",
                        "wired_pct": wired_pct,
                        "wired_bytes": wired_bytes,
                    },
                )
            )

        # INFO: Memory breakdown
        free_bytes = free_pages * page_size
        active_bytes = active_pages * page_size
        inactive_bytes = inactive_pages * page_size
        speculative_bytes = speculative_pages * page_size
        compressed_bytes = compressed_pages * page_size

        info_description = (
            f"Memory Statistics:\n"
            f"  Physical RAM: {_fmt_bytes(total_bytes)}\n"
            f"  Available: {_fmt_bytes(available_bytes)} "
            f"(free: {_fmt_bytes(free_bytes)}, inactive: {_fmt_bytes(inactive_bytes)}, "
            f"speculative: {_fmt_bytes(speculative_bytes)})\n"
            f"  Active: {_fmt_bytes(active_bytes)}\n"
            f"  Wired: {_fmt_bytes(wired_bytes)}\n"
            f"  Compressed: {_fmt_bytes(compressed_bytes)}\n"
            + (
                f"  Swap: {_fmt_bytes(swap_used_mb * 1024 * 1024)} used of "
                f"{_fmt_bytes(swap_total_mb * 1024 * 1024)}\n"
                if swap_known else "  Swap: couldn't be read\n"
            )
            + f"  Page-outs since the last restart: {pageouts}\n"
            f"  Memory pressure: {pressure_level if pressure_level else 'could not be read'}"
        )

        findings.append(
            Finding(
                title="Memory Breakdown",
                description=info_description,
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "memory_breakdown",
                    "available_bytes": available_bytes,
                    "active_bytes": active_bytes,
                    "wired_bytes": wired_bytes,
                    "compressed_bytes": compressed_bytes,
                    "swap_used_mb": swap_used_mb,
                    "pageouts": pageouts,
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "critical_pressure":
                actions.append(
                    Action(
                        title="Address critical memory pressure",
                        description=(
                            "The system is at critical memory pressure. Take immediate action:\n"
                            "1. Open Activity Monitor (Cmd+Space, type 'Activity Monitor')\n"
                            "2. Click the Memory tab and sort by memory usage (highest first)\n"
                            "3. Close unnecessary applications, starting with the highest consumers\n"
                            "4. Restart the system if memory pressure doesn't decrease\n"
                            "5. Consider upgrading RAM if this happens frequently\n"
                            "6. Check for memory leaks by restarting problematic applications"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "high_swap_usage":
                swap_pct = finding.data.get("swap_used_pct", 0)
                actions.append(
                    Action(
                        title=f"Reduce swap usage ({swap_pct:.1f}% of swap in use)",
                        description=(
                            "Heavy swap usage indicates the system is out of physical RAM. "
                            "Each access to swapped memory is 100x slower than RAM. "
                            "Recommended steps:\n"
                            "1. Open Activity Monitor (Cmd+Space, type 'Activity Monitor')\n"
                            "2. Click the Memory tab to see which apps use the most memory\n"
                            "3. Close or restart applications using excessive memory\n"
                            "4. Check for background services running unnecessary tasks\n"
                            "5. Restart the system to clear swap\n"
                            "6. Consider adding more RAM if this is a regular issue"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "high_wired":
                wired_pct = finding.data.get("wired_pct", 0)
                actions.append(
                    Action(
                        title=f"High kernel memory usage ({wired_pct:.1f}% wired)",
                        description=(
                            "Kernel and driver memory is consuming a large portion of RAM. "
                            "This memory cannot be released for applications. Try these steps:\n"
                            "1. Restart the system to reset kernel memory usage\n"
                            "2. Disable unnecessary kernel extensions if you've installed custom ones\n"
                            "3. Check System Preferences for background features you don't need "
                            "(e.g., iCloud, Time Machine, Spotlight indexing)\n"
                            "4. Update macOS and drivers to latest versions\n"
                            "5. If problem persists, reinstall macOS\n"
                            "6. In Activity Monitor, check for unusual processes consuming memory"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "memory_breakdown":
                actions.append(
                    Action(
                        title="Monitor system memory",
                        description=(
                            "Memory is currently balanced. Monitor periodically to ensure "
                            "the system stays healthy:\n"
                            "1. Regularly check Activity Monitor for memory-hungry applications\n"
                            "2. Restart the system weekly to clear memory caches\n"
                            "3. Watch for swap usage increasing, which indicates memory pressure\n"
                            "4. If you see warning signs, close applications early\n"
                            "5. Consider upgrading RAM if your workflow has grown"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run(self, cmd: list[str]) -> str | None:
        """Run a read-only command; None if it failed, timed out or printed nothing."""
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        return result.stdout

    def _get_memory_info(self) -> dict | None:
        """Collect memory figures; None if the essential ones couldn't be read."""
        info: dict = {}

        # kern.memorystatus_vm_pressure_level: 1 = normal, 2 = warning, 4 = critical.
        # (`memory_pressure` prints no level line, only a free percentage.)
        out = self._run(["sysctl", "-n", "kern.memorystatus_vm_pressure_level"])
        if out is not None:
            level = {"1": "normal", "2": "warning", "4": "critical"}.get(out.strip())
            if level:
                info["pressure_level"] = level

        out = self._run(["sysctl", "hw.memsize"])
        match = re.search(r"hw\.memsize:\s+(\d+)", out or "")
        if not match:
            return None
        info["total_bytes"] = int(match.group(1))

        out = self._run(["vm_stat"])
        if out is None:
            return None
        self._parse_vm_stat(out, info)
        if not all(k in info for k in ("page_size", "free_pages", "active_pages", "inactive_pages")):
            return None

        out = self._run(["sysctl", "vm.swapusage"])
        if out is not None:
            self._parse_swap_usage(out, info)
        return info

    def _parse_memory_pressure(self, output: str, info: dict) -> None:
        """Parse a 'pressure level: <level>' line if one is present.

        Note: macOS's own `memory_pressure` command doesn't print one (it prints
        'System-wide memory free percentage'), so this only fills the value in
        for output that does carry it.
        """
        for line in output.split("\n"):
            line = line.strip()
            if "pressure level:" in line.lower():
                parts = line.split(":")
                if len(parts) > 1 and parts[1].split():
                    level = parts[1].split()[0].lower()
                    if level in ("normal", "warning", "critical"):
                        info["pressure_level"] = level

    def _parse_vm_stat(self, output: str, info: dict) -> None:
        """Parse vm_stat (macOS 26 layout).

        'Mach Virtual Memory Statistics: (page size of 16384 bytes)' then lines
        like 'Pages free:   829314.', 'Pages wired down:   366482.',
        'Pages occupied by compressor:   1048856.', 'Pageouts:   1040295.'.
        """
        lines = output.split("\n")
        match = re.search(r"page size of (\d+) bytes", lines[0]) if lines else None
        if match:
            info["page_size"] = int(match.group(1))

        stats = {}
        for line in lines[1:]:
            m = re.match(r'"?([^":]+?)"?:\s+(\d+)\.\s*$', line.strip())
            if m:
                stats[m.group(1).strip().lower()] = int(m.group(2))

        for key, label in (
            ("free_pages", "pages free"),
            ("active_pages", "pages active"),
            ("inactive_pages", "pages inactive"),
            ("speculative_pages", "pages speculative"),
            ("wired_pages", "pages wired down"),
            ("compressed_pages", "pages occupied by compressor"),
            ("pageouts", "pageouts"),
        ):
            if label in stats:
                info[key] = stats[label]

    def _parse_swap_usage(self, output: str, info: dict) -> None:
        """Parse 'vm.swapusage: total = 9216.00M  used = 7843.50M  free = 1372.50M  (encrypted)'."""
        values = {}
        for key in ("total", "used", "free"):
            m = re.search(rf"{key}\s*=\s*([\d.]+)([MGK]?)", output)
            if not m:
                return
            value = float(m.group(1))
            unit = m.group(2)
            if unit == "G":
                value *= 1024
            elif unit == "K":
                value /= 1024
            values[key] = value
        info["swap_total_mb"] = values["total"]
        info["swap_used_mb"] = values["used"]
        info["swap_free_mb"] = values["free"]


def _fmt_bytes(n: int) -> str:
    """Format bytes into human-readable units."""
    if isinstance(n, float):
        n = int(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
