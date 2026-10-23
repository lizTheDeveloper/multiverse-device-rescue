import os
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


class Module(ModuleBase):
    name = "spotlight_rebuild"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 75
    depends_on = []
    emits_codes = ["performance.spotlight_rebuild.couldnt_check"]
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check Spotlight indexing status. Real `mdutil -s /` prints
        # "/:\n\tIndexing enabled." or "Indexing disabled." (or "Indexing and
        # searching disabled."); it says nothing about being stuck or waiting.
        indexing_enabled: bool | None = None
        status_output = ""

        try:
            result = subprocess.run(
                ["mdutil", "-s", "/"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                status_output = result.stdout.strip()
        except (subprocess.SubprocessError, OSError):
            status_output = ""

        lowered_status = status_output.lower()
        if "indexing and searching disabled" in lowered_status or "indexing disabled" in lowered_status:
            indexing_enabled = False
        elif "indexing enabled" in lowered_status:
            indexing_enabled = True

        if indexing_enabled is None:
            findings.append(
                Finding(
                    title="Couldn't check whether Spotlight indexing is on",
                    description=(
                        "This Mac did not report Spotlight's indexing status, so "
                        "whether indexing is on was not checked. That is not the "
                        "same as it working."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.spotlight_rebuild.couldnt_check",
                    data={"check": "couldnt_check"},
                )
            )
        elif indexing_enabled is False:
            findings.append(
                Finding(
                    title="Spotlight indexing is turned off",
                    description=(
                        "Spotlight is not indexing this Mac, so searching for files "
                        "and apps will find little or nothing.\n\n"
                        "What to do: If you did not turn it off on purpose, run "
                        "'sudo mdutil -i on /' in Terminal, or ask someone you trust "
                        "to help."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"indexing_enabled": False, "indexing_stuck": False,
                          "issue_type": "indexing_off"},
                )
            )

        # Check mds/mds_stores CPU usage
        high_cpu_mds = False
        mds_cpu_percent = 0

        try:
            result = subprocess.run(
                ["ps", "-eo", "pid,pcpu,comm"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            ps_output = result.stdout.strip()

            # Look for mds or mds_stores processes
            for line in ps_output.split("\n"):
                parts = line.split(None, 2)
                # comm is a full path; match the program name, not any "mds" text
                if len(parts) == 3 and parts[2].rsplit("/", 1)[-1] in ("mds", "mds_stores"):
                    if len(parts) >= 2:
                        try:
                            cpu_percent = float(parts[1])
                            if cpu_percent > mds_cpu_percent:
                                mds_cpu_percent = cpu_percent
                            if cpu_percent > 50:
                                high_cpu_mds = True
                        except ValueError:
                            pass
        except (subprocess.SubprocessError, OSError):
            pass

        # Check Spotlight index size. The system index lives in a folder only
        # administrators can open, so on most Macs the size is not readable.
        index_size_bytes = 0
        index_accessible = False

        for spotlight_index_path in (
            Path("/System/Volumes/Data/.Spotlight-V100"),
            Path.home() / ".Spotlight-V100",
        ):
            if not spotlight_index_path.exists():
                continue
            walk_errors: list = []
            total = 0
            walked = False
            for root, dirs, files in os.walk(spotlight_index_path, onerror=walk_errors.append):
                walked = True
                for file in files:
                    try:
                        total += os.path.getsize(os.path.join(root, file))
                    except OSError:
                        pass
            if walked and not walk_errors:
                index_accessible = True
                index_size_bytes = total
                break

        # Determine warnings
        very_large_index = index_accessible and index_size_bytes > 5 * 1024**3

        # Create findings based on checks
        if high_cpu_mds:
            findings.append(
                Finding(
                    title=(
                        f"Spotlight search is using a lot of computer power ({mds_cpu_percent:.1f}%)"
                    ),
                    description=(
                        "Spotlight, the tool that helps you find files, is currently "
                        f"using {mds_cpu_percent:.1f}% of your Mac's processing power. "
                        "This is normal when your Mac is first setting up a new index "
                        "or after a major update, but if it stays high, it can slow down "
                        "other apps.\n\n"
                        "What to do: If it stays high for a day, rebuild the index: open "
                        "System Settings > Siri & Spotlight > Spotlight Privacy, add your "
                        "Macintosh HD, then remove it again."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "high_cpu_mds": True,
                        "mds_cpu_percent": mds_cpu_percent,
                        "issue_type": "high_cpu_usage",
                    },
                )
            )

        if very_large_index:
            findings.append(
                Finding(
                    title=(
                        f"Spotlight search index is very large ({_fmt_bytes(index_size_bytes)})"
                    ),
                    description=(
                        f"Your Mac's Spotlight search index is {_fmt_bytes(index_size_bytes)}, "
                        "which is larger than the typical 5GB limit. This usually happens "
                        "if you have a lot of files or if the index has grown over time. "
                        "A very large index can sometimes "
                        "slow down your Mac.\n\n"
                        "What to do: To rebuild it, open System Settings > Siri & "
                        "Spotlight > Spotlight Privacy, add your Macintosh HD, then "
                        "remove it again. Spotlight starts a fresh index."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "very_large_index": True,
                        "index_size_bytes": index_size_bytes,
                        "issue_type": "large_index",
                    },
                )
            )

        # Always include an INFO finding with status (when the status was read)
        if not [f for f in findings if f.severity != Severity.INFO] and indexing_enabled is not None:
            index_size_str = (
                _fmt_bytes(index_size_bytes)
                if index_accessible
                else "not readable without administrator access"
            )
            findings.append(
                Finding(
                    title="Spotlight indexing status",
                    description=(
                        f"Indexing is {'on' if indexing_enabled else 'off'}. "
                        f"Index size: {index_size_str}. "
                        f"Spotlight's CPU use: {mds_cpu_percent:.1f}%"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "indexing_enabled": indexing_enabled,
                        "indexing_stuck": False,
                        "index_size_bytes": index_size_bytes,
                        "index_accessible": index_accessible,
                        "mds_cpu_percent": mds_cpu_percent,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        # Check if any findings suggest index rebuild
        has_rebuild_issue = any(
            f.data.get("issue_type")
            in ("high_cpu_usage", "large_index")
            for f in findings.findings
        )

        if has_rebuild_issue:
            actions.append(
                Action(
                    title="Rebuild Spotlight index",
                    description=(
                        "To rebuild the Spotlight index, run the following commands in Terminal:\n\n"
                        "  sudo mdutil -E -i on /\n"
                        "  sudo mdutil -i on /\n\n"
                        "Note: Rebuilding may take several hours depending on your disk size. "
                        "Your Mac may feel slow during this process. You can check progress with: "
                        "mdutil -s /"
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                )
            )
        else:
            # Informational - no rebuild needed
            findings_data = findings.findings[0].data if findings.findings else {}
            index_size_str = (
                _fmt_bytes(findings_data.get("index_size_bytes", 0))
                if findings_data.get("index_accessible")
                else "not readable without administrator access"
            )
            actions.append(
                Action(
                    title="Spotlight status report",
                    description=(
                        f"Spotlight is {'enabled' if findings_data.get('indexing_enabled') else 'disabled'}. "
                        f"Index size: {index_size_str}. "
                        f"mds CPU: {findings_data.get('mds_cpu_percent', 0):.1f}%. "
                        "No rebuild needed at this time."
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                )
            )

        return FixResult(module_name=self.name, actions=actions)


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
