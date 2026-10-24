import subprocess
from collections import Counter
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

# A Mac logs thousands of routine error-level messages an hour (retries, missing
# optional files, sandbox denials), so a count is reported but never alarming.
RECORD = re.compile(
    r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+\s+E\s+(?P<process>.+?)\[\d+:[0-9a-f]+\]\s"
)


class Module(ModuleBase):
    name = "system_log_errors"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 45
    depends_on = []
    estimated_duration = "30s"

    def check(self, profile: SystemProfile) -> CheckResult:
        log_output = self._get_recent_errors()
        if log_output is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "Couldn't read your Mac's system log (the log command failed or "
                    "took too long), so it was not checked."
                ),
            )

        # Count only record lines; continuation lines of multi-line messages and the
        # header row are not separate errors.
        sources: Counter = Counter()
        other_lines = 0
        for line in log_output.split("\n"):
            if not line.strip() or line.startswith("Timestamp"):
                continue
            m = RECORD.match(line)
            if m:
                sources[m.group("process")] += 1
            else:
                other_lines += 1
        error_count = sum(sources.values())

        if error_count == 0 and other_lines:
            # Output we can't read must not read as "no errors".
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "Your Mac's system log came back in a format Reclaim City couldn't "
                    "read, so it was not checked."
                ),
            )

        if error_count == 0:
            return CheckResult(
                module_name=self.name,
                findings=[
                    Finding(
                        title="No recent errors in system log",
                        description="The system log has no error-level messages in the last hour.",
                        severity=Severity.INFO,
                        category=self.category,
                        data={"error_count": 0, "unique_sources": 0, "top_sources": {}},
                    )
                ],
            )

        top_sources = dict(sources.most_common(5))
        findings = [
            Finding(
                title=f"System log: {error_count} error messages in the last hour",
                description=(
                    f"The system log has {error_count} error-level messages from "
                    f"{len(sources)} different programs in the last hour. The busiest "
                    f"were: {', '.join(top_sources)}.\n\n"
                    "This is typical: macOS and apps log thousands of routine error "
                    "messages that people never notice, so this number alone does not "
                    "mean anything is wrong. It is only worth a look if something is "
                    "also misbehaving, such as an app crashing or the Mac running hot."
                ),
                severity=Severity.INFO,
                category=self.category,
                data={
                    "error_count": error_count,
                    "unique_sources": len(sources),
                    "top_sources": top_sources,
                },
            )
        ]
        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            count = finding.data.get("error_count", 0)
            actions.append(
                Action(
                    title="Monitor system logs",
                    description=(
                        f"The system log shows {count} error-level message(s) in the last "
                        "hour, which is typical. If something specific is wrong (freezes, "
                        "crashes, slowness), open the Console app and search for the "
                        "name of the app involved."
                    ),
                    risk_level=RiskLevel.SAFE,
                    success=True,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    def _get_recent_errors(self) -> str | None:
        """Error-level log lines from the last hour; None if the log couldn't be read."""
        cmd = [
            "/usr/bin/log",
            "show",
            "--last",
            "1h",
            "--predicate",
            "messageType == error",
            "--style",
            "compact",
        ]
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        return result.stdout
