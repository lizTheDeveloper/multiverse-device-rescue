import json
import re
from datetime import datetime, timedelta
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
from rescue.crash_reports import crash_report_app_name
from rescue.module_base import ModuleBase


class Module(ModuleBase):
    name = "app_crash_analyzer"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.app_crash_analyzer.couldnt_check"]

    # Always worth a warning when they crash even once (the screen, the login, the boot process).
    CORE_SYSTEM_PROCESSES = {"WindowServer", "launchd", "loginwindow", "kernel", "kernel_task"}
    # Other macOS processes: a single crash is routine (e.g. a Lookup or Quick Look helper).
    SYSTEM_CRASH_THRESHOLD = 3

    _scan_error = False

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Scan diagnostic reports directory
        diagnostic_dir = Path.home() / "Library" / "Logs" / "DiagnosticReports"
        self._scan_error = False
        crash_files = self._scan_crash_files(diagnostic_dir)

        if self._scan_error and not crash_files:
            return CheckResult(
                module_name=self.name,
                findings=[
                    Finding(
                        title="Couldn't read your Mac's crash reports",
                        description=(
                            "The crash-report folder (~/Library/Logs/DiagnosticReports) "
                            "could not be read, so crashes were not checked. That is not "
                            "the same as no crashes."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="integrity.app_crash_analyzer.couldnt_check",
                        data={"check": "couldnt_check"},
                    )
                ],
            )

        if not crash_files:
            findings.append(
                Finding(
                    title="No crash reports found",
                    description=(
                        "No crash reports found in ~/Library/Logs/DiagnosticReports/."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "no_crashes"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Parse crash files
        crashes = self._parse_crash_files(crash_files)

        # Filter to last 7 days
        seven_days_ago = datetime.now() - timedelta(days=7)
        recent_crashes = [c for c in crashes if c["timestamp"] >= seven_days_ago]

        # Count crashes per app
        app_crash_counts = {}
        app_crash_types = {}
        system_process_crashes = []

        origin_by_app = {}
        for crash in recent_crashes:
            origin_by_app.setdefault(crash["app_name"], self._origin(crash.get("exe_path", "")))
            app_name = crash["app_name"]
            crash_reason = crash["crash_reason"]
            is_system = crash["is_system_process"]

            if app_name not in app_crash_counts:
                app_crash_counts[app_name] = 0
                app_crash_types[app_name] = []

            app_crash_counts[app_name] += 1
            app_crash_types[app_name].append(crash_reason)

            if is_system:
                system_process_crashes.append((app_name, crash_reason))

        # Check for unstable apps (>5 crashes in 7 days)
        unstable_apps = [
            (app, count)
            for app, count in sorted(
                app_crash_counts.items(), key=lambda x: x[1], reverse=True
            )
            if count > 5
        ]

        # Check for memory-related crashes
        memory_crash_apps = []
        for app, reasons in app_crash_types.items():
            if app_crash_counts[app] > 5:  # Only flag if already flagged as unstable
                memory_crashes = [r for r in reasons if "EXC_BAD_ACCESS" in r]
                if memory_crashes:
                    memory_crash_apps.append((app, len(memory_crashes)))

        # Generate findings
        total_recent_crashes = len(recent_crashes)
        total_all_crashes = len(crash_files)

        # Info: crash summary
        if recent_crashes:
            top_crashers = sorted(
                app_crash_counts.items(), key=lambda x: x[1], reverse=True
            )[:5]
            top_crashers_str = ", ".join([f"{app} ({count})" for app, count in top_crashers])

            findings.append(
                Finding(
                    title=(
                        f"Crash reports: {total_recent_crashes} recent, {total_all_crashes} total"
                    ),
                    description=(
                        f"Found {total_recent_crashes} crash reports in the last 7 days "
                        f"(total: {total_all_crashes}). "
                        f"Top 5 most-crashing apps: {top_crashers_str}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "crash_summary",
                        "total_recent": total_recent_crashes,
                        "total_all": total_all_crashes,
                        "top_crashers": top_crashers,
                    },
                )
            )

        # Warning: unstable apps
        for app, count in unstable_apps:
            origin = origin_by_app.get(app, "other")
            findings.append(
                Finding(
                    title=f"{app} keeps crashing ({count} times in 7 days)",
                    description=(
                        f"{app} has stopped working {count} times in the last week. This "
                        "usually means it has a bug or needs an update.\n\n"
                        "What to do: "
                        + self._advice_for(app, origin)
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "unstable_app",
                        "app_name": app,
                        "crash_count": count,
                        "origin": origin,
                    },
                )
            )

        # Warning: system process crashes (core processes once; other system
        # helpers only when they keep crashing)
        sys_counts = {}
        for app, _ in system_process_crashes:
            sys_counts[app] = sys_counts.get(app, 0) + 1
        repeated_system = {
            app for app, n in sys_counts.items()
            if app in self.CORE_SYSTEM_PROCESSES or n >= self.SYSTEM_CRASH_THRESHOLD
        }
        if repeated_system:
            system_apps_unique = repeated_system
            findings.append(
                Finding(
                    title=(
                        f"System processes are crashing: {', '.join(sorted(system_apps_unique))}"
                    ),
                    description=(
                        f"Parts of macOS itself ({', '.join(sorted(system_apps_unique))}) "
                        "are crashing. This can point to a problem with the operating "
                        "system, such as a failed update, or sometimes to a hardware "
                        "problem.\n\n"
                        "What to do: Open Disk Utility (search 'Disk Utility' in Spotlight) "
                        "and run First Aid on your startup disk. If crashes continue, "
                        "consider backing up your data and contacting Apple Support for "
                        "a system repair."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "system_crashes",
                        "system_apps": list(system_apps_unique),
                    },
                )
            )

        # Warning: memory-related crashes
        if memory_crash_apps:
            memory_apps_str = ", ".join([f"{app} ({count})" for app, count in memory_crash_apps])
            findings.append(
                Finding(
                    title=f"Apps are crashing due to memory errors: {memory_apps_str}",
                    description=(
                        f"These apps ({memory_apps_str}) are crashing because they tried "
                        "to use memory incorrectly (EXC_BAD_ACCESS). This often points to a bug in the "
                        "app or a problem with your Mac’s physical memory (RAM).\n\n"
                        "What to do: Restart your Mac to clear temporary memory issues. "
                        "If specific apps keep crashing, update them. If many apps crash, "
                        "run Apple Diagnostics: shut down, then on Apple silicon hold the "
                        "power button and press Command-D at the startup options; on an "
                        "Intel Mac hold D while it starts."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "memory_crashes",
                        "affected_apps": memory_crash_apps,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "no_crashes":
                actions.append(
                    Action(
                        title="System is stable",
                        description=(
                            "No crash reports detected. Continue monitoring system stability. "
                            "Crash reports will accumulate over time as applications are used."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "crash_summary":
                actions.append(
                    Action(
                        title="Crash report review completed",
                        description=(
                            "Crash report analysis complete. Review the findings above for any "
                            "unstable apps or system issues. Check individual app stability and "
                            "consider updates or reinstalls for frequently crashing applications."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "unstable_app":
                app_name = finding.data.get("app_name")
                crash_count = finding.data.get("crash_count")
                actions.append(
                    Action(
                        title=f"Remediate unstable app: {app_name}",
                        description=(
                            f"Application '{app_name}' has crashed {crash_count} times in 7 days. "
                            f"Recommended steps:\n"
                            f"1. Update {app_name} to the latest version (from where you got it: App Store, the developer's website, or Homebrew with `brew upgrade`)\n"
                            f"2. If crashes continue, reinstall it the same way you installed it\n"
                            f"3. Check if {app_name} is compatible with your macOS version\n"
                            f"4. Report the issue to the app developer with crash details\n"
                            f"Crash reports can be found in ~/Library/Logs/DiagnosticReports/"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "system_crashes":
                system_apps = finding.data.get("system_apps", [])
                actions.append(
                    Action(
                        title="Investigate system process crashes",
                        description=(
                            f"System processes are crashing: {', '.join(system_apps)}. "
                            "This is a more serious issue than individual app crashes. "
                            "Recommended steps:\n"
                            "1. Run Disk Utility First Aid to check for filesystem issues\n"
                            "2. Restart the Mac and see if crashes continue\n"
                            "3. Check System Settings > General > Software Update for OS updates\n"
                            "4. If the issue persists, consider backing up and reinstalling macOS\n"
                            "5. If crashes continue after OS reinstall, hardware diagnostics may be needed"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "memory_crashes":
                affected_apps = finding.data.get("affected_apps", [])
                actions.append(
                    Action(
                        title="Investigate memory-related crashes",
                        description=(
                            f"Memory-related crashes detected: {', '.join([app for app, _ in affected_apps])}. "
                            "EXC_BAD_ACCESS errors may indicate RAM issues. "
                            "Recommended steps:\n"
                            "1. Run Apple Diagnostics or Memory Diagnostics:\n"
                            "   - Restart Mac and hold D (or Cmd+Option+D for remote diagnostics)\n"
                            "2. Update all affected applications to the latest versions\n"
                            "3. Restart the Mac and monitor if crashes stop\n"
                            "4. If crashes persist, contact Apple Support to check for hardware issues"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _scan_crash_files(self, diagnostic_dir: Path) -> list[Path]:
        """Scan diagnostic reports directory for crash and IPS files."""
        crash_files = []

        if not diagnostic_dir.exists():
            return crash_files

        try:
            crash_files.extend(diagnostic_dir.glob("*.crash"))
            crash_files.extend(diagnostic_dir.glob("*.ips"))
            return sorted(crash_files, key=lambda p: p.stat().st_mtime, reverse=True)
        except (OSError, PermissionError):
            self._scan_error = True
            return []

    @staticmethod
    def _origin(exe_path: str) -> str:
        if exe_path.startswith(("/opt/homebrew/", "/usr/local/Cellar/", "/usr/local/opt/", "/usr/local/bin/")):
            return "homebrew"
        if exe_path.startswith(("/Applications/", "/System/Applications/")) or ".app/" in exe_path:
            return "app"
        return "other"

    @staticmethod
    def _advice_for(app: str, origin: str) -> str:
        if origin == "homebrew":
            return (
                f"{app} is a command-line tool installed with Homebrew, not "
                "a regular app. Open Terminal and run `brew upgrade` to "
                "update it. If it keeps crashing, ask whoever uses it (or the project "
                "that makes it) for help; do not delete anything you didn't install."
            )
        if origin == "app":
            return (
                f"Check for an update to {app} (in the App Store if you "
                "got it there, otherwise from the developer's website or the app's own "
                "update menu). If it is up to date, quit and reopen it. If it keeps "
                "crashing, reinstall it the way you installed it."
            )
        return (
            f"Update {app} if you know where it came from. If you don't "
            "recognize it, look it up before changing anything."
        )

    def _parse_crash_files(self, crash_files: list[Path]) -> list[dict]:
        """Parse crash files and extract relevant information."""
        crashes = []

        for file_path in crash_files:
            try:
                crash_info = self._parse_single_crash_file(file_path)
                if crash_info:
                    crashes.append(crash_info)
            except (OSError, PermissionError, ValueError):
                pass

        return crashes

    def _parse_single_crash_file(self, file_path: Path) -> dict | None:
        """Parse a single crash file and extract app name, timestamp, crash reason."""
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except (OSError, PermissionError):
            return None

        # Extract timestamp from file modification time
        try:
            mtime = datetime.fromtimestamp(file_path.stat().st_mtime)
        except (OSError, ValueError):
            mtime = datetime.now()

        # Extract app name from filename ("AppName-2024-01-15-123456.ips"). The
        # name can contain underscores: chrome_crashpad_handler is not "chrome".
        app_name = crash_report_app_name(file_path)

        # Extract exception type/crash reason
        crash_reason = self._extract_crash_reason(content)

        # Check if it's a system process
        is_system = self._is_system_process(app_name, content)

        exe_path, _ident = self._extract_path_and_identifier(content)
        return {
            "file_path": str(file_path),
            "exe_path": exe_path,
            "app_name": app_name,
            "timestamp": mtime,
            "crash_reason": crash_reason,
            "is_system_process": is_system,
        }

    def _extract_crash_reason(self, content: str) -> str:
        """Extract the exception type from crash file content."""
        # .ips reports are two JSON documents; the exception is body["exception"]["type"]
        _head, body = self._split_ips(content)
        if body:
            etype = (body.get("exception") or {}).get("type")
            if etype:
                return str(etype)

        # Look for "Exception Type: XXXX" pattern
        exception_match = re.search(r"Exception Type:\s*(\w+)", content)
        if exception_match:
            return exception_match.group(1)

        # Look for "Exception Type:" without capturing
        if "Exception Type:" in content:
            lines = content.split("\n")
            for i, line in enumerate(lines):
                if "Exception Type:" in line:
                    parts = line.split(":", 1)
                    if len(parts) > 1:
                        return parts[1].strip()

        # Look for common crash codes
        for code in ["SIGKILL", "SIGABRT", "SIGSEGV", "SIGBUS", "EXC_BAD_ACCESS"]:
            if code in content:
                return code

        return "Unknown"

    @staticmethod
    def _split_ips(content: str):
        """(header, body) dicts of an .ips report, or (None, None) for old text reports."""
        if not content.lstrip().startswith("{"):
            return None, None
        head_line, _, rest = content.partition("\n")
        try:
            return json.loads(head_line), json.loads(rest)
        except ValueError:
            return None, None

    def _extract_path_and_identifier(self, content: str) -> tuple[str, str]:
        head, body = self._split_ips(content)
        if body:
            ident = (body.get("bundleInfo") or {}).get("CFBundleIdentifier") or (head or {}).get("bundleID") or ""
            return body.get("procPath", "") or "", ident
        path = re.search(r"^Path:\s+(.+)$", content, re.M)
        ident = re.search(r"^Identifier:\s+(\S+)", content, re.M)
        return (path.group(1).strip() if path else ""), (ident.group(1) if ident else "")

    def _is_system_process(self, app_name: str, content: str) -> bool:
        """True if the crashed program belongs to macOS.

        Decided by where it lives (/System, /usr/libexec, ...) or its com.apple.
        identifier, never by looking for a name inside another name (that
        called Docker "Dock" and Mailspring "Mail").
        """
        if app_name in self.CORE_SYSTEM_PROCESSES:
            return True
        path, ident = self._extract_path_and_identifier(content)
        if ident.startswith("com.apple."):
            return True
        if path.startswith(("/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/Library/Apple/")):
            return True
        return False
