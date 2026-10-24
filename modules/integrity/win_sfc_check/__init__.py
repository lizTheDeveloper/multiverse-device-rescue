import json
import re
import subprocess
from datetime import datetime, timedelta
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
    name = "win_sfc_check"
    category = "integrity"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "30s"

    emits_codes = ["integrity.win_sfc_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check CBS.log for SFC results
        cbs_results = self._get_cbs_log_results()
        if cbs_results is None:
            findings.append(
                Finding(
                    title="We couldn't read your system file log",
                    description=(
                        "We tried to read a Windows log file (C:\\Windows\\Logs\\CBS\\CBS.log) "
                        "to see what the last System File Checker run found, but it could not "
                        "be opened (this usually needs administrator rights). Because we "
                        "couldn't read the log, we don't know if your system files are okay "
                        "or not. This is not the same as everything being fine.\n\n"
                        "What to do: Run the checkup again as an administrator. On Windows, "
                        "right-click the app and select 'Run as administrator'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.win_sfc_check.couldnt_check",
                    data={"check": "cbs_log_failed"},
                )
            )
            pending_ops = self._get_pending_file_operations()
            if pending_ops is None:
                return CheckResult(
                    module_name=self.name,
                    supported=False,
                    unsupported_reason=(
                        "The System File Checker log and the pending-update list could "
                        "not be read, so nothing was checked."
                    ),
                )
            if pending_ops.get("pending_count", 0) > 0:
                findings.append(self._pending_finding(pending_ops["pending_count"]))
            return CheckResult(module_name=self.name, findings=findings)

        # Check for corrupted files that couldn't be repaired
        if cbs_results.get("cannot_repair_count", 0) > 0:
            cannot_repair = cbs_results.get("cannot_repair_count", 0)
            corrupted_files = cbs_results.get("cannot_repair_files", [])
            file_list = ", ".join(corrupted_files[:3])
            if len(corrupted_files) > 3:
                file_list += f", +{len(corrupted_files) - 3} more"

            when = (
                f" (on {cbs_results['last_scan_date']})" if cbs_results.get("last_scan_date") else ""
            )
            findings.append(
                Finding(
                    title=(
                        f"Windows found {cannot_repair} broken system files it couldn't fix"
                    ),
                    description=(
                        f"The last System File Checker run{when} found {cannot_repair} damaged "
                        "files that Windows wasn't able to repair automatically. "
                        f"The affected files include: {file_list}. This can cause your "
                        "computer to crash, show blue screens, or have features stop "
                        "working.\n\n"
                        "What to do: Open an elevated Command Prompt (search 'cmd', right-click, "
                        "'Run as administrator') and type: sfc /scannow. If that doesn't "
                        "fix it, type: DISM /Online /Cleanup-Image /RestoreHealth and "
                        "restart your computer."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "cannot_repair",
                        "count": cannot_repair,
                        "files": corrupted_files,
                    },
                )
            )

        # Check for successfully repaired files
        if cbs_results.get("repaired_count", 0) > 0:
            repaired = cbs_results.get("repaired_count", 0)
            findings.append(
                Finding(
                    title=f"Windows fixed {repaired} broken system files",
                    description=(
                        f"The last System File Checker run found {repaired} damaged files "
                        "and repaired them automatically. That is good news: the files "
                        "are fixed now.\n\n"
                        "What to do: Nothing right now. Just keep using your computer "
                        "normally. If you start seeing crashes or errors, run the checkup "
                        "again."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "repaired",
                        "count": repaired,
                    },
                )
            )

        # Check for pending file rename operations (reboot needed)
        pending_ops = self._get_pending_file_operations()
        if pending_ops and pending_ops.get("pending_count", 0) > 0:
            findings.append(self._pending_finding(pending_ops["pending_count"]))

        # Check if SFC has been run recently
        if cbs_results.get("last_scan_age_days") is not None:
            last_scan_age = cbs_results.get("last_scan_age_days", 0)
            if last_scan_age > 90:
                findings.append(
                    Finding(
                        title=f"Your last system file check was {last_scan_age} days ago",
                        description=(
                            f"The System File Checker last ran {last_scan_age} days ago. "
                            "Windows never runs it by itself, so that is normal; "
                            "run it if the computer is crashing or misbehaving.\n\n"
                            "What to do: Open an elevated Command Prompt (search 'cmd', "
                            "right-click, 'Run as administrator') and type: sfc /scannow. "
                            "Then restart your computer."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "stale_scan",
                            "days_ago": last_scan_age,
                        },
                    )
                )

        # Check if no integrity violations were found
        if (cbs_results.get("cannot_repair_count", 0) == 0 and
            cbs_results.get("repaired_count", 0) == 0):
            if cbs_results.get("scan_found", False):
                findings.append(
                    Finding(
                        title="System file check: no problems found",
                        description=(
                            "The most recent System File Checker run recorded in the log "
                            "reported nothing it could not repair."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "no_violations"},
                    )
                )

        # Add summary info if we have basic scan info
        if findings or cbs_results.get("scan_found", False):
            if not findings:
                # No issues found, add status info
                findings.append(
                    Finding(
                        title="System file check finished",
                        description="System File Checker scan results reviewed.",
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "status_summary"},
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "cannot_repair":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"SFC detected {count} unrepairable corrupted file(s)",
                        description=(
                            f"Windows System File Checker found {count} corrupted system files "
                            "that it could not repair automatically. "
                            "Recommendations: (1) Run 'sfc /scannow' from an elevated Command Prompt "
                            "to attempt repair again. (2) If that fails, use 'DISM /Online /Cleanup-Image /RestoreHealth' "
                            "to restore system files from Windows Update. (3) If corruption persists, "
                            "consider performing an in-place upgrade or clean Windows installation."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "repaired":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"SFC repaired {count} file(s)",
                        description=(
                            f"Windows System File Checker found and successfully repaired {count} corrupted files. "
                            "The system was previously broken but is now fixed. "
                            "Recommendations: (1) Monitor the system for any recurring issues. "
                            "(2) If the same problems recur, there may be underlying hardware or update issues. "
                            "(3) Check Windows Update for any pending updates. "
                            "(4) Monitor system logs for file corruption events."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "pending_operations":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"Pending file operations require reboot",
                        description=(
                            f"There are {count} file(s) scheduled for replacement on the next reboot. "
                            "Recommendations: (1) Save your work and close all applications. "
                            "(2) Restart the system to allow file operations to complete. "
                            "(3) After restart, run SFC again to verify all operations completed successfully."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "stale_scan":
                days_ago = finding.data.get("days_ago", 0)
                actions.append(
                    Action(
                        title=f"SFC last run {days_ago} days ago",
                        description=(
                            f"System File Checker has not been run in {days_ago} days. "
                            "It is recommended to run periodic SFC scans to maintain system integrity. "
                            "How to run: (1) Open Command Prompt as Administrator. "
                            "(2) Type: sfc /scannow "
                            "(3) A full scan typically takes 15-30 minutes. "
                            "(4) The system may require a reboot to complete repairs."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_violations":
                actions.append(
                    Action(
                        title="No system file integrity violations detected",
                        description=(
                            "The most recent SFC scan found no corrupted or damaged system files. "
                            "Windows system file integrity is healthy. "
                            "Recommendations: (1) Continue with regular system maintenance. "
                            "(2) Keep Windows Update current. "
                            "(3) Run SFC periodically (quarterly or after major updates)."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "cbs_log_failed":
                actions.append(
                    Action(
                        title="Unable to read CBS.log",
                        description=(
                            "Could not access the CBS log file. "
                            "Recommendations: (1) Run this diagnostic as Administrator. "
                            "(2) Verify the file exists at C:\\Windows\\Logs\\CBS\\CBS.log. "
                            "(3) If the file is missing, run 'sfc /scannow' to initialize SFC logging."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "status_summary":
                actions.append(
                    Action(
                        title="SFC status check complete",
                        description=(
                            "System File Checker status reviewed. "
                            "No immediate concerns detected. Continue regular system maintenance."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _pending_finding(self, count: int) -> Finding:
        return Finding(
            title=f"Windows is waiting to finish an update ({count} file operations)",
            description=(
                f"Windows has {count} file operations queued that only run at the "
                "next restart. This usually happens after Windows Update or after "
                "installing software.\n\n"
                "What to do: Restart your computer when it is convenient. This "
                "will let Windows finish."
            ),
            severity=Severity.INFO,
            category=self.category,
            data={"check": "pending_operations", "count": count},
        )

    def _get_cbs_log_results(self) -> Optional[dict]:
        """Read the System File Checker ([SR]) lines from CBS.log; None if it can't be read."""
        ps_cmd = (
            "Select-String -Path 'C:\\Windows\\Logs\\CBS\\CBS.log' -ErrorAction Stop "
            "-Pattern '\\[SR\\] (Cannot repair member file|Repairing corrupted file|"
            "Verify complete|Repair complete|Beginning Verify and Repair)' | "
            "ForEach-Object { $_.Line }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=180,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            return None
        return _parse_cbs_results(result.stdout)

    def _get_pending_file_operations(self) -> Optional[dict]:
        """Count queued PendingFileRenameOperations (REG_MULTI_SZ source/target pairs)."""
        try:
            result = subprocess.run(
                [
                    "reg",
                    "query",
                    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager",
                    "/v",
                    "PendingFileRenameOperations",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, TimeoutError):
            return None
        if result.returncode != 0:
            # reg exits 1 when the value does not exist, which is the usual case
            return {"pending_count": 0}
        # reg prints the whole multi-string on one line, entries separated by a literal "\0"
        m = re.search(r"PendingFileRenameOperations\s+REG_MULTI_SZ\s+(.*)", result.stdout)
        if not m:
            return {"pending_count": 0}
        tokens = m.group(1).strip().split("\\0")
        # tokens alternate source, destination; a delete has an empty destination
        operations = [tokens[i] for i in range(0, len(tokens), 2) if tokens[i].strip()]
        return {"pending_count": len(operations)}


_SR_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})")


def _sr_time(line: str):
    m = _SR_TIME.match(line.strip())
    if not m:
        return None
    try:
        return datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _parse_cbs_results(output: str) -> dict:
    r"""Parse the [SR] lines of the most recent System File Checker run.

    Real CBS.log lines (one per line)::

        2026-10-22 10:15:12, Info   CSI   00000001 [SR] Beginning Verify and Repair transaction
        2026-10-22 10:16:40, Info   CSI   00000a2f [SR] Cannot repair member file [l:20]'foo.dll' of Microsoft-Windows-X, ...
        2026-10-22 10:17:03, Info   CSI   00000b10 [SR] Repairing corrupted file \\?\C:\Windows\...\bar.dll from store
        2026-10-22 10:20:01, Info   CSI   00000c00 [SR] Verify complete

    Only lines after the last "Beginning Verify and Repair" belong to the latest
    run. "scan_found" is False when the log holds no run at all.
    """
    results = {
        "cannot_repair_count": 0,
        "cannot_repair_files": [],
        "repaired_count": 0,
        "no_violations_found": False,
        "scan_found": False,
        "last_scan_age_days": None,
        "last_scan_date": None,
    }
    lines = [ln.rstrip() for ln in output.splitlines() if "[SR]" in ln]
    if not lines:
        return results

    # sfc writes "Beginning Verify and Repair transaction" once per batch of ~100
    # components, so one run has many such markers. The latest run is every [SR] line
    # back from the end until a gap of more than 30 minutes.
    block = [lines[-1]]
    prev = _sr_time(lines[-1])
    for ln in reversed(lines[:-1]):
        cur = _sr_time(ln)
        if prev is not None and cur is not None and (prev - cur) > timedelta(minutes=30):
            break
        block.insert(0, ln)
        if cur is not None:
            prev = cur

    cannot = []
    repaired = []
    for ln in block:
        m = re.search(r"Cannot repair member file \[l:\d+\]'([^']+)'", ln)
        if m and m.group(1) not in cannot:
            cannot.append(m.group(1))
        m = re.search(r"Repairing corrupted file (.+?)(?: from store)?$", ln)
        if m:
            name = re.sub(r"^(\\\\\?\\|\\\?\?\\)", "", m.group(1).strip())
            if name not in repaired:
                repaired.append(name)

    results["cannot_repair_count"] = len(cannot)
    results["cannot_repair_files"] = cannot
    results["repaired_count"] = len(repaired)
    results["scan_found"] = True
    results["no_violations_found"] = not cannot and not repaired

    last_time = None
    for ln in reversed(block):
        t = _SR_TIME.match(ln.strip())
        if t:
            last_time = t
            break
    if last_time:
        try:
            when = datetime.strptime(f"{last_time.group(1)} {last_time.group(2)}", "%Y-%m-%d %H:%M:%S")
            results["last_scan_age_days"] = max(0, (datetime.now() - when).days)
            results["last_scan_date"] = last_time.group(1)
        except ValueError:
            pass
    return results
