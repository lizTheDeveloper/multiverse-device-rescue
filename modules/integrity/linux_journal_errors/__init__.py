"""Read the system journal for the errors that predict hardware failure.

The journal is where a Linux machine writes down what went wrong, and almost
nobody reads it. That matters most for the small number of messages that are
early warnings rather than noise:

- **Storage I/O errors and SMART warnings.** A drive that has started throwing
  read errors is often weeks from failing outright, and those weeks are the
  entire window in which a backup can still be taken.
- **Memory errors (EDAC/MCE).** Bad RAM corrupts data silently — files written
  during the corruption are wrong on disk, and no filesystem check will find
  it, because the data was already wrong when it arrived.
- **Filesystem errors and read-only remounts.** ext4 remounts read-only when it
  detects corruption. The machine keeps running and silently stops saving.
- **Out-of-memory kills.** The kernel picking processes to kill explains
  "things randomly close" better than any other single signal.
- **Repeated segfaults** in one program, which distinguishes "that app is
  broken" from "this machine is broken".

Everything else in the journal is left alone. A tool that reported every
priority-3 message would produce hundreds of findings on a healthy desktop and
teach the reader to ignore all of them.
"""

import re
from collections import Counter
from dataclasses import dataclass

from rescue.command import run
from rescue.models import (
    Action,
    ActionKind,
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

_TIMEOUT = 30.0

@dataclass(frozen=True)
class _Signal:
    """One class of journal message worth reporting.

    The finding code is spelled out here as a literal rather than derived from
    ``key``. Building it with an f-string would make it invisible to the
    emits_codes consistency gate, which exists so every code a module can emit
    is statically discoverable — that is what powers the remediation catalog.
    """

    key: str
    pattern: re.Pattern[str]
    severity: Severity
    label: str
    code: str


# Ordered: the first pattern that matches a line classifies it, so the more
# specific hardware signals come before the generic ones.
_SIGNALS: list[_Signal] = [
    _Signal(
        key="storage_io_error",
        pattern=re.compile(
            r"(?i)\b(i/o error|blk_update_request|medium error|unrecovered read error|"
            r"failed command: (read|write) fpdma|ata\d+\.\d+: exception emask)\b"
        ),
        severity=Severity.CRITICAL,
        label="storage read/write errors",
        code="integrity.linux_journal_errors.storage_io_error",
    ),
    _Signal(
        key="smart_failure",
        pattern=re.compile(
            r"(?i)\b(smart error|failure prediction|reallocated_sector|pending sector)\b"
        ),
        severity=Severity.CRITICAL,
        label="drive self-monitoring warnings",
        code="integrity.linux_journal_errors.smart_failure",
    ),
    _Signal(
        key="memory_error",
        pattern=re.compile(r"(?i)\b(edac|machine check|mce:|hardware error)\b"),
        severity=Severity.CRITICAL,
        label="memory or CPU hardware errors",
        code="integrity.linux_journal_errors.memory_error",
    ),
    _Signal(
        key="filesystem_error",
        pattern=re.compile(
            r"(?i)(ext4-fs error|xfs .*(corruption|internal error)|btrfs.*(checksum|csum) "
            r"(error|failed)|remounting filesystem read-only|journal has aborted)"
        ),
        severity=Severity.CRITICAL,
        label="filesystem corruption",
        code="integrity.linux_journal_errors.filesystem_error",
    ),
    _Signal(
        key="oom_kill",
        # One kill logs several lines (the "oom-kill:" constraint line, the reaper, ...);
        # only the line naming the killed process counts as one event.
        pattern=re.compile(r"(?i)(out of memory: kill(ed)? process|killed process \d+ \()"),
        severity=Severity.WARNING,
        label="out-of-memory kills",
        code="integrity.linux_journal_errors.oom_kill",
    ),
    _Signal(
        key="segfault",
        pattern=re.compile(r"(?i)(segfault at|general protection fault|traps: )"),
        severity=Severity.WARNING,
        label="program crashes",
        code="integrity.linux_journal_errors.segfault",
    ),
]

# Journal lines that look like hardware trouble but are not about this machine's
# RAM or main drives: PCIe link noise (AER), and removable/virtual devices.
_IGNORE = re.compile(
    r"(?i)(pcieport|\bAER:|pcie bus error|\bdev (sr\d+|fd\d+|loop\d+|zram\d+|nbd\d+)\b)"
)

# Kernel crash messages are logged at info level (priority 6), below the priority
# filter used for everything else, so they are read separately.
_CRASH_GREP = "segfault at|general protection fault|traps: "

# A single segfault is an application bug; a pile of them in one week is a
# pattern worth reporting.
_SEGFAULT_MIN = 3


class Module(ModuleBase):
    name = "linux_journal_errors"
    category = "integrity"
    platforms = [Platform.LINUX]
    risk_level = RiskLevel.SAFE
    priority = 83
    depends_on = []
    estimated_duration = "30s"

    emits_codes = [
        "integrity.linux_journal_errors.storage_io_error",
        "integrity.linux_journal_errors.smart_failure",
        "integrity.linux_journal_errors.memory_error",
        "integrity.linux_journal_errors.filesystem_error",
        "integrity.linux_journal_errors.oom_kill",
        "integrity.linux_journal_errors.segfault",
        "integrity.linux_journal_errors.couldnt_check",
    ]

    # How far back to read, and how many lines to accept. The journal on a
    # long-running machine is large; both bounds keep this from becoming the
    # slowest check in a scan.
    since: str = "7 days ago"
    max_lines: int = 5000

    def check(self, profile: SystemProfile) -> CheckResult:
        if profile.platform is not Platform.LINUX:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "This check reads the systemd journal; this host reports "
                    f"{profile.platform.value}."
                ),
            )

        result = run(
            [
                "journalctl",
                "--priority=0..4",
                f"--since={self.since}",
                f"--lines={self.max_lines}",
                "--no-pager",
            ],
            timeout=_TIMEOUT,
        )
        if result.error is not None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "journalctl is not available, so this system does not use the systemd "
                    "journal. Errors would be in /var/log instead."
                ),
            )
        if result.returncode != 0 and not result.stdout.strip():
            # Non-root callers on some distributions cannot read the system
            # journal at all. That is "not checked", not "nothing found".
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "The system journal could not be read by this account. Re-run with "
                    "sudo, or add your user to the 'systemd-journal' group, to include "
                    "system-wide errors."
                ),
            )
        # journalctl prints this hint (it is hidden by --quiet) when the account can only
        # see its own messages: the kernel and system services would be missing.
        if "not seeing messages from other users" in (result.stderr or "").lower():
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "This account can only read its own part of the journal, not the "
                    "kernel and system services, so system errors were not checked. "
                    "Re-run with sudo, or add your user to the 'systemd-journal' group."
                ),
            )

        matches: dict[str, list[str]] = {}
        seen = set()
        for line in result.stdout.splitlines():
            seen.add(line)
            if _IGNORE.search(line):
                continue
            for signal in _SIGNALS:
                if signal.pattern.search(line):
                    matches.setdefault(signal.key, []).append(line.strip()[:300])
                    break

        # Kernel crash lines (info level) need their own read; if the journal here
        # cannot grep, the crash check is simply skipped.
        crash = run(
            [
                "journalctl", "-k", f"--since={self.since}", f"--lines={self.max_lines}",
                "--no-pager", "--quiet", f"--grep={_CRASH_GREP}",
            ],
            timeout=_TIMEOUT,
        )
        crash_unread = not (crash.error is None and crash.returncode == 0)
        if not crash_unread:
            segfault = next(sg for sg in _SIGNALS if sg.key == "segfault")
            for line in crash.stdout.splitlines():
                if line in seen:
                    continue
                if segfault.pattern.search(line):
                    matches.setdefault("segfault", []).append(line.strip()[:300])

        findings: list[Finding] = []
        if crash_unread:
            findings.append(
                Finding(
                    title="Couldn't check for program crashes in the journal",
                    description=(
                        "The part of this check that looks for crashed programs "
                        "(segfaults) could not run, because journalctl on this system "
                        "does not support searching the kernel log that way. Crashes "
                        "were not checked, which is not the same as none."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.linux_journal_errors.couldnt_check",
                    data={"check": "crash_search_unavailable"},
                )
            )
        for signal in _SIGNALS:
            lines = matches.get(signal.key, [])
            if not lines:
                continue
            if signal.key == "segfault" and len(lines) < _SEGFAULT_MIN:
                continue
            findings.append(self._finding(signal, lines))
        return CheckResult(module_name=self.name, findings=findings)

    def _finding(self, signal: _Signal, lines: list[str]) -> Finding:
        explanation = {
            "storage_io_error": (
                "The kernel could not read from or write to a drive. Drives that have "
                "started doing this usually keep working for a while and then do not. "
                "The useful response is to back up now, while it still reads."
            ),
            "smart_failure": (
                "The drive's own self-monitoring is reporting degradation. This is the "
                "earliest warning available and it is worth acting on immediately."
            ),
            "memory_error": (
                "The hardware reported a memory or CPU error. Corrected errors are fixed "
                "on the fly, but a steady stream of them is an early sign of failing RAM; "
                "uncorrected ones can silently corrupt whatever was in memory at the "
                "time, including files being written."
            ),
            "filesystem_error": (
                "The filesystem detected corruption. If it remounted read-only, the "
                "machine is still running but is no longer saving anything, which is "
                "usually discovered hours later when work disappears."
            ),
            "oom_kill": (
                "The kernel ran out of memory and killed running programs to recover. "
                "This is what 'applications close by themselves' looks like from the "
                "system's side."
            ),
            "segfault": (
                "Programs crashed repeatedly. If they are all the same program, that "
                "program is broken; if they are different programs, suspect memory."
            ),
        }[signal.key]
        what_to_do = {
            "storage_io_error": (
                "What to do: copy your important files to an external drive or cloud "
                "storage now, before anything else, then plan to replace the drive."
            ),
            "smart_failure": (
                "What to do: back up your important files now, then replace the drive."
            ),
            "memory_error": (
                "What to do: back up your important files, then restart and run the "
                "Memory Test from the boot menu. Replace any memory that reports errors."
            ),
            "filesystem_error": (
                "What to do: copy your important files to another drive now, then have "
                "the drive and its filesystem checked before you keep using it."
            ),
            "oom_kill": (
                "What to do: close programs you are not using and restart the computer. "
                "If it keeps happening, turn on swap or add more memory."
            ),
            "segfault": (
                "What to do: update the program that keeps crashing. If many different "
                "programs crash, test the memory."
            ),
        }[signal.key]

        counts = Counter(self._normalise(line) for line in lines)
        top = counts.most_common(5)
        sample = "\n".join(f"  [{count}x] {text}" for text, count in top)

        return Finding(
            title=f"{len(lines)} journal entries indicating {signal.label}",
            description=(
                f"{explanation}\n\n{what_to_do}\n\nIn the last {self.since}:\n{sample}"
            ),
            severity=signal.severity,
            category=self.category,
            code=signal.code,
            confidence=0.8,
            data={
                "check": signal.key,
                "count": len(lines),
                "since": self.since,
                "samples": [text for text, _ in top],
            },
        )

    @staticmethod
    def _normalise(line: str) -> str:
        """Strip the timestamp and hostname so repeats of one error group together."""
        parts = line.split(":", 3)
        text = parts[-1].strip() if len(parts) > 1 else line
        # Numbers vary between otherwise identical messages (sector, pid, addr).
        return re.sub(r"\b(0x)?[0-9a-f]{4,}\b|\b\d+\b", "N", text)[:200]

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions: list[Action] = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check in ("storage_io_error", "smart_failure"):
                actions.append(self._guidance(
                    "Back up now, then check the drive",
                    "Order matters here. Copy your data off first — running diagnostics "
                    "on a failing drive can be the thing that finishes it off.\n\n"
                    "  1. Back up anything irreplaceable to another device.\n"
                    "  2. Then look at the drive's own health record:\n"
                    "         sudo smartctl -a /dev/sda      # install smartmontools if needed\n"
                    "     Look at Reallocated_Sector_Ct, Current_Pending_Sector, and\n"
                    "     Offline_Uncorrectable. Any of them climbing means replace it.\n"
                    "  3. Check which filesystem is affected:\n"
                    "         dmesg -T | grep -i 'i/o error'\n\n"
                    "A drive reporting errors is not repairable in software. Plan a "
                    "replacement rather than a fix.",
                    check,
                ))
            elif check == "memory_error":
                actions.append(self._guidance(
                    "Test the memory before trusting this machine with data",
                    "  1. Reboot and run memtest86+ (most distributions offer it in the "
                    "boot menu; otherwise install it). Let it complete at least one full "
                    "pass — errors often appear only after the first few minutes.\n"
                    "  2. If it reports errors and you have more than one module, test "
                    "them one at a time to find the bad one.\n"
                    "  3. Until it is clean, avoid work you cannot afford to have silently "
                    "corrupted — bad RAM writes wrong data to disk without any error.",
                    check,
                ))
            elif check == "filesystem_error":
                actions.append(self._guidance(
                    "Check the filesystem from outside itself",
                    "A filesystem cannot be repaired safely while it is mounted.\n\n"
                    "  1. Confirm whether it went read-only:\n"
                    "         mount | grep ' / '\n"
                    "  2. Back up anything not yet backed up. Do this first.\n"
                    "  3. Boot from a live USB and check the unmounted filesystem:\n"
                    "         sudo fsck -f /dev/sdaX        # ext4\n"
                    "         sudo xfs_repair /dev/sdaX     # xfs\n"
                    "         sudo btrfs check /dev/sdaX    # btrfs (read-only by default)\n"
                    "  4. Repeated corruption on a healthy drive usually means failing "
                    "hardware, not a filesystem bug — check the drive too.",
                    check,
                ))
            elif check == "oom_kill":
                actions.append(self._guidance(
                    "Find what is exhausting memory",
                    "    journalctl -k --since '7 days ago' | grep -i 'killed process'\n"
                    "    systemd-cgtop -m\n\n"
                    "That names both the process the kernel killed and, usually, the one "
                    "that consumed the memory. Options: use less at once, add swap "
                    "(`sudo systemctl status systemd-zram-setup@zram0` on many distros), "
                    "or add RAM. `rescue run linux_memory_pressure --yes` gives the "
                    "current picture.",
                    check,
                ))
            elif check == "segfault":
                actions.append(self._guidance(
                    "Work out whether one program is broken or the machine is",
                    "    journalctl --since '7 days ago' | grep -i segfault\n\n"
                    "All the same program: reinstall or update it, and report the crash "
                    "upstream.\n"
                    "Many different programs: that pattern points at memory or an "
                    "overheating CPU rather than at software. Test memory, and check "
                    "temperatures under load.",
                    check,
                ))
        return FixResult(module_name=self.name, actions=actions)

    def _guidance(self, title: str, description: str, check: str) -> Action:
        return Action(
            title=title,
            description=description,
            risk_level=RiskLevel.SAFE,
            kind=ActionKind.GUIDANCE,
            data={"check": check},
        )
