import re
import subprocess
from datetime import datetime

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


# More than this many brief background wakes a day is unusually busy; a Mac on
# power with Power Nap or Time Machine on routinely does a few dozen.
_DARKWAKE_PER_DAY_WARNING = 150

_LOG_LINE = re.compile(
    r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4}) (Wake|DarkWake)\s+((?:Dark)?Wake (?:from|to) .*)$"
)
_ASSERTION_LINE = re.compile(
    r"^pid \d+\((?P<process>.+?)\): \[0x[0-9a-fA-F]+\] \d+:\d\d:\d\d "
    r"(?P<type>\w+) named:"
)
_SLEEP_PREVENTING = ("PreventUserIdle", "PreventSystemSleep", "NoIdleSleep", "NoDisplaySleep")
_SCHED_LINE = re.compile(r"^\[\d+\]\s+(\w+)\s+at\s+(\d\d/\d\d/\d{4} \d\d:\d\d:\d\d)")


def _now() -> datetime:
    return datetime.now()


class Module(ModuleBase):
    name = "sleep_wake_issues"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "3s"

    emits_codes = ["integrity.sleep_wake_issues.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get recent wake reasons
        wake_log = self._get_wake_log()
        wake_events = self._parse_wake_log(wake_log) if wake_log else []
        if not wake_events:
            findings.append(
                Finding(
                    title="Couldn't read this Mac's wake history",
                    description=(
                        "This Mac's power log could not be read or held no wake "
                        "events, so why it wakes was not checked. That is not the "
                        "same as it waking normally."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.sleep_wake_issues.couldnt_check",
                    data={"check": "couldnt_check"},
                )
            )

        # Brief background (DarkWake) wakes: report the count over the period the
        # log covers, and warn only when the rate is far above normal.
        darkwakes = [e for e in wake_events if e["kind"] == "DarkWake"]
        if darkwakes:
            first, last = darkwakes[0]["when"], darkwakes[-1]["when"]
            days = max((last - first).total_seconds() / 86400, 1.0)
            per_day = len(darkwakes) / days
            busy = per_day > _DARKWAKE_PER_DAY_WARNING
            findings.append(
                Finding(
                    title=(
                        f"Your Mac woke briefly in the background {len(darkwakes)} times "
                        f"between {first:%b %d} and {last:%b %d}"
                    ),
                    description=(
                        f"The power log shows {len(darkwakes)} short background wakes "
                        f"between {first:%b %d} and {last:%b %d} "
                        f"(about {per_day:.0f} a day). Macs do this to check mail, back "
                        "up, and keep notifications arriving, so some are normal."
                        + (
                            " This is a lot, and can drain the battery faster than expected."
                            "\n\nWhat to do: Open System Settings > General > Login Items & "
                            "Extensions and turn off background apps you don't recognize "
                            "or need."
                            if busy
                            else ""
                        )
                    ),
                    severity=Severity.WARNING if busy else Severity.INFO,
                    category=self.category,
                    data={
                        "check": "darkwake_events",
                        "darkwake_count": len(darkwakes),
                        "per_day": round(per_day),
                    },
                )
            )

        # Get sleep prevention assertions
        assertions = self._get_assertions()
        if assertions:
            names = ", ".join(
                f"{a['process']} ({a['type']})" for a in assertions
            )
            findings.append(
                Finding(
                    title="Something is keeping your Mac awake right now",
                    description=(
                        f"These programs are asking your Mac not to sleep: {names}. "
                        "That is normal while audio or video plays, a download or "
                        "backup runs, or a tool like caffeinate is running. If your "
                        "Mac stays awake when you expect it to sleep, quit the app "
                        "you don't need.\n\n"
                        "What to do: Look for the app by name in Activity Monitor, or "
                        "check System Settings > Battery for what is using energy."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "assertions", "assertions": assertions},
                )
            )

        # Check Bluetooth wake status
        bt_wake_enabled = self._is_bluetooth_wake_enabled()
        if bt_wake_enabled:
            findings.append(
                Finding(
                    title="Bluetooth devices can wake your Mac from sleep",
                    description=(
                        "Your Mac is set to wake up when it detects Bluetooth activity, "
                        "such as when you move a wireless mouse or type on a keyboard. If "
                        "your Mac turns on unexpectedly, this is the likely cause.\n\n"
                        "What to do: Nothing, unless that bothers you. Then search System "
                        "Settings for 'wake' and turn off 'Allow Bluetooth devices to "
                        "wake this computer'."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "bluetooth_wake", "enabled": True},
                )
            )

        # Get scheduled wake events
        scheduled_events = self._get_scheduled_events()
        if scheduled_events:
            findings.append(
                Finding(
                    title=f"Planned wake-ups: {len(scheduled_events)}",
                    description=(
                        f"Your Mac has {len(scheduled_events)} wake-up(s) planned for later. "
                        f"Next: {'; '.join(scheduled_events[:3])}{'...' if len(scheduled_events) > 3 else ''}. "
                        "Apps and macOS use these to run tasks at set times."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "scheduled_events",
                        "scheduled_count": len(scheduled_events),
                        "events": scheduled_events,
                    },
                )
            )

        # Report recent wake reasons summary
        if wake_events:
            recent = [
                f"{e['when']:%Y-%m-%d %H:%M} {e['text']}" for e in reversed(wake_events[-20:])
            ]
            wake_summary = self._format_wake_summary(recent, len(wake_events))
            findings.append(
                Finding(
                    title="Why your Mac woke up recently",
                    description=wake_summary,
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "wake_reasons",
                        "total_wakes": len(wake_events),
                        "wake_reasons": recent,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "darkwake_events":
                actions.append(
                    Action(
                        title="Reduce DarkWake events",
                        description=(
                            "To reduce DarkWake events:\n"
                            "1. Check System Settings > General > Login Items > Allow\n"
                            "2. Remove apps that don't need to launch at login\n"
                            "3. Disable Power Nap: sudo pmset -a powernap 0\n"
                            "4. Check for scheduled tasks in Automator or cron\n"
                            "5. Disable Time Machine backups while sleeping: "
                            "System Settings > General > Time Machine > Options"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "assertions":
                assertions = ", ".join(
                    f"{a['process']} ({a['type']})" for a in finding.data.get("assertions", [])
                )
                actions.append(
                    Action(
                        title="Address sleep prevention assertions",
                        description=(
                            f"Active assertions preventing sleep: {assertions}\n"
                            "These are usually set by running applications. To resolve:\n"
                            "1. Identify which app is preventing sleep (check Activity Monitor)\n"
                            "2. Quit the application if not needed\n"
                            "3. Check System Settings for background app activity permissions\n"
                            "4. Consider disabling the app's background activity privileges"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "bluetooth_wake":
                actions.append(
                    Action(
                        title="Disable Bluetooth wake",
                        description=(
                            "To stop Bluetooth devices waking this Mac, open System "
                            "Settings > Bluetooth > Advanced and turn off 'Allow "
                            "Bluetooth devices to wake this computer'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "scheduled_events":
                events = finding.data.get("events", [])
                actions.append(
                    Action(
                        title="Review scheduled wake events",
                        description=(
                            f"Found {len(events)} scheduled wake event(s):\n"
                            + "\n".join(events[:5])
                            + ("\n..." if len(events) > 5 else "")
                            + "\n\nTo view all: pmset -g sched\n"
                            "To remove a specific event: sudo pmset repeat cancel"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "wake_reasons":
                actions.append(
                    Action(
                        title="Recent wake reasons report",
                        description=finding.description,
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        data=finding.data,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_wake_log(self) -> str:
        """Get the power log (`pmset -g log`); empty when it could not be read."""
        try:
            result = subprocess.run(
                ["pmset", "-g", "log"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            return result.stdout if result.returncode == 0 else ""
        except (subprocess.SubprocessError, OSError):
            return ""

    def _get_assertions(self) -> list[dict]:
        """Programs currently holding a sleep-preventing assertion."""
        try:
            result = subprocess.run(
                ["pmset", "-g", "assertions"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                return self._parse_assertions(result.stdout)
            return []
        except (subprocess.SubprocessError, OSError):
            return []

    def _get_scheduled_events(self) -> list:
        """Get scheduled wake events."""
        try:
            result = subprocess.run(
                ["pmset", "-g", "sched"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                return self._parse_scheduled_events(result.stdout)
            return []
        except (subprocess.SubprocessError, OSError):
            return []

    def _is_bluetooth_wake_enabled(self) -> bool:
        """True only when the Bluetooth preferences explicitly turn wake on.

        macOS 26's preferences carry no wake key at all, so "not found" and
        "could not read" are both treated as "nothing to report", never as on.
        """
        try:
            result = subprocess.run(
                ["defaults", "read", "/Library/Preferences/com.apple.Bluetooth"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.SubprocessError, OSError):
            return False
        if result.returncode != 0:
            return False
        return bool(re.search(r"(?im)^\s*\w*wake\w*\s*=\s*1\s*;", result.stdout))

    def _parse_assertions(self, output: str) -> list[dict]:
        """Programs listed under "Listed by owning process" that hold a
        sleep-preventing assertion, once per program and type."""
        found: list[dict] = []
        seen: set[tuple[str, str]] = set()
        for line in output.splitlines():
            match = _ASSERTION_LINE.match(line.strip())
            if not match:
                continue
            kind = match.group("type")
            if not kind.startswith(_SLEEP_PREVENTING):
                continue
            key = (match.group("process"), kind)
            if key in seen:
                continue
            seen.add(key)
            found.append({"process": key[0], "type": kind})
        return found

    def _parse_scheduled_events(self, output: str) -> list:
        """Wake-ups still ahead of us in `pmset -g sched`.

        Lines look like ``[0]  wake at 10/18/2026 14:12:09 by '...'``; the
        "Scheduled power events:" header is not an event and past events are
        not planned any more.
        """
        events = []
        now = _now()
        for line in output.splitlines():
            line = line.strip()
            match = _SCHED_LINE.match(line)
            if not match or match.group(1).lower() not in ("wake", "poweron"):
                continue
            try:
                when = datetime.strptime(match.group(2), "%m/%d/%Y %H:%M:%S")
            except ValueError:
                continue
            if when >= now:
                events.append(line)
        return events

    def _parse_wake_log(self, output: str) -> list[dict]:
        """Wake and DarkWake entries from `pmset -g log`, oldest first.

        Real lines: ``2026-10-17 04:33:03 -0700 DarkWake  <tab>DarkWake from
        Deep Idle [CDNP] : due to ...``. The event type is the 4th field, which
        is how a DarkWake is told apart from a full Wake.
        """
        events = []
        for raw in output.splitlines():
            match = _LOG_LINE.match(raw.strip())
            if not match:
                continue
            try:
                when = datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S %z")
            except ValueError:
                continue
            text = re.sub(r"\s+", " ", match.group(3)).strip()
            events.append({"when": when, "kind": match.group(2), "text": text[:200]})
        return events

    def _format_wake_summary(self, recent: list, total: int) -> str:
        """Format the most recent wake events into a readable summary."""
        lines = [f"The {len(recent)} latest of {total} wake event(s) in the power log (newest first):"]
        for reason in recent[:10]:
            lines.append(f"  - {reason}")
        if len(recent) > 10:
            lines.append(f"  ... and {len(recent) - 10} more")
        lines.append("\nRun 'pmset -g log' for full details.")
        return "\n".join(lines)
