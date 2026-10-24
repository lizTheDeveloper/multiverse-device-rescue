import json
import re
from pathlib import Path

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
from rescue.runtime import content_file

DATA_FILE = content_file("modules/bloatware/process_scanner/data/known_bloatware.json")
# Categories where the software's own purpose is the harm: scareware extracts
# money through invented problems, and a miner spends the owner's electricity
# on someone else's behalf. Adware and bundled programs are a nuisance and are
# reported as warnings.
CRITICAL_CATEGORIES = {"scareware", "cryptominer"}


class Module(ModuleBase):
    name = "process_scanner"
    category = "bloatware"
    platforms = [Platform.DARWIN, Platform.WIN32, Platform.LINUX]
    risk_level = RiskLevel.MODERATE
    priority = 75
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        known_bloatware = _load_known_bloatware()
        findings = []
        for proc in profile.processes:
            entry = _match_bloatware(proc, known_bloatware)
            if entry is not None:
                severity = (
                    Severity.CRITICAL
                    if entry["category"] in CRITICAL_CATEGORIES
                    else Severity.WARNING
                )
                findings.append(self._make_finding(proc, entry, severity))
        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            pid = finding.data.get("pid")
            name = finding.data.get("bloatware_name", "unknown")
            category = finding.data.get("bloatware_category", "unknown")
            actions.append(
                Action(
                    title=f"Suspicious process detected: {name} (pid {pid})",
                    description=(
                        f"Found {name} (pid {pid}), identified as {category}. "
                        f"This process is suspicious and may impact system performance. "
                        f"Consider terminating this process manually if it is not needed."
                    ),
                    risk_level=RiskLevel.MODERATE,
                    success=True,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    def _make_finding(
        self, proc: ProcessInfo, entry: dict, severity: Severity
    ) -> Finding:
        if entry["category"] in CRITICAL_CATEGORIES:
            advice = (
                "Don't ignore this one. It is not normal software. "
                "Open 'Activity Monitor' (Mac) or 'Task Manager' (Windows), find the "
                "name above and quit it. Then look for the program that installed it "
                "(in Applications or Settings > Apps) and uninstall it the normal way. "
                "If you don't remember installing anything like this, ask a trusted "
                "tech-savvy person to help. Don't delete system files."
            )
        else:
            advice = (
                "You can usually ignore this. If you want to stop it, search "
                "for 'Task Manager' (Windows) or 'Activity Monitor' (Mac), find the name "
                "above, and choose 'End Task' or 'Quit'. Do not delete any files."
            )
        return Finding(
            title=f"{entry['name']} is running in the background",
            description=(
                f"We found {entry['name']} running on your device. This is a known program "
                "that often uses system resources for no good reason.\n\n"
                f"Here is what we know about it: {entry['description']}\n\n"
                f"What to do: {advice}"
            ),
            severity=severity,
            category=self.category,
            data={
                "pid": proc.pid,
                "process_name": proc.name,
                "bloatware_name": entry["name"],
                "bloatware_category": entry["category"],
            },
        )


def _load_known_bloatware() -> list[dict]:
    with open(DATA_FILE) as f:
        return json.load(f)


# Programs that run other files. Their own path is still checked (a miner copied
# to /tmp/.x/python3 is caught) and so is the script they were told to run
# (`node /tmp/xmrig.js`), but not their other arguments.
_INTERPRETERS = {
    "java", "node", "python", "python3", "ruby", "perl", "php", "bash", "zsh", "sh",
    "osascript", "powershell", "pwsh", "cmd", "wscript", "cscript", "dotnet",
}


def _program_text(proc: ProcessInfo) -> str:
    """The program's own name and path, plus the script an interpreter runs."""
    name = (proc.name or "").lower()
    command = proc.command or ""
    # The program ends where its own name ends in the command line; whatever
    # follows (a file being edited, a flag) is an argument.
    idx = command.lower().find(name) if name else -1
    if idx >= 0:
        program = command[: idx + len(name)]
    else:
        # Name not visible in the command: arguments begin at the first " -flag".
        program = re.split(r"\s-{1,2}\w", command, maxsplit=1)[0]
    text = f"{name} {program}".lower()
    base = re.sub(r"[\d.]+$", "", name.rsplit("/", 1)[-1].replace(".exe", ""))
    prog_base = re.sub(r"[\d.]+$", "", program.rsplit("/", 1)[-1].lower().replace(".exe", ""))
    if base in _INTERPRETERS or prog_base in _INTERPRETERS:
        # java runs .jar files that are usually games/servers: not matched by name
        if base != "java" and prog_base != "java":
            script = _script_argument(command[len(program):] if idx >= 0 else command)
            if script:
                text += " " + script
    return text


def _script_argument(rest: str) -> str:
    """Basename of the first non-flag argument (the script), lowercased."""
    for token in rest.split():
        if token.startswith("-"):
            continue
        return token.strip("\"'").rsplit("/", 1)[-1].lower()
    return ""


def _match_bloatware(proc: ProcessInfo, known_bloatware: list[dict]) -> dict | None:
    haystack = _program_text(proc)
    # Miners hide behind interpreters and their flags (`node -r x.js xmrig.js`,
    # `python3 -m xmrig`), and their names are distinctive, so they're matched
    # against the whole command line rather than just the program.
    full = f"{proc.name or ''} {proc.command or ''}".lower()
    for entry in known_bloatware:
        pattern = entry["process_pattern"].lower()
        text = full if entry["category"] == "cryptominer" else haystack
        if pattern in text:
            return entry
    return None
