import os
import plistlib
import posixpath
import re
from pathlib import Path
from shlex import quote

from rescue import known_items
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


def _tag_plists(findings: list, starts: list) -> None:
    """Record the plist each finding came from as data["plist"].

    The app uses it to offer "Fix it for me" on exactly that file, rather than
    guessing a file from the label (which any plist can choose).
    """
    bounds = starts + [(len(findings), None)]
    for (start, plist), (end, _) in zip(bounds, bounds[1:]):
        if not plist:
            continue
        for finding in findings[start:end]:
            finding.data.setdefault("plist", plist)


class Module(ModuleBase):
    name = "launchd_persistence_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.launchd_persistence_audit.known_malware",
        "security.launchd_persistence_audit.suspicious_path",
        "security.launchd_persistence_audit.keepalive_runatload",
        "security.launchd_persistence_audit.non_apple_info",
    ]

    # Known malware label prefixes
    KNOWN_MALWARE_LABELS = [
        "com.pcv",
        "com.vsearch",
        "com.crossrider",
        "com.genio",
        "com.operatorMac",
        "com.spi",
    ]

    # Locations any local user or program can write to. Whatever lands here
    # runs with the user's (or root's) privileges the next time launchd starts
    # the item, so a launchd item pointing here is a real risk.
    WORLD_WRITABLE_PREFIXES = (
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/private/var/tmp/",
        "/Users/Shared/",
        "/dev/shm/",
    )

    # Hidden/versioned folders in a home directory that developer tools use
    # for their own binaries. These are ordinary on a developer machine.
    DEVELOPER_TOOL_DIRS = {
        ".nvm", ".venv", "venv", ".pyenv", ".asdf", ".volta", ".bun", ".local",
        ".cargo", ".rustup", ".rbenv", ".rvm", ".fnm", ".npm", ".npm-global",
        ".deno", ".sdkman", ".pnpm", ".nodenv", ".goenv", ".gem", ".conda",
        ".virtualenvs", ".pipx", ".uv", ".mise", ".config", "virtualenv",
        # Mainstream AI coding tools that keep their own programs in a home folder.
        ".claude", ".codex", ".cursor", ".ollama",
    }

    # Locations holding macOS's own programs (SIP-protected; /usr/local is NOT
    # among them). Only a program that lives here can back an "Apple" claim.
    SYSTEM_PROGRAM_PREFIXES = (
        "/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/bin/", "/sbin/",
        "/Library/Apple/", "/usr/lib/",
    )

    _WRITABLE_RE = re.compile(
        r"(?:^|[\s\"'=;|&(:])(?:(?:/private)?/(?:var/)?tmp(?=[/\s\"';|&)]|$)"
        r"|/Users/Shared/|/dev/shm/)"
    )

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Scan all three directories
        user_agents = self._scan_launchd_dir(Path.home() / "Library" / "LaunchAgents")
        system_agents = self._scan_launchd_dir(Path("/Library/LaunchAgents"))
        system_daemons = self._scan_launchd_dir(Path("/Library/LaunchDaemons"))

        all_items = user_agents + system_agents + system_daemons

        # (index of the item's first finding, the plist it came from), so each
        # finding can say which file it is about.
        # plist -> (label, program, arguments), for "marked as mine".
        tasks: dict[str, tuple] = {}
        starts: list[tuple[int, str | None]] = []
        for item in all_items:
            label, program_path, keep_alive, run_at_load, arguments = item[:5]
            starts.append((len(findings), item[5] if len(item) > 5 else None))
            if starts[-1][1]:
                tasks[starts[-1][1]] = (label, program_path, arguments)
            if not program_path:
                reason = self._no_program_reason(starts[-1][1])
                if reason == "dangling_symlink":
                    title = f"Background item whose file link is broken: {label}"
                    detail = (
                        f"The launchd item '{label}' is a shortcut to a file that no "
                        "longer exists, so nothing can run from it. This usually "
                        "means the app that installed it was removed."
                    )
                elif reason == "unreadable":
                    title = f"Background item that could not be read: {label}"
                    detail = (
                        f"The file for the launchd item '{label}' could not be read "
                        "(it may be damaged or badly formatted, in which case macOS "
                        "will not run it either), so what it would run is unknown. "
                        "If you do not recognize it, check where it came from."
                    )
                else:
                    title = f"Background item with no program to run: {label}"
                    detail = (
                        f"The launchd item '{label}' names no program to run, so it "
                        "does nothing. Updaters for apps such as Dropbox and Google "
                        "leave files like this behind after they are switched off."
                    )
                findings.append(
                    Finding(
                        title=title,
                        description=detail,
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.launchd_persistence_audit.non_apple_info",
                        data={
                            "check": "non_apple_info",
                            "label": label,
                            "program": "",
                            "reason": reason,
                        },
                    )
                )
                continue

            # Check for known malware labels
            if self._is_known_malware(label):
                findings.append(
                    Finding(
                        title=(
                            "Software that matches a known virus is set to start automatically: "
                            f"{label}"
                        ),
                        description=(
                            f"We found a background task named '{label}' that matches "
                            f"a known virus. It is set to run the file at {program_path}.\n\n"
                            "This is a serious security issue.\n\n"
                            "What to do: use a reputable antivirus tool to remove this "
                            "item, then restart your Mac."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.launchd_persistence_audit.known_malware",
                        data={
                            "check": "known_malware",
                            "label": label,
                            "program": program_path,
                        },
                    )
                )
                continue

            # World-writable locations (real risk) and unusual hidden folders
            writable = self._world_writable_path(program_path, arguments)
            if writable:
                findings.append(
                    Finding(
                        title=(
                            f"Background task runs from a folder anyone can change: {label}"
                        ),
                        description=(
                            f"The background task '{label}' is set to run a file located "
                            f"at {writable}. This is a public folder (like /tmp) where "
                            "any program on your Mac can add or change files. Legitimate "
                            "apps install in /Applications, not here. This setup is dangerous "
                            "because it allows malicious software to hide or replace "
                            f"the file. Program: {program_path}\n\n"
                            "This could be software installed by someone else to spy "
                            "on you. Removing it may alert that person. If you suspect "
                            "a partner or ex installed this, please talk to an advocate "
                            "first (US National Domestic Violence Hotline: 1-800-799-7233, "
                            "or text START to 88788) before deleting anything.\n\n"
                            "What to do: If you don't recognize it and it's safe for you, "
                            "turn it off in System Settings > General > Login Items & "
                            "Extensions, under Allow in the Background."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.launchd_persistence_audit.suspicious_path",
                        data={
                            "check": "suspicious_path",
                            "label": label,
                            "program": program_path,
                            "location": writable,
                            "program_exists": Path(writable).exists(),
                        },
                    )
                )
                continue

            hidden = self._hidden_kind(program_path, arguments)
            if hidden == "developer":
                # Ordinary on a developer machine, but a hidden folder is also a
                # place to hide, so it stays listed rather than being dropped.
                findings.append(
                    Finding(
                        title=f"Background item from a developer tool folder: {label}",
                        description=(
                            f"The launchd item '{label}' runs a program from a folder "
                            f"used by developer tools: {program_path}\n"
                            "This is normal if you use that tool. Anyone can create a "
                            "folder with that name, so check that you recognize it."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.launchd_persistence_audit.suspicious_path",
                        data={
                            "check": "developer_tool_path",
                            "label": label,
                            "program": program_path,
                        },
                    )
                )
            elif hidden == "unusual":
                findings.append(
                    Finding(
                        title=f"Background task runs from a hidden folder: {label}",
                        description=(
                            f"The background task '{label}' runs a file inside a hidden "
                            f"folder: {program_path}. Some apps do this, but hidden folders "
                            "are also where unwanted software hides to avoid being seen.\n\n"
                            "This could be software installed by someone else to spy "
                            "on you. Removing it may alert that person. If you suspect "
                            "a partner or ex installed this, please talk to an advocate "
                            "first (US National Domestic Violence Hotline: 1-800-799-7233, "
                            "or text START to 88788) before deleting anything.\n\n"
                            f"What to do: If you don't recognize '{label}' and it's safe for "
                            "you, turn it off in System Settings > General > Login Items & "
                            "Extensions, under Allow in the Background."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.launchd_persistence_audit.suspicious_path",
                        data={
                            "check": "suspicious_path",
                            "label": label,
                            "program": program_path,
                        },
                    )
                )
                continue

            # KeepAlive + RunAtLoad is how every background service works, so it
            # is only worth a warning when the program is also missing.
            if (
                not self._is_apple(label, program_path, arguments)
                and keep_alive
                and run_at_load
                and not self._program_exists(program_path)
            ):
                findings.append(
                    Finding(
                        title=f"Background task points to a file that is missing: {label}",
                        description=(
                            f"The background task '{label}' is set to start when you log "
                            f"in, but the file it needs ({program_path}) cannot be found.\n\n"
                            "This is usually just leftover clutter from an app you uninstalled. "
                            "It is not a sign of spying or a virus, but it can cause "
                            "minor system errors.\n\n"
                            "What to do: You can safely ignore this, or open System Settings "
                            "> General > Login Items & Extensions to remove the entry "
                            "if you want to clean up."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.launchd_persistence_audit.keepalive_runatload",
                        data={
                            "check": "keepalive_runatload",
                            "label": label,
                            "program": program_path,
                            "program_exists": False,
                        },
                    )
                )

            # Flag INFO for all items not provably Apple's
            if not self._is_apple(label, program_path, arguments):
                lookalike = (
                    "\nThe name starts with com.apple. but the program is not in a "
                    "macOS system folder."
                    if label.startswith("com.apple.")
                    else ""
                )
                findings.append(
                    Finding(
                        title=f"Background item not from Apple: {label}",
                        description=(
                            f"Found non-Apple launchd item: {label}\n"
                            f"Program: {program_path}\n"
                            f"KeepAlive: {keep_alive}, RunAtLoad: {run_at_load}"
                            f"{lookalike}"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.launchd_persistence_audit.non_apple_info",
                        data={
                            "check": "non_apple_info",
                            "label": label,
                            "program": program_path,
                        },
                    )
                )

        _tag_plists(findings, starts)
        for f in findings:
            task = tasks.get(f.data.get("plist"))
            if task:
                f.data["arguments_sha256"] = known_items.arguments_sha256(task[2])
        # Items the person marked as theirs are downgraded and labelled, never
        # hidden; a changed program, plist, arguments or program content no
        # longer matches.
        known_items.apply_background_task_marks(findings, tasks)
        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        seen_labels = set()

        for finding in findings.findings:
            check = finding.data.get("check")
            label = finding.data.get("label", "unknown")

            # Avoid duplicate actions for the same label
            if label in seen_labels:
                continue
            seen_labels.add(label)

            if check == "known_malware":
                program = finding.data.get("program", "unknown")
                actions.append(
                    Action(
                        title=f"Remove known malware persistence: {label}",
                        description=(
                            f"The launchd item '{label}' is from a known malware family.\n\n"
                            f"To remove this malware persistence:\n"
                            "1. Identify the plist location (likely in ~/Library/LaunchAgents/, "
                            "/Library/LaunchAgents/, or /Library/LaunchDaemons/)\n"
                            f"2. Run: launchctl unload <path>/{quote(str(label) + '.plist')}\n"
                            f"3. Run: rm <path>/{quote(str(label) + '.plist')}\n"
                            f"4. Remove the executable: rm {quote(str(program))}\n"
                            "5. Restart your Mac"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "suspicious_path":
                program = finding.data.get("program", "unknown")
                actions.append(
                    Action(
                        title=f"Remove suspicious launchd persistence: {label}",
                        description=(
                            f"The launchd item '{label}' executes from a suspicious location: {program}\n\n"
                            f"To remove this persistence:\n"
                            "1. Identify the plist location (likely in ~/Library/LaunchAgents/, "
                            "/Library/LaunchAgents/, or /Library/LaunchDaemons/)\n"
                            f"2. Run: launchctl unload <path>/{quote(str(label) + '.plist')}\n"
                            f"3. Run: rm <path>/{quote(str(label) + '.plist')}\n"
                            f"4. Remove the executable: rm {quote(str(program))}\n"
                            "5. Restart your Mac"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "keepalive_runatload":
                program = finding.data.get("program", "unknown")
                actions.append(
                    Action(
                        title=f"Review background service with missing program: {label}",
                        description=(
                            f"The launchd item '{label}' starts at login and restarts "
                            f"itself, but its program was not found.\n\n"
                            f"Review to ensure this is leftover from an app you removed. Program: {program}\n"
                            f"If suspicious:\n"
                            "1. Identify the plist location\n"
                            f"2. Run: launchctl unload <path>/{quote(str(label) + '.plist')}\n"
                            f"3. Run: rm <path>/{quote(str(label) + '.plist')}\n"
                            "4. Remove the executable if needed\n"
                            "5. Restart your Mac"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _scan_launchd_dir(
        self, directory: Path
    ) -> list[tuple[str, str, bool, bool, list[str], str]]:
        """Return (label, program, keep_alive, run_at_load, arguments, plist path) per plist."""
        items = []

        if not directory.exists():
            return items

        try:
            plist_files = sorted(directory.glob("*.plist"))
        except Exception:
            return items

        for plist_path in plist_files:
            label, program, keep_alive, run_at_load, arguments = (
                self._extract_from_plist(str(plist_path))
            )
            items.append((label, program, keep_alive, run_at_load, arguments, str(plist_path)))

        return items

    @staticmethod
    def _no_program_reason(plist_path: str | None) -> str:
        """Why an item has no program: a broken link, an unreadable file, or
        a readable file that simply names nothing to run."""
        if not plist_path:
            return "no_program"
        path = Path(plist_path)
        try:
            if path.is_symlink() and not path.exists():
                return "dangling_symlink"
            with open(path, "rb") as f:
                data = plistlib.load(f)
        except Exception:
            return "unreadable"
        return "no_program" if isinstance(data, dict) else "unreadable"

    @staticmethod
    def _extract_from_plist(
        plist_path: str,
    ) -> tuple[str, str, bool, bool, list[str]]:
        """Read Label, program, KeepAlive and RunAtLoad straight from the plist.

        Never drops an item: a file we cannot read, or with unexpected value
        types, comes back with an empty program so the caller can list it.
        """
        stem = Path(plist_path).stem
        empty = (stem, "", False, False, [])
        try:
            with open(plist_path, "rb") as f:
                data = plistlib.load(f)
        except Exception:
            return empty
        if not isinstance(data, dict):
            return empty

        label = data.get("Label")
        if not isinstance(label, str) or not label:
            label = stem

        args = data.get("ProgramArguments")
        if isinstance(args, str):
            args = [args]
        arguments = [str(a) for a in args] if isinstance(args, (list, tuple)) else []
        program = data.get("Program")
        if isinstance(program, (list, tuple)):
            program = " ".join(str(a) for a in program)
        elif program and not isinstance(program, str):
            program = str(program)
        if not program:
            program = arguments[0] if arguments else ""
        program = program.strip().strip("\"'")

        return (
            label,
            program,
            bool(data.get("KeepAlive", False)),
            bool(data.get("RunAtLoad", False)),
            arguments,
        )

    @staticmethod
    def _path_forms(candidate: str) -> list[str]:
        """Absolute normalized and symlink-resolved forms of a path-looking string."""
        c = str(candidate).strip().strip("\"'")
        if not (c.startswith("/") or c.startswith("~")):
            return []
        try:
            expanded = posixpath.normpath(os.path.expanduser(c))
            forms = [expanded]
            real = os.path.realpath(expanded)
            # On Windows realpath() turns "/x" into "C:\\x"; only keep results
            # that are still POSIX paths.
            if real != expanded and real.startswith("/"):
                forms.append(real)
            return forms
        except Exception:
            return [c]

    def _world_writable_path(self, program_path: str, arguments: list[str]) -> str | None:
        """Return the first program/argument in a world-writable location.

        Checks the raw text (shell command strings), the normalized path (so
        ``..`` cannot hide it) and the symlink-resolved path.
        """
        for candidate in [program_path, *arguments]:
            text = str(candidate).strip().strip("\"'")
            if self._WRITABLE_RE.search(text):
                return text
            for form in self._path_forms(text):
                if (form + "/").startswith(self.WORLD_WRITABLE_PREFIXES):
                    return text
        return None

    def _hidden_kind(self, program_path: str, arguments: list[str]) -> str | None:
        """None, "developer" or "unusual" for hidden folders in program paths.

        "developer" only when every hidden folder is an exact developer-tool
        folder name; the result is informational, never a reason to drop an item.
        """
        hidden: list[str] = []
        excused: list[str] = []
        for candidate in [program_path, *arguments]:
            for form in self._path_forms(candidate):
                parts = [p for p in form.split("/") if p]
                found = [p for p in parts if p.startswith(".") and p not in (".", "..")]
                # A virtualenv's own interpreter (.../venv/bin/python) runs only
                # what it is given; any script path in the arguments is checked
                # on its own above.
                if (
                    found
                    and parts[-1].lower().startswith("python")
                    and any(p.lower() in ("venv", "virtualenv") or p.lower().startswith(".venv") for p in parts[:-2])
                ):
                    # Only the virtualenv's own folders are excused; any other hidden
                    # folder on the way to it (~/.evil/venv/bin/python) still counts.
                    for p in found:
                        if p in self.DEVELOPER_TOOL_DIRS or p.lower().startswith(".venv"):
                            excused.append(p)
                        else:
                            hidden.append(p)
                else:
                    hidden.extend(found)
        if not hidden and not excused:
            return None
        if all(p in self.DEVELOPER_TOOL_DIRS or p.lower().startswith(".venv") for p in hidden):
            return "developer"
        return "unusual"

    @staticmethod
    def _program_exists(program_path: str) -> bool:
        try:
            return Path(program_path).expanduser().exists()
        except Exception:
            return True

    def _is_known_malware(self, label: str) -> bool:
        """Check if label matches known malware family prefixes."""
        for malware_prefix in self.KNOWN_MALWARE_LABELS:
            if label.startswith(malware_prefix):
                return True
        return False

    def _is_apple(self, label: str, program_path: str = "", arguments: list[str] | None = None) -> bool:
        """Apple-made only if the name says so AND every program path is a macOS system path.

        A label is just text any program can pick; the location (SIP-protected,
        excluding /usr/local) is what an attacker cannot fake.
        """
        if not label.startswith("com.apple."):
            return False
        paths = [c for c in [program_path, *(arguments or [])] if str(c).strip().strip("\"'")[:1] in ("/", "~")]
        if not paths:
            return False
        for c in paths:
            forms = self._path_forms(c)
            if not forms or not all(f.startswith(self.SYSTEM_PROGRAM_PREFIXES) for f in forms):
                return False
        return True
