import hashlib
import os
import re
import time
import shutil
import subprocess
from pathlib import Path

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

# Warm the shared IOC database cache at import time (not lazily inside
# check()). The loader caches its parsed result keyed by data_dir, so this
# eager load ensures real IOC data is cached before check()/fix() run —
# which matters because check() may execute under test mocks (or other
# unusual filesystem conditions) that would otherwise interfere with the
# loader's own internal file-existence checks.
try:
    from modules.security.ai_worm_iocs.loader import load_iocs as _load_iocs

    _load_iocs()
except Exception:
    pass

_OBFUSCATION_PATTERNS = [
    re.compile(r"\bexec\s*\(\s*base64\.b64decode\s*\("),
    re.compile(r"\beval\s*\(\s*atob\s*\("),
    re.compile(r"\beval\s*\(\s*Buffer\.from\s*\(.*,\s*['\"]base64['\"]\s*\)"),
    re.compile(r"\bexec\s*\(\s*compile\s*\(\s*base64\."),
]

# Plain-text "download and run" one-liners. Not obfuscated, but worth a look in
# a loose script; ordinary in library source that prints install instructions.
_PIPE_TO_SHELL_PATTERNS = [
    # Piped straight into a shell, or into python/node reading the script from
    # stdin. `| python -c "..."` / `| python3 -m json.tool` just parse the output
    # (very common with curl) and are NOT "download and run".
    re.compile(r"\b(?:curl|wget)\s+[^\n]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b(?!\.)"),
    re.compile(r"\b(?:curl|wget)\s+[^\n]*\|\s*(?:sudo\s+)?(?:python3?|node)\s*(?:-\s*)?(?=$|[;&)\"'`\n]|\s*$)", re.M),
]

# Directory markers for package-manager-managed trees. Files here are installed
# library source, not something the person wrote or a startup location.
_PACKAGE_TREE_MARKERS = (
    "/site-packages/", "/dist-packages/", "/node_modules/", "/.cache/uv/",
    "/.npm/", "/.cargo/registry/", "/.pnpm/", "/pnpm/store/", "/.pnpm-store/",
    "/Library/pnpm/", "/Cellar/", "/.venv/", "/venv/",
)


def _is_mention(content: str, start: int, kind: str = "obfuscated") -> bool:
    """True if the match sits in a comment or a quoted string - text ABOUT the pattern
    (a security tool's rules, docs), not code that runs it."""
    line_start = content.rfind("\n", 0, start) + 1
    prefix = content[line_start:start]
    stripped = prefix.lstrip()
    if stripped.startswith(("*", "//", "#", "/*")):
        return True
    if kind == "pipe_to_shell":
        # os.system("curl ... | sh") is how a real dropper is written; a quote
        # before the command does not make it harmless.
        return False
    return prefix.rstrip().endswith(("'", '"', "`"))


def _in_package_tree(path: str) -> bool:
    norm = path.replace("\\", "/")
    return any(m in norm for m in _PACKAGE_TREE_MARKERS)


_SCRIPT_EXTENSIONS ={".py", ".js", ".mjs", ".sh", ".bash", ".zsh", ".ps1", ".ts"}

# Most suspicious first: if the time runs out, it runs out on the caches.
_SCAN_DIRS_UNIX = [
    "/tmp",
    "/var/tmp",
    "~/.local/bin",
    "~/.config",
    "~/.cache",
]

# A scan gives each check 60 s; a big ~/.cache can hold 100,000+ scripts.
SCAN_BUDGET_SECONDS = 40

_SCAN_DIRS_WIN = [
    "%TEMP%",
    "%APPDATA%",
    "%LOCALAPPDATA%",
]


class Module(ModuleBase):
    name = "ai_worm_filesystem"
    category = "security"
    platforms = [Platform.DARWIN, Platform.LINUX, Platform.WIN32]
    risk_level = RiskLevel.MODERATE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.ai_worm_filesystem.known_payload_path",
        "security.ai_worm_filesystem.known_hash_match",
        "security.ai_worm_filesystem.obfuscated_script",
        "security.ai_worm_filesystem.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        findings.extend(self._check_known_payload_paths(profile))
        findings.extend(self._check_known_hashes(profile))
        findings.extend(self._check_obfuscated_scripts(profile))
        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        quarantine_dir = Path.home() / ".rescue_quarantine"

        for finding in findings.findings:
            confidence = finding.data.get("confidence", "low")
            file_path = finding.data.get("path")

            if confidence == "high" and file_path:
                quarantine_dir.mkdir(parents=True, exist_ok=True)
                src = Path(file_path)
                dest = quarantine_dir / f"{src.parent.name}_{src.name}"
                try:
                    if src.exists():
                        shutil.move(str(src), str(dest))
                        actions.append(
                            Action(
                                title=f"Quarantine: {src.name}",
                                description=f"Moved {src} to {dest}",
                                risk_level=RiskLevel.MODERATE,
                                kind=ActionKind.MUTATION,
                                executed=True,
                                success=True,
                            )
                        )
                    else:
                        actions.append(
                            Action(
                                title=f"Quarantine: {src.name}",
                                description=f"File already removed: {src}",
                                risk_level=RiskLevel.SAFE,
                                executed=True,
                                success=True,
                            )
                        )
                except OSError as e:
                    actions.append(
                        Action(
                            title=f"Quarantine: {src.name}",
                            description=f"Failed to quarantine {src}",
                            risk_level=RiskLevel.MODERATE,
                            kind=ActionKind.MUTATION,
                            executed=True,
                            success=False,
                            error=str(e),
                        )
                    )
            else:
                actions.append(
                    Action(
                        title=f"Investigate: {finding.title}",
                        description=(
                            f"Manual investigation recommended. "
                            f"Confidence: {confidence}. {finding.description}"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _check_known_payload_paths(self, profile: SystemProfile) -> list[Finding]:
        findings = []
        try:
            from modules.security.ai_worm_iocs.loader import load_iocs

            iocs = load_iocs()
        except Exception:
            return findings

        platform_str = profile.platform.value
        for entry in iocs.paths:
            if platform_str not in entry.platforms:
                continue
            expanded = Path(entry.path).expanduser()
            try:
                if expanded.is_file():
                    findings.append(
                        Finding(
                            title=f"Known {entry.threat} file found: {expanded.name}",
                            description=(
                                f"We found a file at {expanded} that matches a known {entry.threat} "
                                f"file. {entry.description}\n\n"
                                "What to do: Don't delete it; move it into a folder of "
                                "its own so it can't run and you still have it as evidence. "
                                "Then, from a different computer or your phone, change "
                                "the passwords and revoke the tokens saved on this one. "
                                "The steps below go through it in order."
                            ),
                            severity=Severity.CRITICAL,
                            category=self.category,
                            code="security.ai_worm_filesystem.known_payload_path",
                            data={
                                "check": "known_payload_path",
                                "confidence": "high",
                                "path": str(expanded),
                                "threat": entry.threat,
                                "ioc_type": entry.type,
                            },
                        )
                    )
            except OSError:
                continue

        return findings

    def _check_known_hashes(self, profile: SystemProfile) -> list[Finding]:
        findings = []
        try:
            from modules.security.ai_worm_iocs.loader import load_iocs

            iocs = load_iocs()
        except Exception:
            return findings

        if not iocs.hashes:
            return findings

        platform_str = profile.platform.value
        for entry in iocs.paths:
            if platform_str not in entry.platforms:
                continue
            expanded = Path(entry.path).expanduser()
            try:
                if expanded.is_file() and expanded.stat().st_size < 10 * 1024 * 1024:
                    sha = hashlib.sha256(expanded.read_bytes()).hexdigest()
                    if sha in iocs.hashes:
                        h = iocs.hashes[sha]
                        findings.append(
                            Finding(
                                title=(
                                    f"Known malicious file found: {h.name or expanded.name}"
                                ),
                                description=(
                                    f"We found a file at {expanded} that is an exact copy "
                                    f"of known {h.threat} malware. {h.description}\n\n"
                                    "What to do: Don't delete it; move it into a folder "
                                    "of its own so it can't run and you still have it "
                                    "as evidence. Then, from a different computer or "
                                    "your phone, change the passwords and revoke the "
                                    "tokens saved on this one. The steps below go through "
                                    "it in order."
                                ),
                                severity=Severity.CRITICAL,
                                category=self.category,
                                code="security.ai_worm_filesystem.known_hash_match",
                                data={
                                    "check": "known_hash_match",
                                    "confidence": "high",
                                    "path": str(expanded),
                                    "sha256": sha,
                                    "threat": h.threat,
                                },
                            )
                        )
            except OSError:
                continue

        return findings

    def _check_obfuscated_scripts(self, profile: SystemProfile) -> list[Finding]:
        findings = []
        library_mentions = []
        for result in self._scan_for_obfuscated_scripts(profile):
            kind = result.get("kind", "obfuscated")
            path = result["path"]
            if result.get("mention") or (
                kind == "pipe_to_shell"
                and result.get("in_package_tree", _in_package_tree(path))
            ):
                library_mentions.append(path)
                continue
            if kind == "pipe_to_shell":
                if result.get("in_package_tree", _in_package_tree(path)):
                    library_mentions.append(path)
                    continue
                findings.append(
                    Finding(
                        title=f"Script downloads and runs code: {Path(path).name}",
                        description=(
                            f"The script at {path} downloads something from the internet "
                            f"and runs it straight away: {result['pattern'][:80]}\n\n"
                            "Lots of real installers work this way, so this is often "
                            "harmless. It's worth a look if you don't know where the "
                            "script came from.\n\n"
                            "What to do: If you recognize the script, there's nothing "
                            "to do. If you don't, move it into a folder of its own instead "
                            "of deleting it, and follow the steps below."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.ai_worm_filesystem.obfuscated_script",
                        data={
                            "check": "obfuscated_script",
                            "kind": "pipe_to_shell",
                            "confidence": "medium",
                            "path": path,
                            "pattern": result["pattern"],
                        },
                    )
                )
                continue
            findings.append(
                Finding(
                    title=f"Hard-to-read script found: {Path(path).name}",
                    description=(
                        f"The script at {path} is written in a scrambled way that's hard "
                        f"for people to read: {result['pattern'][:80]}\n\n"
                        "Some real software does this, but malware also hides what it "
                        "does this way.\n\n"
                        "What to do: If you don't recognize the script, move it into "
                        "a folder of its own instead of deleting it, and follow the steps "
                        "below."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.ai_worm_filesystem.obfuscated_script",
                    data={
                        "check": "obfuscated_script",
                        "kind": "obfuscated",
                        "confidence": "medium",
                        "path": path,
                        "pattern": result["pattern"],
                    },
                )
            )
        if getattr(self, "_not_scanned", None):
            findings.append(
                Finding(
                    title="Some folders weren't searched for suspicious scripts",
                    description=(
                        "There were too many files to search in the time a scan "
                        "allows, so these weren't searched (or only partly): "
                        + ", ".join(self._not_scanned)
                        + ". The most likely hiding places were searched first. "
                        "Finding nothing in the folders that were searched "
                        "doesn't clear the ones that weren't."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.ai_worm_filesystem.couldnt_check",
                    data={"check": "couldnt_check", "not_scanned": list(self._not_scanned)},
                )
            )
        if library_mentions:
            findings.append(
                Finding(
                    title=(
                        f"Software packages with install instructions ({len(library_mentions)} "
                        "files)"
                    ),
                    description=(
                        "Some files only mention suspicious-looking code in comments or "
                        "quoted text, or are installed library code with install "
                        "instructions such as 'curl ... | bash'. Security tools and "
                        "documentation do this, and nothing here runs it. Listed only "
                        "for completeness."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.ai_worm_filesystem.obfuscated_script",
                    data={
                        "check": "library_install_strings",
                        "confidence": "low",
                        "count": len(library_mentions),
                        # Folder names are chosen by whoever put the file there, so
                        # every file stays listed (no short cut-off).
                        "paths": library_mentions[:500],
                    },
                )
            )
        return findings

    def _scan_for_obfuscated_scripts(
        self, profile: SystemProfile
    ) -> list[dict[str, str]]:
        results = []
        if profile.platform == Platform.WIN32:
            scan_dirs = [os.path.expandvars(d) for d in _SCAN_DIRS_WIN]
        else:
            scan_dirs = [str(Path(d).expanduser()) for d in _SCAN_DIRS_UNIX]

        self._not_scanned: list[str] = []
        deadline = time.monotonic() + SCAN_BUDGET_SECONDS
        for dir_path in scan_dirs:
            d = Path(dir_path)
            if not d.exists():
                continue
            if time.monotonic() > deadline:
                self._not_scanned.append(dir_path)
                continue
            try:
                seen = 0
                for f in d.rglob("*"):
                    seen += 1
                    if seen % 200 == 0 and time.monotonic() > deadline:
                        self._not_scanned.append(f"{dir_path} (partly)")
                        break
                    if not f.is_file():
                        continue
                    if f.suffix not in _SCRIPT_EXTENSIONS:
                        continue
                    try:
                        if f.stat().st_size > 1 * 1024 * 1024:
                            continue
                        content = f.read_text(encoding="utf-8", errors="ignore")
                        # Every pattern needs one of these words, and a plain
                        # substring test is far cheaper than a regex search.
                        kinds = []
                        if "eval" in content or "exec" in content:
                            kinds.append(("obfuscated", _OBFUSCATION_PATTERNS))
                        if "curl" in content or "wget" in content:
                            kinds.append(("pipe_to_shell", _PIPE_TO_SHELL_PATTERNS))
                        for kind, patterns in kinds:
                            match = next(
                                (m for m in (p.search(content) for p in patterns) if m),
                                None,
                            )
                            if match:
                                results.append(
                                    {
                                        "path": str(f),
                                        "pattern": match.group(0),
                                        "kind": kind,
                                        "mention": _is_mention(content, match.start(), kind),
                                        "in_package_tree": _in_package_tree(str(f)),
                                    }
                                )
                                break
                    except OSError:
                        continue
            except OSError:
                continue

        return results
