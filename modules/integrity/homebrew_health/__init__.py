import json
import os
import time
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


TOTAL_BUDGET_SECONDS = 45.0
PER_CALL_SECONDS = 30.0


class Module(ModuleBase):
    name = "homebrew_health"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "15s"

    emits_codes = [
        "integrity.homebrew_health.doctor_warnings",
        "integrity.homebrew_health.summary",
        "integrity.homebrew_health.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        self._brew = self._find_brew()
        # One shared time budget for all brew calls (the module limit is 60 s).
        self._deadline = time.monotonic() + TOTAL_BUDGET_SECONDS

        # Homebrew not installed: nothing to check.
        if not self._brew:
            return CheckResult(module_name=self.name, findings=findings)

        not_checked: list[str] = []

        doctor_issues = self._get_brew_doctor_issues()
        if doctor_issues is None:
            not_checked.append(
                "the Homebrew self-check (`brew doctor`) did not give a readable answer"
            )
        elif doctor_issues:
            findings.append(
                Finding(
                    title=f"Homebrew's own self-check reported {len(doctor_issues)} warning(s)",
                    description=(
                        "Homebrew is a tool that installs software from the command line. "
                        f"Its self-check printed {len(doctor_issues)} warning(s). These are "
                        "housekeeping notes (leftover files, old settings, a newer "
                        "developer-tools release) and usually do not mean anything is wrong "
                        "with your Mac's security.\n\n"
                        f"First few: {'; '.join(doctor_issues[:3])}\n\n"
                        "What to do: Open the Terminal app and type `brew doctor` to "
                        "see the full text. It is fine to leave these for later."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.homebrew_health.doctor_warnings",
                    data={
                        "check": "brew_doctor_issues",
                        "issues": doctor_issues,
                        "count": len(doctor_issues),
                    },
                )
            )

        outdated_packages = self._get_outdated_packages()
        if outdated_packages is None:
            not_checked.append("the list of out-of-date Homebrew packages could not be read")
        elif len(outdated_packages) > 20:
            package_list = [p["name"] for p in outdated_packages[:5]]
            findings.append(
                Finding(
                    title=f"{len(outdated_packages)} Homebrew packages have newer versions",
                    description=(
                        f"Homebrew has {len(outdated_packages)} packages that are older than "
                        "the newest versions it knows about (as of its last update). "
                        "Keeping them updated helps fix bugs and security gaps.\n\n"
                        f"Examples: {', '.join(package_list)}\n\n"
                        "What to do: Open the Terminal app and type `brew update && "
                        "brew upgrade` to update them."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "outdated_packages",
                        "packages": outdated_packages,
                        "count": len(outdated_packages),
                    },
                )
            )

        cache_size_bytes = self._get_cache_size()
        cache_size_gb = cache_size_bytes / (1024 ** 3)

        if cache_size_bytes > 2 * (1024 ** 3):  # 2GB
            findings.append(
                Finding(
                    title=f"Homebrew storage is taking up {cache_size_gb:.1f}GB",
                    description=(
                        "Homebrew keeps downloaded installers in a hidden folder to allow "
                        f"easy reinstalls. Your folder is currently {cache_size_gb:.1f}GB, "
                        "which is larger than usual.\n\n"
                        "What to do: Open the Terminal app and type `brew cleanup` to "
                        "remove the old files and free up space."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "large_cache",
                        "cache_size_bytes": cache_size_bytes,
                        "cache_size_gb": round(cache_size_gb, 2),
                    },
                )
            )

        installed = self._get_installed_packages()
        if installed is None:
            not_checked.append("the list of installed Homebrew packages could not be read")

        parts = []
        if installed is not None:
            parts.append(f"Installed packages: {installed}.")
        if outdated_packages is not None:
            parts.append(f"Outdated: {len(outdated_packages)}.")
        parts.append(f"Cache size: {cache_size_gb:.1f}GB.")
        if doctor_issues is not None:
            parts.append(f"Self-check warnings: {len(doctor_issues)}.")
        findings.append(
            Finding(
                title=(
                    f"Homebrew: {installed} package(s) installed"
                    if installed is not None
                    else "Homebrew is installed"
                ),
                description=" ".join(parts),
                severity=Severity.INFO,
                category=self.category,
                code="integrity.homebrew_health.summary",
                data={
                    "check": "homebrew_summary",
                    "installed_count": installed,
                    "outdated_count": None if outdated_packages is None else len(outdated_packages),
                    "cache_size_gb": round(cache_size_gb, 2),
                    "doctor_issues_count": None if doctor_issues is None else len(doctor_issues),
                },
            )
        )

        if not_checked:
            findings.append(
                Finding(
                    title="Couldn't check part of Homebrew",
                    description=(
                        "These parts were not checked, which is not the same as being "
                        "fine: " + "; ".join(not_checked) + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.homebrew_health.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "brew_doctor_issues":
                actions.append(
                    Action(
                        title="Address Homebrew doctor issues",
                        description="Run `brew doctor` to identify and resolve configuration issues. "
                        "This may include fixing file permissions or updating dependencies.",
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "outdated_packages":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"Update {count} outdated package(s)",
                        description="Run `brew upgrade` to update all outdated packages to their "
                        "latest versions. This improves security and adds new features.",
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "large_cache":
                size_gb = finding.data.get("cache_size_gb", 0)
                actions.append(
                    Action(
                        title=f"Clean up Homebrew cache ({size_gb}GB)",
                        description="Run `brew cleanup` to remove old cached versions of packages. "
                        "This can free up significant disk space without affecting functionality.",
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "homebrew_summary":
                actions.append(
                    Action(
                        title="Homebrew status summary",
                        description="Review your Homebrew installation. For best health: "
                        "run `brew doctor`, `brew upgrade` for updates, and `brew cleanup` to remove old versions.",
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    _brew = "brew"

    def _find_brew(self) -> str | None:
        """Find the brew command, also when PATH is short (e.g. launched from an app)."""
        try:
            result = subprocess.run(
                ["which", "brew"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                return (result.stdout or "").strip() or "brew"
        except (subprocess.SubprocessError, OSError):
            pass
        for candidate in ("/opt/homebrew/bin/brew", "/usr/local/bin/brew"):
            if os.path.exists(candidate):
                return candidate
        return None

    _deadline = None

    def _brew_run(self, args: list[str], timeout: float):
        timeout = min(timeout, PER_CALL_SECONDS)
        if self._deadline is not None:
            remaining = self._deadline - time.monotonic()
            if remaining < 1:
                # Out of budget: calls that never started are reported as not checked.
                raise subprocess.TimeoutExpired(["brew", *args], 0)
            timeout = min(timeout, remaining)
        env = dict(os.environ)
        # Never let a read-only check update Homebrew or phone home.
        env.update(
            HOMEBREW_NO_AUTO_UPDATE="1",
            HOMEBREW_NO_ANALYTICS="1",
            HOMEBREW_NO_ENV_HINTS="1",
        )
        return subprocess.run(
            [self._brew, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            env=env,
        )

    def _get_brew_doctor_issues(self) -> list[str] | None:
        """Run brew doctor; return its warning headlines, or None if it didn't answer.

        brew doctor prints warnings on stderr and exits 1 when it has any.
        """
        try:
            result = self._brew_run(["doctor"], timeout=60)
        except (subprocess.SubprocessError, OSError):
            return None
        text = (result.stdout or "") + "\n" + (result.stderr or "")
        issues = [
            line.strip()
            for line in text.split("\n")
            if line.strip().startswith("Warning:")
        ]
        if result.returncode == 0:
            return issues
        if result.returncode == 1 and issues:
            return issues
        return None

    def _get_outdated_packages(self) -> list[dict] | None:
        """Outdated formulae and casks from `brew outdated --json=v2`, or None."""
        try:
            result = self._brew_run(["outdated", "--json=v2"], timeout=60)
            if result.returncode != 0:
                return None
            data = json.loads(result.stdout)
            return list(data.get("formulae", [])) + list(data.get("casks", []))
        except (subprocess.SubprocessError, json.JSONDecodeError, OSError, AttributeError):
            return None

    def _get_cache_size(self) -> int:
        """Get Homebrew cache directory size in bytes."""
        cache_path = Path.home() / "Library" / "Caches" / "Homebrew"
        if not cache_path.exists():
            return 0

        total_size = 0
        try:
            for entry in cache_path.rglob("*"):
                if entry.is_file():
                    total_size += entry.stat().st_size
        except (OSError, PermissionError):
            pass

        return total_size

    def _get_installed_packages(self) -> int | None:
        """Count installed formulae and casks (one name per line), or None."""
        total = 0
        for kind in ("--formula", "--cask"):
            try:
                result = self._brew_run(["list", kind, "-1"], timeout=60)
            except (subprocess.SubprocessError, OSError):
                return None
            if result.returncode != 0:
                return None
            total += len([ln for ln in result.stdout.split("\n") if ln.strip()])
        return total
