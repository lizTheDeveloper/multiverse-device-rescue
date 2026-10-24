import re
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
    name = "safari_extensions"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "3s"

    emits_codes = [
        "security.safari_extensions.legacy_extensions",
        "security.safari_extensions.app_extensions",
        "security.safari_extensions.extension_bloat",
        "security.safari_extensions.content_blockers_enabled",
        "security.safari_extensions.content_blockers_disabled",
        "security.safari_extensions.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check for legacy .safariextz extensions
        legacy_extensions = self._check_legacy_extensions()
        if legacy_extensions:
            findings.append(
                Finding(
                    title=f"Old-style Safari extensions found: {len(legacy_extensions)}",
                    description=(
                        f"We found {len(legacy_extensions)} old-style Safari extension(s): "
                        f"{', '.join(sorted(legacy_extensions))}. These are an outdated "
                        "format that Safari no longer supports. They can be a security "
                        "risk because they are no longer updated or checked by Apple.\n\n"
                        "What to do: Open Safari, go to Settings > Extensions, and remove "
                        "any extensions listed there that you do not recognize or no "
                        "longer use."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.safari_extensions.legacy_extensions",
                    data={"check": "legacy_extensions", "extensions": legacy_extensions},
                )
            )

        # Check for Safari app and web extensions via pluginkit
        failed_queries = []
        ext_entries = []
        for kind in ("com.apple.Safari.extension", "com.apple.Safari.web-extension"):
            entries = self._pluginkit(kind)
            if entries is None:
                failed_queries.append(kind)
            else:
                ext_entries.extend(entries)
        blocker_entries = self._pluginkit("com.apple.Safari.content-blocker")
        if blocker_entries is None:
            failed_queries.append("com.apple.Safari.content-blocker")

        if len(failed_queries) == 3:
            return CheckResult(
                module_name=self.name,
                findings=findings,
                supported=False,
                unsupported_reason=(
                    "Couldn't ask macOS for the list of Safari extensions "
                    "(pluginkit didn't answer), so extensions weren't checked."
                ),
            )
        if failed_queries:
            findings.append(
                Finding(
                    title="Part of the Safari extension check couldn't run",
                    description=(
                        "macOS didn't answer when asked for some kinds of Safari "
                        "extensions, so the list below may be incomplete."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.safari_extensions.couldnt_check",
                    data={"check": "couldnt_check", "failed": failed_queries},
                )
            )

        app_extensions = sorted({name for _flag, name in ext_entries})
        active_extensions = {name for flag, name in ext_entries if flag != "-"}
        if app_extensions:
            findings.append(
                Finding(
                    title=f"Safari add-ons installed: {len(app_extensions)}",
                    description=(
                        f"Found {len(app_extensions)} Safari extension(s): "
                        f"{', '.join(app_extensions)}. "
                        "Review these extensions regularly to ensure they are trusted "
                        "and necessary. Malicious extensions can cause popups, redirects, and slowness."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.safari_extensions.app_extensions",
                    data={"check": "app_extensions", "extensions": app_extensions},
                )
            )

            # Flag WARNING if too many extensions are switched on (>5)
            if len(active_extensions) > 5:
                findings.append(
                    Finding(
                        title=f"Many Safari extensions installed: {len(active_extensions)}",
                        description=(
                            f"You have {len(active_extensions)} Safari extensions switched on. "
                            "Having many extensions can slow down your browser and increase "
                            "the chance that one of them is causing problems.\n\n"
                            "What to do: Open Safari, go to Settings > Extensions, and "
                            "turn off or remove any extensions you do not use regularly."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.safari_extensions.extension_bloat",
                        data={"check": "extension_bloat", "count": len(active_extensions)},
                    )
                )

        # Check if Safari content blockers are enabled
        content_blockers_enabled = None
        if blocker_entries:
            content_blockers_enabled = any(flag != "-" for flag, _ in blocker_entries)
        if content_blockers_enabled:
            findings.append(
                Finding(
                    title="Safari content blockers are enabled",
                    description=(
                        "Safari content blockers are enabled and helping to improve privacy and performance "
                        "by blocking ads, tracking, and malicious content."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.safari_extensions.content_blockers_enabled",
                    data={"check": "content_blockers", "enabled": True},
                )
            )
        elif content_blockers_enabled is False:
            findings.append(
                Finding(
                    title="Safari content blockers are off",
                    description=(
                        "Content blocker apps are installed but all of them are switched "
                        "off. Content blockers stop ads and tracking scripts. This is your "
                        "choice to make and is not a problem.\n\n"
                        "What to do: If you want one on, open Safari, go to Settings > "
                        "Extensions and turn it on. Otherwise you can ignore this."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.safari_extensions.content_blockers_disabled",
                    data={"check": "content_blockers", "enabled": False},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "legacy_extensions":
                extensions = finding.data.get("extensions", [])
                ext_list = ", ".join(sorted(extensions))
                actions.append(
                    Action(
                        title="Remove legacy Safari extensions",
                        description=(
                            f"Legacy extensions found: {ext_list}\n"
                            "To remove: Open Safari > Settings > Extensions, find the legacy "
                            "extensions listed, and click the remove button (if available). "
                            "If not removable via GUI, manually delete .safariextz files from "
                            "~/Library/Safari/Extensions/"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "app_extensions":
                extensions = finding.data.get("extensions", [])
                ext_list = ", ".join(sorted(extensions))
                actions.append(
                    Action(
                        title="Review Safari extensions",
                        description=(
                            f"Installed extensions: {ext_list}\n"
                            "Review each extension to ensure it is trusted and necessary. "
                            "Remove any suspicious, outdated, or unused extensions. "
                            "To manage: Safari > Settings > Extensions"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "extension_bloat":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title="Reduce number of Safari extensions",
                        description=(
                            f"You have {count} extensions installed. "
                            "Each extension can impact browsing performance. "
                            "Review your extensions and uninstall any that you don't actively use. "
                            "To manage: Safari > Settings > Extensions"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "content_blockers":
                enabled = finding.data.get("enabled", False)
                if not enabled:
                    actions.append(
                        Action(
                            title="Enable Safari content blockers",
                            description=(
                                "Content blockers improve privacy and performance. "
                                "To enable: Safari > Settings > Extensions > Content Blockers, "
                                "then toggle on the content blockers you want to use."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                            error=None,
                        )
                    )

        return FixResult(module_name=self.name, actions=actions)

    def _check_legacy_extensions(self) -> list[str]:
        """Scan ~/Library/Safari/Extensions/ for .safariextz files.

        Returns list of legacy extension names (without .safariextz extension).
        Returns [] if directory doesn't exist or on any error.
        """
        try:
            extensions_dir = Path.home() / "Library" / "Safari" / "Extensions"
            if not extensions_dir.exists():
                return []

            legacy_exts = []
            for extz_file in extensions_dir.glob("*.safariextz"):
                legacy_exts.append(extz_file.stem)

            return legacy_exts
        except OSError:
            return []
        except Exception:
            return []

    _LINE_RE = re.compile(r"^([+\-!?]?)\s*([A-Za-z0-9._-]+)\(")

    def _pluginkit(self, kind: str) -> list[tuple[str, str]] | None:
        """Run `pluginkit -mAD -p <kind>`.

        Returns (flag, bundle id) pairs, where flag "-" means switched off, or
        None if pluginkit didn't answer. Real output looks like
        "     org.example.App.Extension(5.0.1)" (empty when there are none).
        """
        try:
            result = subprocess.run(
                ["pluginkit", "-mAD", "-p", kind],
                capture_output=True,
                text=True,
                timeout=20,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        entries = []
        for line in result.stdout.splitlines():
            m = self._LINE_RE.match(line)
            if m:
                entries.append((m.group(1), m.group(2)))
        return entries
