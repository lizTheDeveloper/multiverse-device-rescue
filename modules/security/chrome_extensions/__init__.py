import json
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
    name = "chrome_extensions"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "3s"

    emits_codes = [
        "security.chrome_extensions.broad_permissions",
        "security.chrome_extensions.extension_bloat",
        "security.chrome_extensions.installed_extensions",
        "security.chrome_extensions.couldnt_check",
    ]

    # Host patterns that mean "every website".
    ALL_SITE_PATTERNS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
    # Powers that let an extension control or intercept your browsing, on top of
    # being able to read every site. (activeTab is narrow - only the tab you click
    # on - and is NOT broad. "tabs" only exposes page addresses and titles.)
    RISKY_PERMISSIONS = {
        "webRequest", "webRequestBlocking", "debugger", "proxy",
        "cookies", "nativeMessaging", "management",
    }
    STORE_UPDATE_URLS = (
        "https://clients2.google.com/service/update2/crx",
        "http://clients2.google.com/service/update2/crx",
    )
    _PLAIN = {
        "cookies": "read your sign-in cookies",
        "nativeMessaging": "talk to programs on your Mac",
        "management": "switch other extensions on and off",
        "debugger": "control the pages you have open",
        "proxy": "reroute your internet traffic",
        "webRequest": "watch your web traffic",
        "webRequestBlocking": "block or change your web traffic",
    }

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        all_found, unreadable = self._scan_chrome_extensions_with_errors()
        extensions = {k: v for k, v in all_found.items() if not v.get("disabled")}
        switched_off = sorted(v["name"] for v in all_found.values() if v.get("disabled"))
        total_count = len(extensions)

        extension_info = {}
        warn_list = []   # (name, all_sites, risky)
        all_site_names = []
        for ext_id, ext_data in extensions.items():
            name = ext_data.get("name", ext_id)
            perms = ext_data.get("permissions", [])
            extension_info[name] = perms
            if ext_data.get("all_sites"):
                all_site_names.append(name)
                risky = sorted(p for p in set(perms) if p in self.RISKY_PERMISSIONS)
                from_store = bool(ext_data.get("from_store"))
                if risky or not from_store:
                    warn_list.append((name, risky, from_store))

        for ext_name, risky, from_store in warn_list:
            can = "can read and change every site you visit"
            if risky:
                can += " and " + ", ".join(self._PLAIN[r] for r in risky)
            if from_store:
                lead = (
                    f"The extension '{ext_name}' came from the Chrome Web Store and {can}. "
                    "Many well-known tools (password managers, shopping and writing "
                    "helpers) work this way. It is listed so you know."
                )
                sev = Severity.INFO
            else:
                lead = (
                    f"The extension '{ext_name}' did not come from the Chrome Web Store "
                    f"(it was added another way) and {can}. Adware and data-stealing "
                    "extensions are usually installed this way."
                )
                sev = Severity.WARNING
            findings.append(
                Finding(
                    title=f"Extension with broad permissions: {ext_name}",
                    description=(
                        lead + " If you do not recognize it or no longer use it, "
                        "review it and remove it.\n\n"
                        "What to do: Go to chrome://extensions in your browser, find "
                        "the extension, and turn it off or remove it if you don't trust "
                        "it."
                    ),
                    severity=sev,
                    category=self.category,
                    code="security.chrome_extensions.broad_permissions",
                    data={
                        "check": "broad_permissions",
                        "extension": ext_name,
                        "permissions": risky + ["all websites"],
                        "from_web_store": from_store,
                    },
                )
            )

        # Too many extensions in a single Chrome profile
        per_profile_max = max((len(v) for v in self._profile_counts.values()), default=0)
        if per_profile_max > 10:
            findings.append(
                Finding(
                    title=f"High number of Chrome extensions: {per_profile_max}",
                    description=(
                        f"One of your Chrome profiles has {per_profile_max} extensions "
                        "installed. Having many extensions can slow down your browser "
                        "and use more memory. It also increases the chance that one of "
                        "them is outdated or unsafe. Keeping only the extensions you "
                        "actually use helps your browser run smoothly and securely.\n\n"
                        "What to do: Go to chrome://extensions and remove any you don't "
                        "use or don't recognize."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.chrome_extensions.extension_bloat",
                    data={"check": "extension_bloat", "count": per_profile_max},
                )
            )

        if extensions or switched_off:
            ext_list_str = self._format_extensions_list(extension_info, set(all_site_names))
            findings.append(
                Finding(
                    title=f"Chrome extensions installed: {total_count}",
                    description=(
                        f"Found {total_count} Chrome extension(s) across "
                        f"{len(self._profile_counts)} profile(s); "
                        f"{len(all_site_names)} of them can read and change every website "
                        "(marked below):\n"
                        f"{ext_list_str}\n"
                        + (
                            f"{len(switched_off)} more are installed but switched off "
                            "(not running, so not counted or checked): "
                            + ", ".join(switched_off) + ".\n"
                            if switched_off else ""
                        )
                        + "Review these extensions regularly to ensure they are trusted and necessary. "
                        "Malicious extensions can steal data, track browsing, and inject unwanted content."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.chrome_extensions.installed_extensions",
                    data={
                        "check": "installed_extensions",
                        "extensions": extension_info,
                        "count": total_count,
                        "all_sites": sorted(all_site_names),
                        "switched_off": switched_off,
                    },
                )
            )

        if unreadable:
            findings.append(
                Finding(
                    title="Couldn't check some Chrome extensions",
                    description=(
                        "These could not be read, so they were not checked (that is not "
                        "the same as being fine): " + "; ".join(unreadable) + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.chrome_extensions.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": unreadable},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "broad_permissions":
                ext_name = finding.data.get("extension", "unknown")
                perms = finding.data.get("permissions", [])
                perm_list = ", ".join(sorted(perms))
                actions.append(
                    Action(
                        title=f"Review or remove extension: {ext_name}",
                        description=(
                            f"Extension '{ext_name}' requests broad permissions: {perm_list}.\n"
                            "To manage Chrome extensions:\n"
                            "1. Click the Extensions icon in Chrome toolbar\n"
                            "2. Find the extension in the list\n"
                            "3. Click the menu icon (...) and select 'Manage extension'\n"
                            "4. Review the permissions it requests\n"
                            "5. If you don't trust it or don't use it, click 'Remove'\n\n"
                            "To view all extensions: chrome://extensions/"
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
                        title="Reduce number of Chrome extensions",
                        description=(
                            f"You have {count} extensions installed. "
                            "Each extension impacts performance and security. "
                            "Review your extensions and uninstall any that you don't actively use.\n\n"
                            "To manage Chrome extensions:\n"
                            "1. Go to chrome://extensions/\n"
                            "2. For each extension you don't need, click 'Remove'\n"
                            "3. Consider using built-in Chrome features instead of extensions when possible"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "installed_extensions":
                count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title="Review installed Chrome extensions",
                        description=(
                            f"You have {count} Chrome extension(s) installed. "
                            "Review each one regularly:\n\n"
                            "Best practices:\n"
                            "- Only install extensions from trusted publishers\n"
                            "- Check extension ratings and reviews in the Chrome Web Store\n"
                            "- Review what permissions each extension requests\n"
                            "- Remove extensions you no longer use\n"
                            "- Check extension update frequency and support\n\n"
                            "To manage: chrome://extensions/"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    _profile_counts: dict = {}

    def _scan_chrome_extensions(self) -> dict:
        return self._scan_chrome_extensions_with_errors()[0]

    def _scan_chrome_extensions_with_errors(self) -> tuple[dict, list[str]]:
        """Read every Chrome profile's extensions.

        Returns ({extension_id: {name, permissions, all_sites, profiles}}, unreadable)
        where unreadable lists what could not be read.
        """
        self._profile_counts = {}
        unreadable: list[str] = []
        merged: dict = {}
        base = Path.home() / "Library" / "Application Support" / "Google" / "Chrome"
        try:
            if not base.exists():
                return {}, []
            profiles = sorted(
                d for d in base.iterdir()
                if d.is_dir() and (d.name == "Default" or d.name.startswith("Profile "))
                and (d / "Extensions").is_dir()
            )
        except OSError:
            return {}, ["Chrome's folder could not be listed"]

        for prof in profiles:
            disabled = self._disabled_ids(prof)
            settings = self._ext_settings(prof)
            ids = set()
            try:
                ext_dirs = [d for d in (prof / "Extensions").iterdir() if d.is_dir()]
            except OSError:
                unreadable.append(f"the extensions of Chrome profile '{prof.name}'")
                continue
            for ext_dir in ext_dirs:
                ext_id = ext_dir.name
                is_off = ext_id in disabled
                try:
                    version_dirs = sorted(d for d in ext_dir.iterdir() if d.is_dir())
                except OSError:
                    unreadable.append(f"extension {ext_id}")
                    continue
                if not version_dirs:
                    continue
                version_dir = version_dirs[-1]
                manifest_path = version_dir / "manifest.json"
                if not manifest_path.exists():
                    continue
                try:
                    with open(manifest_path, "r") as f:
                        manifest = json.load(f)
                except (ValueError, OSError):
                    unreadable.append(f"extension {ext_id} (its manifest could not be read)")
                    ids.add(ext_id)
                    continue
                if not is_off:
                    ids.add(ext_id)
                if ext_id in merged:
                    merged[ext_id]["profiles"].append(prof.name)
                    if not is_off:
                        merged[ext_id]["disabled"] = False
                    continue
                perms = [p for p in manifest.get("permissions", []) if isinstance(p, str)]
                hosts = [p for p in manifest.get("host_permissions", []) if isinstance(p, str)]
                scripts = [
                    m
                    for c in manifest.get("content_scripts", []) if isinstance(c, dict)
                    for m in c.get("matches", []) if isinstance(m, str)
                ]
                all_sites = any(
                    x in self.ALL_SITE_PATTERNS or x == "all_urls"
                    for x in perms + hosts + scripts
                )
                # Decide "from the Web Store" only from Chrome's own record for this
                # profile; the manifest (including update_url) is written by the
                # extension's author and proves nothing.
                st = settings.get(ext_id) or {}
                from_store = st.get("location") == 1 and st.get("from_webstore") is True
                merged[ext_id] = {
                    "from_store": from_store,
                    "name": self._extension_name(manifest, version_dir, ext_id),
                    "permissions": perms + hosts,
                    "all_sites": all_sites,
                    "disabled": is_off,
                    "profiles": [prof.name],
                }
            self._profile_counts[prof.name] = ids
        return merged, unreadable

    @staticmethod
    def _ext_settings(profile_dir: Path) -> dict:
        out: dict = {}
        for fname in ("Preferences", "Secure Preferences"):
            try:
                with open(profile_dir / fname, "r") as f:
                    out.update(json.load(f).get("extensions", {}).get("settings", {}))
            except (OSError, ValueError, AttributeError):
                continue
        return out

    @staticmethod
    def _disabled_ids(profile_dir: Path) -> set:
        """Extensions the person has switched off (Chrome records disable_reasons)."""
        out = set()
        for fname in ("Secure Preferences", "Preferences"):
            try:
                with open(profile_dir / fname, "r") as f:
                    settings = json.load(f).get("extensions", {}).get("settings", {})
            except (OSError, ValueError, AttributeError):
                continue
            for ext_id, st in settings.items():
                if isinstance(st, dict) and (st.get("disable_reasons") or st.get("state") == 0):
                    out.add(ext_id)
        return out

    @staticmethod
    def _extension_name(manifest: dict, version_dir: Path, ext_id: str) -> str:
        """The extension's name, looking up __MSG_key__ in its _locales."""
        name = manifest.get("name") or ext_id
        if isinstance(name, str) and name.startswith("__MSG_") and name.endswith("__"):
            key = name[6:-2].lower()
            locales = [manifest.get("default_locale"), "en", "en_US"]
            for loc in [l for l in locales if l]:
                try:
                    with open(version_dir / "_locales" / loc / "messages.json", "r") as f:
                        msgs = json.load(f)
                except (OSError, ValueError):
                    continue
                for k, v in msgs.items():
                    if k.lower() == key and isinstance(v, dict) and v.get("message"):
                        return v["message"]
            return f"an extension without a readable name ({ext_id[:12]}...)"
        return name if isinstance(name, str) else ext_id

    def _format_extensions_list(self, extension_info: dict, all_sites: set | None = None) -> str:
        """Format extension info for display."""
        all_sites = all_sites or set()
        lines = []
        for name in sorted(extension_info.keys()):
            perms = extension_info[name]
            mark = " (reads all sites)" if name in all_sites else ""
            lines.append(f"  - {name}{mark}")
        return "\n".join(lines)
