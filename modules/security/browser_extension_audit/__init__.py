import json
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
from rescue.known_extensions import password_manager_for
from rescue.module_base import ModuleBase


class Module(ModuleBase):
    name = "browser_extension_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.browser_extension_audit.malicious_extension",
        "security.browser_extension_audit.adware_extension",
        "security.browser_extension_audit.excessive_permissions",
        "security.browser_extension_audit.extension_bloat",
        "security.browser_extension_audit.installed_extensions",
        "security.browser_extension_audit.couldnt_check",
    ]

    # Chromium-family browsers: label -> folder under ~/Library/Application Support.
    # Each holds a "Default" profile and any number of "Profile N" folders.
    CHROMIUM_BROWSERS = {
        "Chrome": "Google/Chrome",
        "Brave": "BraveSoftware/Brave-Browser",
        "Edge": "Microsoft Edge",
        "Arc": "Arc/User Data",
        "Chromium": "Chromium",
    }

    # Known malicious extensions (flag as CRITICAL)
    MALICIOUS_EXTENSIONS = {
        "superfish",
        "babylon",
        "conduit",
    }

    # Known adware extensions (flag as WARNING)
    ADWARE_EXTENSIONS = {
        "hola vpn",
        "hola",
        "web of trust",
        "wot",
        "stylish",
        "ask toolbar",
        "ask.com",
        "coupon",
        "deal",
        "price",
        "shop assistant",
    }

    # Dangerous permissions that should trigger WARNING
    DANGEROUS_PERMISSIONS = {
        "all_urls",
        "<all_urls>",
        "webRequest",
        "webRequestBlocking",
        "cookies",
        "tabs",
    }

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        self._not_checked = []

        # Scan all browsers
        all_extensions = {
            browser: exts
            for browser, exts in self._scan_chromium_extensions().items()
        }
        all_extensions["Firefox"] = self._scan_firefox_extensions()
        all_extensions["Safari"] = self._scan_safari_extensions()
        all_extensions = {b: e for b, e in all_extensions.items() if e}

        total_count = sum(len(exts) for exts in all_extensions.values())

        # Check for malicious extensions (CRITICAL)
        for browser, exts in all_extensions.items():
            for ext_id, ext_data in exts.items():
                name = ext_data.get("name", ext_id).lower()
                if name in self.MALICIOUS_EXTENSIONS or ext_id.lower() in self.MALICIOUS_EXTENSIONS:
                    findings.append(
                        Finding(
                            title=(
                                f"A browser extension is known to be malicious: {ext_data.get('name', ext_id)}"
                            ),
                            description=(
                                f"We found an extension named '{ext_data.get('name', ext_id)}' "
                                f"in {browser} that matches a list of known malicious "
                                "software. This means it is designed to harm your device "
                                "or steal information. It is not a normal tool.\n\n"
                                "If you think someone close to you installed this to "
                                "monitor you, removing it can alert them. Talk to an "
                                "advocate first (US National Domestic Violence Hotline: "
                                "1-800-799-7233, or text START to 88788).\n\n"
                                "What to do: Open your browser settings, go to Extensions, "
                                "and remove this specific extension immediately."
                            ),
                            severity=Severity.CRITICAL,
                            category=self.category,
                            code="security.browser_extension_audit.malicious_extension",
                            data={
                                "check": "malicious_extension",
                                "browser": browser,
                                "extension": ext_data.get("name", ext_id),
                                "extension_id": ext_id,
                            },
                        )
                    )

        # Check for adware extensions (WARNING)
        for browser, exts in all_extensions.items():
            for ext_id, ext_data in exts.items():
                name = ext_data.get("name", ext_id).lower()
                if name in self.ADWARE_EXTENSIONS or ext_id.lower() in self.ADWARE_EXTENSIONS:
                    findings.append(
                        Finding(
                            title=f"Adware extension found: {ext_data.get('name', ext_id)}",
                            description=(
                                f"The extension '{ext_data.get('name', ext_id)}' in {browser} "
                                "is known to be adware. This means it likely shows unwanted "
                                "ads or tracks your browsing habits.\n\n"
                                "What to do: Open your browser settings, go to Extensions, "
                                "and remove this extension to stop the ads and tracking."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            code="security.browser_extension_audit.adware_extension",
                            data={
                                "check": "adware_extension",
                                "browser": browser,
                                "extension": ext_data.get("name", ext_id),
                                "extension_id": ext_id,
                            },
                        )
                    )

        # Check for extensions with dangerous permissions (WARNING)
        for browser, exts in all_extensions.items():
            for ext_id, ext_data in exts.items():
                permissions = ext_data.get("permissions", [])
                dangerous_perms = [
                    p for p in permissions
                    if isinstance(p, str) and p in self.DANGEROUS_PERMISSIONS
                ]

                # A password manager needs this access to fill in passwords;
                # it's the tool the person should be using, not a risk.
                if password_manager_for(browser, ext_id, ext_data.get("update_url")):
                    continue

                # Flag if has 3+ dangerous permissions
                if len(dangerous_perms) >= 3:
                    findings.append(
                        Finding(
                            title=(
                                f"Extension with broad access: {ext_data.get('name', ext_id)}"
                            ),
                            description=(
                                f"The extension '{ext_data.get('name', ext_id)}' in {browser} "
                                f"has permissions for: {', '.join(sorted(dangerous_perms))}. "
                                "This allows it to see everything you do on the web, "
                                "including passwords and private data. While some tools "
                                "need this, it is a high risk if you don't fully trust "
                                "the developer.\n\n"
                                "If you think someone close to you installed this to "
                                "monitor you, removing it can alert them. Talk to an "
                                "advocate first (US National Domestic Violence Hotline: "
                                "1-800-799-7233, or text START to 88788).\n\n"
                                "What to do: Check if you actually use this extension. "
                                "If not, remove it. If you do, consider if you trust "
                                "it with all your web activity."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            code="security.browser_extension_audit.excessive_permissions",
                            data={
                                "check": "excessive_permissions",
                                "browser": browser,
                                "extension": ext_data.get("name", ext_id),
                                "extension_id": ext_id,
                                "permissions": dangerous_perms,
                            },
                        )
                    )

        # Check for too many extensions (WARNING)
        if total_count > 15:
            findings.append(
                Finding(
                    title=f"You have a lot of browser extensions ({total_count})",
                    description=(
                        f"You have {total_count} extensions installed across your browsers. "
                        "This is more than the recommended 15. Having many extensions "
                        "can slow down your computer and use more memory. It also gives "
                        "more software a chance to cause problems.\n\n"
                        "What to do: Open your browser settings, go to the Extensions "
                        "section, and turn off or remove any you don't use or don't recognize."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.browser_extension_audit.extension_bloat",
                    data={"check": "extension_bloat", "count": total_count},
                )
            )

        # Build comprehensive extension list for INFO finding
        extension_info = {}
        for browser, exts in all_extensions.items():
            for ext_id, ext_data in exts.items():
                name = ext_data.get("name", ext_id)
                extension_info[f"{browser}: {name}"] = {
                    "browser": browser,
                    "permissions": ext_data.get("permissions", []),
                }

        # List all extensions with permissions (INFO)
        if extension_info:
            ext_list_str = self._format_extensions_list(extension_info)
            findings.append(
                Finding(
                    title=f"Browser extensions installed: {total_count}",
                    description=(
                        f"Found {total_count} extension(s) across all browsers:\n"
                        f"{ext_list_str}\n"
                        "Review these extensions regularly to ensure they are trusted and necessary. "
                        "Malicious extensions can steal data, track browsing, and inject unwanted content."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.browser_extension_audit.installed_extensions",
                    data={
                        "check": "installed_extensions",
                        "extensions": extension_info,
                        "count": total_count,
                    },
                )
            )

        if self._not_checked:
            findings.append(
                Finding(
                    title="Couldn't check some browser extensions",
                    description=(
                        "This check could not read: "
                        + "; ".join(self._not_checked)
                        + ". That is not the same as a clean result for those "
                        "items; the other findings cover only what could be read."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.browser_extension_audit.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": list(self._not_checked)},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "malicious_extension":
                browser = finding.data.get("browser", "unknown")
                ext_name = finding.data.get("extension", "unknown")
                actions.append(
                    Action(
                        title=f"Remove malicious extension: {ext_name} from {browser}",
                        description=(
                            f"Extension '{ext_name}' in {browser} is a known malware threat.\n"
                            f"Remove it immediately:\n\n"
                            f"{self._get_removal_instructions(browser)}"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "adware_extension":
                browser = finding.data.get("browser", "unknown")
                ext_name = finding.data.get("extension", "unknown")
                actions.append(
                    Action(
                        title=f"Remove adware extension: {ext_name} from {browser}",
                        description=(
                            f"Extension '{ext_name}' in {browser} is known adware/PUP.\n"
                            f"Remove it:\n\n"
                            f"{self._get_removal_instructions(browser)}"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

            elif check == "excessive_permissions":
                browser = finding.data.get("browser", "unknown")
                ext_name = finding.data.get("extension", "unknown")
                perms = finding.data.get("permissions", [])
                perm_list = ", ".join(sorted(perms))
                actions.append(
                    Action(
                        title=f"Review extension with excessive permissions: {ext_name}",
                        description=(
                            f"Extension '{ext_name}' in {browser} requests dangerous permissions: {perm_list}.\n"
                            f"Review whether you trust this extension:\n\n"
                            f"{self._get_removal_instructions(browser)}"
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
                        title="Reduce number of browser extensions",
                        description=(
                            f"You have {count} extensions installed across browsers. "
                            "Each extension impacts performance and security. "
                            "Review your extensions and uninstall any that you don't actively use.\n\n"
                            "For Chrome: chrome://extensions/\n"
                            "For Firefox: about:addons\n"
                            "For Safari: Safari > Settings > Extensions"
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
                        title="Review installed browser extensions",
                        description=(
                            f"You have {count} extension(s) installed. "
                            "Review each one regularly:\n\n"
                            "Best practices:\n"
                            "- Only install extensions from trusted publishers\n"
                            "- Check extension ratings and reviews\n"
                            "- Review what permissions each extension requests\n"
                            "- Remove extensions you no longer use\n"
                            "- Check for regular updates and active support\n\n"
                            "Management:\n"
                            "Chrome: chrome://extensions/\n"
                            "Firefox: about:addons\n"
                            "Safari: Safari > Settings > Extensions"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _note(self, text: str) -> None:
        self.__dict__.setdefault("_not_checked", []).append(text)

    def _scan_chrome_extensions(self) -> dict:
        """Chrome's extensions across all of its profiles (id -> {name, permissions})."""
        return self._scan_chromium_extensions().get("Chrome", {})

    def _scan_chromium_extensions(self) -> dict:
        """Scan every profile of every Chromium-family browser.

        Returns {browser: {extension_id: {name, permissions, update_url}}} with
        only browsers that have at least one extension. An extension installed in
        several profiles is listed once.
        """
        found = {}
        base = Path.home() / "Library" / "Application Support"
        for browser, rel in self.CHROMIUM_BROWSERS.items():
            root = base / rel
            try:
                if not root.exists():
                    continue
                profiles = sorted(
                    d for d in root.iterdir()
                    if d.is_dir() and (d.name == "Default" or d.name.startswith("Profile "))
                )
            except OSError:
                self._note(f"the {browser} profiles folder")
                continue
            for profile_dir in profiles:
                ext_root = profile_dir / "Extensions"
                try:
                    if not ext_root.exists():
                        continue
                    ext_dirs = sorted(d for d in ext_root.iterdir() if d.is_dir())
                except OSError:
                    self._note(f"the {browser} extensions in {profile_dir.name}")
                    continue
                for ext_dir in ext_dirs:
                    if ext_dir.name in found.get(browser, {}):
                        continue
                    data = self._read_chromium_extension(ext_dir)
                    if data is not None:
                        found.setdefault(browser, {})[ext_dir.name] = data
        return found

    def _read_chromium_extension(self, ext_dir: Path) -> dict | None:
        """Read the newest version's manifest; None for folders that aren't extensions."""
        ext_id = ext_dir.name
        try:
            version_dirs = sorted(
                (d for d in ext_dir.iterdir() if d.is_dir()), key=lambda d: _version_key(d.name)
            )
        except OSError:
            return None
        if not version_dirs:
            return None
        version_dir = version_dirs[-1]
        manifest_path = version_dir / "manifest.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError("manifest is not an object")
        except FileNotFoundError:
            return None  # cache or temp folder, not an extension
        except (OSError, ValueError):
            return {"name": ext_id, "permissions": []}
        permissions = list(manifest.get("permissions") or []) + list(
            manifest.get("host_permissions") or []
        )
        return {
            "name": self._resolve_chromium_name(manifest, version_dir, ext_id),
            "permissions": [p for p in permissions if isinstance(p, str)],
            "update_url": manifest.get("update_url"),
        }

    def _resolve_chromium_name(self, manifest: dict, version_dir: Path, ext_id: str) -> str:
        """Turn '__MSG_extName__' placeholders into the real name from _locales."""
        name = manifest.get("name")
        if not isinstance(name, str) or not name:
            return ext_id
        if not (name.startswith("__MSG_") and name.endswith("__")):
            return name
        key = name[6:-2].lower()
        locales = [manifest.get("default_locale"), "en", "en_US"]
        for locale in [l for l in locales if isinstance(l, str)]:
            try:
                messages = json.loads(
                    (version_dir / "_locales" / locale / "messages.json").read_text(encoding="utf-8")
                )
                for k, v in messages.items():
                    if k.lower() == key and isinstance(v, dict) and v.get("message"):
                        text = str(v["message"])
                        placeholders = v.get("placeholders") or {}

                        def fill(m):
                            ph = placeholders.get(m.group(1)) or {}
                            for pk, pv in placeholders.items():
                                if pk.lower() == m.group(1).lower():
                                    ph = pv
                            return str(ph.get("content", m.group(0))) if isinstance(ph, dict) else m.group(0)

                        text = re.sub(r"\$([A-Za-z0-9_@]+)\$", fill, text)
                        return text if "$" not in text else ext_id
            except (OSError, ValueError, AttributeError):
                continue
        return ext_id

    def _scan_firefox_extensions(self) -> dict:
        """Scan Firefox extensions directory and return extension data.

        Returns dict mapping extension_id -> {name, permissions}.
        Returns {} if directory doesn't exist or on any error.
        """
        try:
            profiles_dir = (
                Path.home()
                / "Library"
                / "Application Support"
                / "Firefox"
                / "Profiles"
            )
            if not profiles_dir.exists():
                return {}

            extensions = {}
            # Scan all profiles
            for profile_dir in profiles_dir.iterdir():
                if not profile_dir.is_dir():
                    continue

                extensions_dir = profile_dir / "extensions"
                if not extensions_dir.exists():
                    continue

                # Firefox extensions can be .xpi files or folders
                for ext_path in extensions_dir.iterdir():
                    # Skip if already processed with different profile
                    if ext_path.name in extensions:
                        continue

                    ext_id = ext_path.stem if ext_path.is_file() else ext_path.name

                    # Try to read manifest from .xpi or folder
                    manifest_path = None
                    if ext_path.is_file():
                        # .xpi files are zip archives, we'd need to extract
                        # For simplicity, use the filename as extension name
                        extensions[ext_id] = {
                            "name": ext_id,
                            "permissions": [],
                        }
                    else:
                        # Check for manifest.json in folder
                        manifest_path = ext_path / "manifest.json"
                        if manifest_path.exists():
                            try:
                                with open(manifest_path, "r") as f:
                                    manifest = json.load(f)
                                name = manifest.get("name", ext_id)
                                permissions = manifest.get("permissions", [])
                                extensions[ext_id] = {
                                    "name": name,
                                    "permissions": permissions,
                                }
                            except (json.JSONDecodeError, IOError):
                                extensions[ext_id] = {
                                    "name": ext_id,
                                    "permissions": [],
                                }
                        else:
                            # No manifest found
                            extensions[ext_id] = {
                                "name": ext_id,
                                "permissions": [],
                            }

            return extensions
        except OSError:
            return {}
        except Exception:
            return {}

    def _scan_safari_extensions(self) -> dict:
        """Scan Safari extensions via pluginkit.

        Real line: "     org.example.App.Extension(5.0.1)\t<uuid>\t<date>\t/path/Ext.appex".
        Returns dict mapping bundle_id -> {name, permissions}.
        """
        extensions = {}
        for point in ("com.apple.Safari.extension", "com.apple.Safari.web-extension"):
            try:
                result = subprocess.run(
                    ["pluginkit", "-mAD", "-p", point],
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    timeout=15,
                )
            except (OSError, subprocess.SubprocessError):
                self._note("Safari extensions (the pluginkit tool didn't run)")
                return extensions
            if result.returncode != 0:
                self._note("Safari extensions (the pluginkit tool failed)")
                return extensions
            for line in result.stdout.splitlines():
                fields = line.split("\t")
                first = fields[0].strip().lstrip("+-!? ").strip()
                if not first or first.startswith("("):
                    continue  # blank line or "(1 plug-in)" summary
                bundle_id = first.split("(")[0].strip()
                if not bundle_id:
                    continue
                path = fields[-1].strip() if len(fields) > 1 else ""
                name = Path(path).stem if path.endswith(".appex") else bundle_id
                extensions[bundle_id] = {"name": name, "permissions": []}
        return extensions

    def _format_extensions_list(self, extension_info: dict) -> str:
        """Format extension info for display.

        Args:
            extension_info: dict mapping "Browser: extension_name" -> {browser, permissions}

        Returns:
            Formatted string with extension names and permissions.
        """
        lines = []
        for display_name in sorted(extension_info.keys()):
            data = extension_info[display_name]
            perms = data.get("permissions", [])
            if perms:
                perm_str = ", ".join(perms[:3])
                if len(perms) > 3:
                    perm_str += f", +{len(perms) - 3} more"
                lines.append(f"  • {display_name} [{perm_str}]")
            else:
                lines.append(f"  • {display_name}")
        return "\n".join(lines)

    def _get_removal_instructions(self, browser: str) -> str:
        """Get browser-specific removal instructions."""
        instructions = {
            "Chrome": (
                "1. Click the Extensions icon in Chrome toolbar\n"
                "2. Find the extension in the list\n"
                "3. Click the menu icon (...) and select 'Remove'\n"
                "Alternatively: chrome://extensions/"
            ),
            "Firefox": (
                "1. Open Firefox and go to about:addons\n"
                "2. Click 'Extensions' in the left sidebar\n"
                "3. Find the extension and click 'Remove'\n"
                "Or use Firefox menu > Add-ons > Extensions"
            ),
            "Safari": (
                "1. Open Safari and go to Settings\n"
                "2. Click the 'Extensions' tab\n"
                "3. Find the extension and click 'Uninstall'"
            ),
        }
        return instructions.get(browser, "Go to your browser's extension/add-ons settings and remove the extension.")


def _version_key(name: str):
    """Sort '9.1.0_0' before '10.0.0_0' by comparing numbers, not text."""
    return tuple(int(n) for n in re.findall(r"\d+", name))
