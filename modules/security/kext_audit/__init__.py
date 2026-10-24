import subprocess
import os
import plistlib
import re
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

# Common problematic kexts to flag specifically
PROBLEMATIC_KEXTS = {
    "org.virtualbox": {
        "name": "VirtualBox",
        "description": "VirtualBox kernel extension. This is deprecated and unsupported on modern macOS.",
    },
    "com.vmware": {
        "name": "VMware",
        "description": "VMware kernel extension. This is deprecated and unsupported on modern macOS.",
    },
    "com.cisco.anyconnect": {
        "name": "Cisco AnyConnect VPN",
        "description": "Old Cisco VPN kext. May be incompatible with modern macOS.",
    },
    "com.paragon": {
        "name": "Paragon NTFS",
        "description": "Paragon NTFS kernel extension. No longer supported on modern macOS.",
    },
}


class Module(ModuleBase):
    name = "kext_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "3s"

    # Scanned for third-party kexts. An attribute so a test can point it at a
    # fixture directory: the existence check below runs before the `find` call,
    # so on a non-macOS host the scan silently returned nothing.
    extensions_dir = "/Library/Extensions"

    emits_codes = [
        "security.kext_audit.loaded_third_party_kext",
        "security.kext_audit.kext_file",
        "security.kext_audit.system_extensions",
        "security.kext_audit.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get loaded kexts from kextstat
        loaded_kexts = self._get_loaded_kexts()
        loaded_known = loaded_kexts is not None
        loaded_kexts = loaded_kexts or []
        loaded_ids = {k["bundle_id"] for k in loaded_kexts}
        if not loaded_known:
            findings.append(
                Finding(
                    title="Couldn't list the drivers loaded right now",
                    description=(
                        "macOS didn't answer when asked which old-style drivers are loaded, "
                        "so that part wasn't checked. Driver files found below may or may "
                        "not be running."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.kext_audit.couldnt_check",
                    data={"check": "couldnt_check"},
                )
            )

        # Check for third-party loaded kexts
        for kext in loaded_kexts:
            bundle_id = kext["bundle_id"]
            name = kext["name"]
            version = kext.get("version", "unknown")

            # Skip Apple kexts
            if bundle_id.startswith("com.apple."):
                continue

            # Check if kext is unsigned (no version or other signature issues)
            is_unsigned = self._is_unsigned_kext(kext)

            # Check if it's a problematic kext
            is_problematic = False
            problem_info = None
            for prefix, info in PROBLEMATIC_KEXTS.items():
                if bundle_id.startswith(prefix):
                    is_problematic = True
                    problem_info = info
                    break

            # Create finding for third-party kext
            if is_problematic:
                severity = Severity.CRITICAL if is_unsigned else Severity.WARNING
                findings.append(
                    Finding(
                        title=f"Old driver active: {problem_info['name']}",
                        description=(
                            "Your Mac is currently running an old-style driver called "
                            f"{problem_info['name']} ({bundle_id}, version {version}). "
                            f"{problem_info['description']} These "
                            "drivers are no longer supported by Apple and can cause your "
                            "Mac to crash or become unstable.\n\n"
                            "What to do: Find the app that installed this driver and "
                            "check for updates. If no update is available, you may need "
                            "to uninstall that app to stop the driver from running."
                        ),
                        severity=severity,
                        category=self.category,
                        code="security.kext_audit.loaded_third_party_kext",
                        data={
                            "check": "loaded_third_party_kext",
                            "bundle_id": bundle_id,
                            "name": name,
                            "version": version,
                            "is_unsigned": is_unsigned,
                            "source": "kextstat",
                        },
                    )
                )
            else:
                # Generic third-party kext warning
                severity = Severity.CRITICAL if is_unsigned else Severity.WARNING
                findings.append(
                    Finding(
                        title=f"Old driver active: {name}",
                        description=(
                            "Your Mac is currently running an old-style driver called "
                            f"'{name}' ({bundle_id}, version {version}). Apple has "
                            "stopped supporting these drivers, so "
                            "they can cause your Mac to crash or slow down.\n\n"
                            "What to do: Check if the app that installed this driver "
                            "has an update. If not, consider uninstalling the app to "
                            "remove the old driver."
                        ),
                        severity=severity,
                        category=self.category,
                        code="security.kext_audit.loaded_third_party_kext",
                        data={
                            "check": "loaded_third_party_kext",
                            "bundle_id": bundle_id,
                            "name": name,
                            "version": version,
                            "is_unsigned": is_unsigned,
                            "source": "kextstat",
                        },
                    )
                )

        # Check /Library/Extensions/ for kext files
        kext_files = self._get_kext_files()
        for kext_path in kext_files:
            kext_name = Path(kext_path).stem
            bundle_id = self._kext_bundle_id(kext_path)
            if bundle_id and bundle_id in loaded_ids:
                continue  # running: already reported above
            state = (
                "It is not loaded right now, so it is not running."
                if loaded_known
                else "We couldn't tell whether it is running."
            )
            findings.append(
                Finding(
                    title=f"Old-style driver file found: {kext_name}",
                    description=(
                        f"Your Mac has a file named '{kext_name}.kext' in its system folders. "
                        f"{state} These are old-style drivers that Apple no longer "
                        "supports on modern Macs; leftover ones are usually from "
                        "hardware or software you used in the past.\n\n"
                        "What to do: Nothing urgent. If you no longer use the software "
                        "that installed this, use that software's uninstaller; don't "
                        "delete system folders by hand."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.kext_audit.kext_file",
                    data={
                        "check": "kext_file",
                        "path": kext_path,
                        "name": kext_name,
                        "bundle_id": bundle_id,
                        "source": "filesystem",
                    },
                )
            )

        # Third-party system and driver extensions (the modern replacement for kexts)
        sysext = self._get_system_extensions()
        if sysext:
            names = ", ".join(f"{e['name']} ({e['bundle_id']})" for e in sysext)
            findings.append(
                Finding(
                    title=f"Approved system extensions: {len(sysext)}",
                    description=(
                        f"These apps have added system or driver extensions that macOS "
                        f"has approved: {names}. This is normal for virtual cameras, "
                        "VPNs, security tools and hardware drivers. Check that you "
                        "recognise each one.\n\n"
                        "What to do: Open System Settings > General > Login Items & "
                        "Extensions to switch any you don't use off."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.kext_audit.system_extensions",
                    data={"check": "system_extensions", "extensions": sysext},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            bundle_id = finding.data.get("bundle_id")
            kext_name = finding.data.get("name")
            kext_path = finding.data.get("path")

            if check == "loaded_third_party_kext":
                description = (
                    f"'{kext_name}' (ID: {bundle_id}) is an old-style driver. Find the app "
                    f"that installed it and check for an update, or use its uninstaller."
                )
            elif check == "kext_file":
                description = (
                    f"The file '{kext_path}' is left over from software that installed an "
                    f"old-style driver. If you no longer use that software, use its "
                    f"uninstaller rather than deleting the file by hand."
                )
            elif check == "system_extensions":
                continue
            else:
                continue

            actions.append(
                Action(
                    title=f"Remove/unload kext: {kext_name}",
                    description=description,
                    risk_level=RiskLevel.SAFE,
                    success=True,
                    error=None,
                )
            )
        return FixResult(module_name=self.name, actions=actions)

    def _get_loaded_kexts(self) -> list[dict] | None:
        """Parse kextstat output to get list of loaded kexts; None if it couldn't run."""
        kexts = []
        try:
            result = subprocess.run(
                ["kextstat"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None

        lines = result.stdout.strip().split("\n")
        # Skip header line
        for line in lines[1:]:
            if not line.strip():
                continue
            kext = self._parse_kextstat_line(line)
            if kext:
                kexts.append(kext)
        return kexts

    def _kext_bundle_id(self, kext_path: str) -> str | None:
        try:
            with open(Path(kext_path) / "Contents" / "Info.plist", "rb") as f:
                return plistlib.load(f).get("CFBundleIdentifier")
        except Exception:
            return None

    def _get_system_extensions(self) -> list[dict]:
        """Third-party extensions listed by `systemextensionsctl list`."""
        try:
            result = subprocess.run(
                ["systemextensionsctl", "list"],
                capture_output=True,
                text=True,
                timeout=20,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return []
        if result.returncode != 0:
            return []
        found = []
        # Rows: "*\t*\tTEAMID\tbundle.id (ver/build)\tName\t[activated enabled]"
        for line in result.stdout.split("\n"):
            cols = line.split("\t")
            if len(cols) >= 6 and cols[0] in ("*", "") and "activated" in cols[-1]:
                bundle = cols[3].split(" ")[0]
                found.append({"bundle_id": bundle, "name": cols[4], "team_id": cols[2],
                              "state": cols[-1].strip("[] ")})
        return found

    def _parse_kextstat_line(self, line: str) -> dict | None:
        """Parse a single line from kextstat output"""
        # Format: Index Refs Address Size Wired Name (Version) <Linked>
        # Example: 1    0 0xffffff7f80000000 0x1000 0x1000 com.apple.driver.AppleACPIPlatform (1.0) <7 6 5 4 3 1>
        parts = line.split()
        if len(parts) < 6:
            return None

        # Extract bundle ID, version, and linked references
        # Find the bundle ID (format: com.xxx.yyy.zzz)
        bundle_id = None
        version = "unknown"
        has_linked_refs = False

        for i, part in enumerate(parts):
            # Bundle IDs start with a letter and contain dots
            if "." in part and not part.startswith("0x"):
                bundle_id = part
                # Check if next part is version (in parentheses)
                if i + 1 < len(parts):
                    next_part = parts[i + 1]
                    if next_part.startswith("(") and next_part.endswith(")"):
                        version = next_part.strip("()")
                        # Check if there are linked references after version
                        if i + 2 < len(parts) and parts[i + 2].startswith("<"):
                            has_linked_refs = True
                    elif next_part.startswith("<"):
                        has_linked_refs = True
                break

        if not bundle_id:
            return None

        return {
            "bundle_id": bundle_id,
            "name": bundle_id.split(".")[-1],
            "version": version,
            "has_linked_refs": has_linked_refs,
        }

    def _is_unsigned_kext(self, kext: dict) -> bool:
        """Check if a kext is unsigned"""
        # A kext without linked references is likely unsigned or improperly signed
        # kextstat doesn't show signatures; a missing "linked against" list only means
        # the driver depends on nothing, so it is not evidence of an unsigned driver.
        return False

    def _get_kext_files(self) -> list[str]:
        """Find kext files in /Library/Extensions/"""
        kext_files = []
        extensions_dir = str(self.extensions_dir)

        if not os.path.exists(extensions_dir):
            return kext_files

        try:
            result = subprocess.run(
                ["find", extensions_dir, "-name", "*.kext", "-type", "d"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if result.returncode == 0:
                for line in result.stdout.strip().split("\n"):
                    if line.strip():
                        kext_files.append(line.strip())
        except OSError:
            pass

        return kext_files
