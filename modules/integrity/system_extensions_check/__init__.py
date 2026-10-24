import re
import subprocess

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
    name = "system_extensions_check"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get system extensions list
        output = self._run_systemextensionsctl()
        if not output.strip():
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "Couldn't list your system extensions (the command failed or "
                    "printed nothing), so they were not checked."
                ),
            )

        # Parse extensions
        extensions = _parse_systemextensionsctl(output)

        if not extensions and not re.search(r"^\s*0 extension", output, re.M):
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "Your Mac's system extensions list came back in a form Reclaim City "
                    "couldn't read, so it was not checked."
                ),
            )

        if not extensions:
            findings.append(
                Finding(
                    title="No system extensions found",
                    description=(
                        "No system extensions are installed on this device. "
                        "If you use third-party endpoint security, networking, or driver software, "
                        "check that their extensions are properly installed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "no_extensions"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Count extension types and states
        total_count = len(extensions)
        active_count = sum(1 for e in extensions if e["state"] == "activated_enabled")
        waiting_count = sum(
            1 for e in extensions if e["state"] == "activated_waiting_for_user"
        )
        terminated_count = sum(1 for e in extensions if e["state"] == "terminated")

        # Identify extension types
        endpoint_security_exts = [
            e
            for e in extensions
            if e.get("category")
            == "com.apple.system-extension.endpoint-security"
        ]
        network_exts = [
            e
            for e in extensions
            if e.get("category") == "com.apple.system-extension.network-extension"
        ]
        driver_exts = [
            e
            for e in extensions
            if e.get("category") == "com.apple.system-extension.driver-extension"
        ]

        # Identify known security products
        known_security_products = _identify_known_security_products(extensions)

        # List all extensions as INFO
        all_extensions_text = "\n".join(
            [
                f"  - {e['name']} ({e['state']})"
                for e in extensions
            ]
        )
        findings.append(
            Finding(
                title=f"Installed system add-ons: {total_count} total, {active_count} active",
                description=(
                    f"Found {total_count} system extension(s):\n"
                    f"  Active (activated_enabled): {active_count}\n"
                    f"  Waiting for user: {waiting_count}\n"
                    f"  Terminated: {terminated_count}\n"
                    f"  Endpoint Security: {len(endpoint_security_exts)}\n"
                    f"  Network: {len(network_exts)}\n"
                    f"  Driver: {len(driver_exts)}\n\n"
                    f"Extensions:\n{all_extensions_text}"
                ),
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "extensions_list",
                    "total_count": total_count,
                    "active_count": active_count,
                    "waiting_count": waiting_count,
                    "terminated_count": terminated_count,
                    "endpoint_security_count": len(endpoint_security_exts),
                    "network_count": len(network_exts),
                    "driver_count": len(driver_exts),
                    "known_security_products": known_security_products,
                },
            )
        )

        # Warning: endpoint security extensions in waiting state
        waiting_endpoint_security = [
            e
            for e in endpoint_security_exts
            if e["state"] == "activated_waiting_for_user"
        ]
        if waiting_endpoint_security:
            ext_names = ", ".join([e["name"] for e in waiting_endpoint_security])
            findings.append(
                Finding(
                    title=f"Security software is waiting for your approval ({ext_names})",
                    description=(
                        f"Your Mac found a security tool named {ext_names} that is ready "
                        "to help protect you, but it is paused waiting for your approval "
                        "to start.\n\n"
                        "This is normal.\n\n"
                        "What to do: Open System Settings > General > Login Items & "
                        "Extensions and look in the Extensions section, or check for a "
                        "message near the bottom of Privacy & Security. Click Allow "
                        "next to the name above."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "waiting_endpoint_security",
                        "waiting_extensions": [e["name"] for e in waiting_endpoint_security],
                    },
                )
            )

        # Terminated extensions: usually one that was removed and is waiting for a restart.
        if terminated_count > 0:
            terminated_exts = [e for e in extensions if e["state"] == "terminated"]
            ext_names = ", ".join([e["name"] for e in terminated_exts])
            findings.append(
                Finding(
                    title=f"{terminated_count} system add-on(s) are not running",
                    description=(
                        f"These add-ons are marked as stopped: {ext_names}.\n\n"
                        "This is normal for an add-on that was removed and is waiting for "
                        "a restart to finish. If you still use one of them and it stopped "
                        "working, restarting your Mac or reinstalling it from its official "
                        "website usually fixes it."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "terminated_extensions",
                        "terminated_extensions": [e["name"] for e in terminated_exts],
                    },
                )
            )

        # Warning: no endpoint security extensions
        if not endpoint_security_exts:
            findings.append(
                Finding(
                    title="No security-tool add-ons found",
                    description=(
                        "This check found no third-party security-tool add-ons on your Mac. "
                        "This is not a problem. macOS has built-in protection that works "
                        "well for most people.\n\n"
                        "If you work for a company or school that requires specific security "
                        "software, check with your IT team to make sure it is installed. "
                        "Otherwise, this is normal.\n\n"
                        "What to do: Nothing right now. Just keep your Mac updated."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "no_endpoint_security"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "unable_to_list":
                actions.append(
                    Action(
                        title="Unable to retrieve system extensions",
                        description=(
                            "The systemextensionsctl tool is not available on this system. "
                            "System extensions require macOS 10.15 (Catalina) or later. "
                            "If you are running an older version of macOS, please upgrade to check system extensions."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_extensions":
                actions.append(
                    Action(
                        title="No system extensions found",
                        description=(
                            "No system extensions are currently installed. "
                            "If you use third-party endpoint security or driver software, "
                            "verify it is installed and check the vendor's documentation for any required approval steps."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "extensions_list":
                known_products = finding.data.get("known_security_products", [])
                if known_products:
                    products_text = "\n  ".join(known_products)
                    actions.append(
                        Action(
                            title="System extensions overview",
                            description=(
                                f"System extensions detected from known security products:\n"
                                f"  {products_text}\n\n"
                                f"Total extensions: {finding.data.get('total_count')}\n"
                                f"Active: {finding.data.get('active_count')}\n"
                                f"Awaiting approval: {finding.data.get('waiting_count')}\n"
                                f"Terminated: {finding.data.get('terminated_count')}\n\n"
                                "To manage system extensions, open System Settings > Privacy & Security > Extensions "
                                "and review the status of installed extensions."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                else:
                    actions.append(
                        Action(
                            title="System extensions overview",
                            description=(
                                f"System extensions installed:\n"
                                f"Total: {finding.data.get('total_count')}\n"
                                f"Active: {finding.data.get('active_count')}\n"
                                f"Awaiting approval: {finding.data.get('waiting_count')}\n"
                                f"Terminated: {finding.data.get('terminated_count')}\n\n"
                                "To manage system extensions, open System Settings > Privacy & Security > Extensions "
                                "and review the status of installed extensions."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check == "waiting_endpoint_security":
                waiting = finding.data.get("waiting_extensions", [])
                ext_text = "\n  ".join(waiting)
                actions.append(
                    Action(
                        title="Approve pending endpoint security extensions",
                        description=(
                            f"The following endpoint security extension(s) require approval:\n"
                            f"  {ext_text}\n\n"
                            "To activate them:\n"
                            "1. Open System Settings\n"
                            "2. Navigate to Privacy & Security > Extensions\n"
                            "3. Find the pending extension(s)\n"
                            "4. Click the 'Allow' or 'Approve' button if available\n"
                            "5. You may be prompted to restart or re-authenticate\n\n"
                            "If you don't see the extension listed, it may be under a specific category like "
                            "'Endpoint Security' or 'System Extensions'."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "terminated_extensions":
                terminated = finding.data.get("terminated_extensions", [])
                ext_text = "\n  ".join(terminated)
                actions.append(
                    Action(
                        title="Remove or reinstall terminated extensions",
                        description=(
                            f"The following extension(s) are in a terminated state:\n"
                            f"  {ext_text}\n\n"
                            "To resolve this:\n"
                            "1. Open System Settings > Privacy & Security > Extensions\n"
                            "2. Find the terminated extension(s)\n"
                            "3. Click the remove button (usually an 'X' or '-')\n"
                            "4. If the extension is from a security product, reinstall that product\n"
                            "5. If available, update the product to the latest version\n\n"
                            "If you need help, contact the software vendor's support."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_endpoint_security":
                actions.append(
                    Action(
                        title="Consider installing endpoint security extension",
                        description=(
                            "No third-party endpoint security extensions are currently installed. "
                            "While macOS provides built-in protection via XProtect and Malware Removal Tool, "
                            "many organizations deploy third-party endpoint detection and response (EDR) solutions. "
                            "\n\n"
                            "Common options include:\n"
                            "  - CrowdStrike Falcon\n"
                            "  - Microsoft Defender for macOS\n"
                            "  - SentinelOne Singularity\n"
                            "  - Carbon Black Cloud (VMware)\n"
                            "  - Sophos Endpoint Protection\n"
                            "  - Jamf Protect\n\n"
                            "If your organization requires endpoint security, contact your IT department "
                            "or security team for deployment instructions."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_systemextensionsctl(self) -> str:
        """Run systemextensionsctl list and return output."""
        try:
            result = subprocess.run(
                ["systemextensionsctl", "list"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            return result.stdout if result.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            return ""


def _normalise_state(raw: str) -> str:
    text = raw.strip().strip("[]").strip().lower()
    if text == "activated enabled":
        return "activated_enabled"
    if text == "activated waiting for user":
        return "activated_waiting_for_user"
    if text.startswith("terminated"):
        return "terminated"
    return text.replace(" ", "_") or "unknown"


def _parse_systemextensionsctl(output: str) -> list[dict]:
    """Parse `systemextensionsctl list`.

    Real output (macOS 26): a count line, then per category a header
        --- com.apple.system_extension.cmio (Go to 'System Settings > ...')
        enabled<TAB>active<TAB>teamID<TAB>bundleID (version)<TAB>name<TAB>[state]
    and rows such as
        *<TAB>*<TAB>2MMRE5MTB8<TAB>com.obsproject.obs-studio.mac-camera-extension (32.2.2/31845296735)<TAB>OBS Virtual Camera<TAB>[activated enabled]
    Category names use underscores (endpoint_security, network_extension); they are
    normalised to hyphens here.
    """
    extensions = []
    category = ""
    for raw in output.split("\n"):
        line = raw.rstrip()
        if line.startswith("---"):
            head = line[3:].strip().split(" ")[0]
            category = head.replace("_", "-")
            continue
        fields = line.split("\t")
        if len(fields) < 6 or fields[0] == "enabled":
            continue
        bundle = fields[3].split(" ")[0]
        extensions.append(
            {
                "name": "\t".join(fields[4:-1]).strip() or bundle,
                "state": _normalise_state(fields[-1]),
                "category": category,
                "bundle_id": bundle,
                "team_id": fields[2].strip(),
            }
        )
    return extensions


def _identify_known_security_products(extensions: list[dict]) -> list[str]:
    """Identify known security product extensions from the list."""
    known_products = {
        "com.crowdstrike": "CrowdStrike Falcon",
        "com.crowdstrike.falconxf": "CrowdStrike Falcon",
        "com.sentinelone": "SentinelOne Singularity",
        "com.sentinelone.sentinel": "SentinelOne Singularity",
        "com.vmware.carbonblack": "Carbon Black Cloud",
        "com.sophos": "Sophos Endpoint Protection",
        "com.jamf": "Jamf Protect",
        "com.jamf.protect": "Jamf Protect",
        "com.microsoft.wdav": "Microsoft Defender",
        "com.microsoft.wdav.qs": "Microsoft Defender",
        "com.apple.security": "Apple Security Extension",
    }

    detected = []
    for ext in extensions:
        bundle_id = ext.get("bundle_id", "").lower()
        name = ext.get("name", "").lower()

        for key, product in known_products.items():
            if key in bundle_id or key in name:
                if product not in detected:
                    detected.append(product)
                break

    return detected
