import json
import re
import subprocess
from typing import Optional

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
    name = "wifi_security_audit"
    category = "network"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"
    emits_codes = [
        "network.wifi_security_audit.wep_connected",
        "network.wifi_security_audit.open_network_connected",
        "network.wifi_security_audit.wpa2_only",
        "network.wifi_security_audit.wep_saved",
        "network.wifi_security_audit.open_saved",
        "network.wifi_security_audit.wifi_summary",
        "network.wifi_security_audit.security_unknown",
        "network.wifi_security_audit.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        report = self._get_wifi_report()
        if report is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "This Mac's Wi-Fi report couldn't be read (system_profiler "
                    "failed, timed out, or lists no Wi-Fi card), so Wi-Fi "
                    "security was not checked."
                ),
            )
        current_network, nearby, names_hidden = report

        if current_network:
            findings.extend(self._check_current_connection(current_network))

        # Saved/preferred networks (names only; macOS doesn't store their security
        # type where it can be read, so only those also visible nearby are judged)
        saved_networks = self._get_saved_networks()
        judged_count = 0
        if saved_networks is None:
            findings.append(self._couldnt_check_finding(
                "the list of Wi-Fi networks your Mac has saved"))
            saved_networks = []
        elif saved_networks:
            findings.extend(self._check_saved_networks(saved_networks, nearby))
            judged_count = sum(1 for n in saved_networks if n["name"] in nearby)
            unjudged = len(saved_networks) - judged_count
            if unjudged:
                why = (
                    "macOS hides nearby network names from this check unless it has "
                    "Location access"
                    if names_hidden
                    else "only saved networks that are in range right now, with a visible "
                    "name, can be judged"
                )
                findings.append(self._couldnt_check_finding(
                    f"the security type of {unjudged} of your {len(saved_networks)} "
                    f"saved Wi-Fi networks ({why})"))

        summary = self._get_summary(current_network, saved_networks, judged_count)
        if summary:
            findings.append(summary)

        return CheckResult(module_name=self.name, findings=findings)

    def _couldnt_check_finding(self, what: str) -> Finding:
        return Finding(
            title="Couldn't check part of your Wi-Fi settings",
            description=(
                f"This check could not read {what}. That is not the same as a clean "
                "result; the other findings cover only what could be read."
            ),
            severity=Severity.INFO,
            category=self.category,
            code="network.wifi_security_audit.couldnt_check",
            data={"check": "couldnt_check", "what": what},
        )

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Provide informational guidance on Wi-Fi security improvements."""
        actions = []

        for finding in findings.findings:
            check_type = finding.data.get("check")

            if check_type == "wep_connected":
                title = "Immediately disconnect from WEP network"
                description = (
                    "WEP (Wired Equivalent Privacy) is completely broken and provides NO security.\n"
                    "Your traffic can be intercepted in seconds. Immediately:\n"
                    "1. Open System Settings > Wi-Fi\n"
                    "2. Click 'Wi-Fi Details' for your current network\n"
                    "3. Select 'Forget This Network'\n"
                    "4. Contact your network administrator to upgrade to WPA2/WPA3\n"
                    "\n"
                    "Do NOT transmit sensitive data on this network."
                )

            elif check_type == "open_network_connected":
                title = "Disconnect from open/unencrypted network"
                description = (
                    "You are connected to an open (unencrypted) Wi-Fi network. "
                    "Anyone can monitor your traffic.\n"
                    "1. Open System Settings > Wi-Fi\n"
                    "2. Select a different network or disconnect\n"
                    "3. If you must use this network, enable VPN before accessing sensitive data\n"
                    "4. Never access banking, email, or passwords on open networks"
                )

            elif check_type == "wep_saved":
                title = "Remove WEP networks from saved list"
                description = (
                    "WEP networks are saved on your computer. "
                    "Your Mac may auto-connect to these compromised networks.\n"
                    "1. Open System Settings > Wi-Fi\n"
                    "2. Click 'Wi-Fi Details'\n"
                    "3. Select WEP networks and click the '-' button to remove them\n"
                    "4. Ask network owner to upgrade routers to WPA2/WPA3"
                )

            elif check_type == "open_saved":
                title = "Remove open networks from saved list"
                description = (
                    "Open (unencrypted) Wi-Fi networks are saved. "
                    "Your Mac may auto-connect to these.\n"
                    "1. Open System Settings > Wi-Fi\n"
                    "2. Click 'Wi-Fi Details'\n"
                    "3. Select open networks and click '-' to remove them\n"
                    "4. Prefer WPA2/WPA3-secured networks instead"
                )

            elif check_type == "wpa2_only":
                title = "Upgrade to WPA3 if hardware supports it"
                description = (
                    "Your network uses WPA2, which is secure but older. "
                    "WPA3 is recommended for newer hardware.\n"
                    "1. Check if your Wi-Fi hardware supports WPA3\n"
                    "2. On newer Macs (2018+), WPA3 is typically available\n"
                    "3. Ask your network administrator to enable WPA3\n"
                    "4. To verify WPA3 support:\n"
                    "   - Click Wi-Fi menu > 'Wi-Fi Details'\n"
                    "   - Look for 'Security' field\n"
                    "   - Modern hardware should show WPA3 option"
                )

            elif check_type == "wifi_summary":
                # Informational - no action needed
                continue

            else:
                continue

            actions.append(
                Action(
                    title=title,
                    description=description,
                    risk_level=RiskLevel.SAFE,
                    success=True,
                    error=None,
                )
            )

        return FixResult(module_name=self.name, actions=actions)

    def _get_wifi_report(self):
        """Read `system_profiler -json SPAirPortDataType` once.

        Returns (current_network_or_None, nearby, names_hidden) or None if it couldn't be read.
        current_network = {"name", "security"} (name is None when macOS hides the
        SSID, which it does for programs without Location access);
        nearby = {ssid: security} for networks currently in range with a visible name.
        """
        try:
            result = subprocess.run(
                ["system_profiler", "-json", "SPAirPortDataType"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=35,
            )
            if result.returncode != 0:
                return None
            data = json.loads(result.stdout)
            interfaces = data["SPAirPortDataType"][0]["spairport_airport_interfaces"]
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError, TypeError):
            return None
        if not isinstance(interfaces, list):
            return None

        current = None
        nearby = {}
        redacted = 0
        for iface in interfaces:
            if not isinstance(iface, dict) or "spairport_status_information" not in iface:
                continue  # not a Wi-Fi radio (e.g. awdl0)
            for net in iface.get("spairport_airport_other_local_wireless_networks") or []:
                name = net.get("_name")
                if name == "<redacted>":
                    redacted += 1
                elif not name:
                    continue  # a hidden-SSID network: nothing to judge, not a redaction
                else:
                    nearby[name] = _security_label(net.get("spairport_security_mode"))
            if iface.get("spairport_status_information") == "spairport_status_connected":
                info = iface.get("spairport_current_network_information") or {}
                name = info.get("_name")
                current = {
                    "name": None if (not name or name == "<redacted>") else name,
                    "security": _security_label(info.get("spairport_security_mode")),
                }
        # macOS redacts names for every entry at once (no Location access)
        return current, nearby, bool(redacted) and not nearby

    def _get_saved_networks(self):
        """Names of saved Wi-Fi networks; None if the list couldn't be read."""
        try:
            result = subprocess.run(
                ["networksetup", "-listpreferredwirelessnetworks", "en0"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0 or "Preferred networks" not in result.stdout:
            return None
        return [
            {"name": line.strip()}
            for line in result.stdout.split("\n")[1:]
            if line.strip()
        ]

    def _check_current_connection(self, current_network: dict) -> list[Finding]:
        """Check security of current Wi-Fi connection."""
        findings = []
        security = (current_network.get("security") or "unknown").lower()
        # macOS hides the network's name from programs without Location access
        network_name = current_network.get("name") or "your current network"
        quoted = f"'{network_name}'" if current_network.get("name") else network_name

        # Check for WEP
        if "wep" in security:
            findings.append(
                Finding(
                    code="network.wifi_security_audit.wep_connected",
                    title=f"Your Wi-Fi {quoted} uses WEP, which is easy to break",
                    description=(
                        f"Your Mac is connected to {quoted}, which uses WEP. WEP "
                        "is an old security type that is easily broken. "
                        "This means people nearby can read your internet traffic, including "
                        "passwords and messages.\n\n"
                        "What to do: Open System Settings > Wi-Fi, select your current "
                        "network, and click 'Forget This Network'. "
                        "Connect to a different, secure network instead. Do not use this "
                        "one for sensitive tasks."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    data={
                        "check": "wep_connected",
                        "network": network_name,
                        "security": security,
                    },
                )
            )

        elif security == "unknown":
            findings.append(
                Finding(
                    title="Couldn't read your Wi-Fi's security type",
                    description=(
                        f"Your Mac is connected to {quoted}, but Reclaim City "
                        "could not read what kind of security it uses. The security "
                        "type was not checked, so this result does not say whether the "
                        "network is protected or not.\n\n"
                        "What to do: Open System Settings > Wi-Fi and look at the "
                        "network's details to see its security type yourself."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.wifi_security_audit.security_unknown",
                    data={
                        "check": "security_unknown",
                        "network": network_name,
                    },
                )
            )

        # Check for open/none security
        elif security in ("none", "open"):
            findings.append(
                Finding(
                    code="network.wifi_security_audit.open_network_connected",
                    title=f"You are connected to an open Wi-Fi network: {quoted}",
                    description=(
                        f"Your Mac is connected to {quoted}, which has no encryption. "
                        "This means anyone on the same Wi-Fi can see your internet traffic, "
                        "including passwords and messages.\n\n"
                        "What to do: Open System Settings > Wi-Fi and connect to a different, "
                        "secure network. "
                        "If you must use this one, turn on a VPN before doing anything sensitive."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "open_network_connected",
                        "network": network_name,
                        "security": security,
                    },
                )
            )

        # Check for WPA2 (warn to upgrade to WPA3)
        elif "wpa2" in security and "wpa3" not in security:
            findings.append(
                Finding(
                    code="network.wifi_security_audit.wpa2_only",
                    title="Your Wi-Fi uses WPA2, which is secure but older",
                    description=(
                        f"You are connected to {quoted} using WPA2. This is a "
                        "secure standard, but it is older. "
                        "Newer Wi-Fi uses WPA3, which is harder to break. This is a normal, "
                        "safe setup and needs no action.\n\n"
                        "What to do: Nothing urgent. If you control the Wi-Fi router, "
                        "you can ask your provider or IT to enable WPA3."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "wpa2_only",
                        "network": network_name,
                        "security": security,
                    },
                )
            )

        return findings

    def _check_saved_networks(self, saved_networks: list[dict], nearby: dict) -> list[Finding]:
        """Check saved networks that are also in range right now (their security can be read)."""
        findings = []
        weak_networks = {"wep": [], "open": []}

        for network in saved_networks:
            network_name = network.get("name", "")
            security = (nearby.get(network_name) or "unknown").lower()

            if "wep" in security:
                weak_networks["wep"].append(network_name)
            elif security in ("none", "open"):
                weak_networks["open"].append(network_name)

        # Report WEP networks in saved list
        if weak_networks["wep"]:
            findings.append(
                Finding(
                    code="network.wifi_security_audit.wep_saved",
                    title=(
                        f"Your Mac remembers {len(weak_networks['wep'])} Wi-Fi networks with weak WEP"
                    ),
                    description=(
                        f"Your Mac has saved {len(weak_networks['wep'])} networks that "
                        f"use WEP: {', '.join(weak_networks['wep'])}. "
                        "WEP is easily broken, so your Mac might automatically connect "
                        "to these unsafe networks when it sees them.\n\n"
                        "What to do: Open System Settings > Wi-Fi, click 'Wi-Fi Details', "
                        "select these networks, and click the '-' button to remove them."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "wep_saved",
                        "networks": weak_networks["wep"],
                    },
                )
            )

        # Report open networks in saved list
        if weak_networks["open"]:
            findings.append(
                Finding(
                    code="network.wifi_security_audit.open_saved",
                    title=(
                        f"Your Mac remembers {len(weak_networks['open'])} open Wi-Fi networks"
                    ),
                    description=(
                        f"Your Mac has saved {len(weak_networks['open'])} networks with "
                        f"no password: {', '.join(weak_networks['open'])}. "
                        "Because they are open, people nearby can see your internet traffic. "
                        "Your Mac might connect to them automatically.\n\n"
                        "What to do: Open System Settings > Wi-Fi, click 'Wi-Fi Details', "
                        "select these networks, and click the '-' button to remove them."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "open_saved",
                        "networks": weak_networks["open"],
                    },
                )
            )

        return findings

    def _get_summary(
        self, current_network: Optional[dict], saved_networks: list[dict],
        judged: int = 0,
    ) -> Optional[Finding]:
        """Generate informational summary of Wi-Fi security configuration."""
        if not current_network and not saved_networks:
            return None

        summary_parts = []

        if current_network:
            security = current_network.get("security") or "security type not readable"
            summary_parts.append(
                f"Currently connected to: {current_network.get('name') or 'a network (name hidden by macOS)'} ({security})"
            )

        saved_count = len(saved_networks)
        summary_parts.append(
            f"Saved networks: {saved_count}; the security type of {judged} of them could be checked "
            "(only saved networks in range with a visible name can be)"
        )

        description = "\n".join(summary_parts)

        return Finding(
            code="network.wifi_security_audit.wifi_summary",
            title="Your Wi-Fi security settings",
            description=description,
            severity=Severity.INFO,
            category=self.category,
            data={
                "check": "wifi_summary",
                "current_network": (current_network.get("name") if current_network else None),
                "saved_networks_count": saved_count,
            },
        )


def _security_label(mode) -> str:
    """'spairport_security_mode_wpa2_personal_mixed' -> 'wpa2 personal mixed'; None -> 'unknown'."""
    if not isinstance(mode, str) or not mode:
        return "unknown"
    label = mode.replace("spairport_security_mode_", "").replace("_", " ").strip()
    return label or "unknown"
