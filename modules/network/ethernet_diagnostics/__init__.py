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
    name = "ethernet_diagnostics"
    category = "network"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"
    emits_codes = [
        "network.ethernet_diagnostics.no_ethernet",
        "network.ethernet_diagnostics.interface_inactive",
        "network.ethernet_diagnostics.self_assigned_ip",
        "network.ethernet_diagnostics.non_standard_mtu",
        "network.ethernet_diagnostics.link_speed_mismatch",
        "network.ethernet_diagnostics.high_packet_errors",
        "network.ethernet_diagnostics.ethernet_summary",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get Ethernet interfaces
        interfaces = self._get_ethernet_interfaces()
        if interfaces is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "macOS didn't give a list of network ports, so Ethernet wasn't checked."
                ),
            )
        if not interfaces:
            findings.append(
                Finding(
                    title="No Ethernet ports found",
                    description="No Ethernet adapters detected on this system.",
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.ethernet_diagnostics.no_ethernet",
                    data={"check": "no_ethernet"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Check each Ethernet interface
        for iface in interfaces:
            findings.extend(self._check_interface(iface))

        # Add summary if we found any interfaces
        if interfaces:
            summary = self._get_summary(interfaces)
            if summary:
                findings.append(summary)

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Provide informational guidance on Ethernet connectivity issues."""
        actions = []

        for finding in findings.findings:
            check_type = finding.data.get("check")

            if check_type == "self_assigned_ip":
                title = "DHCP failure detected - no valid IP address"
                description = (
                    "Your Ethernet interface has a self-assigned IP (169.254.x.x), "
                    "which means DHCP failed to assign a valid address.\n"
                    "Steps to resolve:\n"
                    "1. Check that your Ethernet cable is firmly connected\n"
                    "2. Verify the cable works (try different cable or port)\n"
                    "3. Restart your Mac: Apple menu > Restart\n"
                    "4. If using a dock/adapter, try a different USB-C/Thunderbolt port\n"
                    "5. Reset DHCP: System Settings > Network > Ethernet > Advanced > TCP/IP > Renew DHCP Lease\n"
                    "6. If problem persists, the adapter may be faulty - try a different adapter\n"
                    "\n"
                    "Your Ethernet port has no network connectivity until this is resolved."
                )

            elif check_type == "link_speed_mismatch":
                title = "Link speed mismatch - poor cable or switch port"
                description = (
                    "Your Ethernet is negotiated at 100 Mbps on a gigabit-capable adapter. "
                    "This typically indicates a bad cable, bad switch port, or driver issue.\n"
                    "Steps to resolve:\n"
                    "1. Try a different Ethernet cable (especially if it's old or coiled tightly)\n"
                    "2. Connect to a different port on your switch/hub/router\n"
                    "3. Verify the cable is not damaged or bent\n"
                    "4. For USB-C docks: try a different dock or USB-C port on your Mac\n"
                    "5. Check if your switch port is set to auto-negotiate (not forced to 100 Mbps)\n"
                    "6. Update your Mac's drivers/firmware\n"
                    "\n"
                    "A gigabit connection should negotiate at 1000 Mbps. "
                    "100 Mbps limits bandwidth significantly."
                )

            elif check_type == "high_packet_errors":
                title = "High packet error rate - cable or hardware issue"
                description = (
                    "Your Ethernet interface is reporting packet errors above 1%. "
                    "This indicates a hardware or cable problem.\n"
                    "Steps to resolve:\n"
                    "1. Replace the Ethernet cable (try a different cable first)\n"
                    "2. Connect to a different port on your switch/router\n"
                    "3. For docking stations/adapters:\n"
                    "   - Try the adapter in a different USB-C port\n"
                    "   - Try a different docking station\n"
                    "   - Update the adapter's firmware if available\n"
                    "4. Check your router/switch for issues\n"
                    "5. If errors persist, the adapter may be faulty\n"
                    "\n"
                    "High error rates cause slowdowns and connection drops."
                )

            elif check_type == "non_standard_mtu":
                title = "Non-standard MTU setting"
                description = (
                    "Your Ethernet MTU (Maximum Transmission Unit) is not 1500, "
                    "which is the standard for Ethernet.\n"
                    "This may cause compatibility issues or reduced performance.\n"
                    "Steps to resolve:\n"
                    "1. Open System Settings > Network > Ethernet > Advanced > Hardware\n"
                    "2. Check the MTU setting (should be 1500)\n"
                    "3. If it's not 1500, change it back to 1500\n"
                    "4. Click OK and reconnect\n"
                    "\n"
                    "Only change MTU if you specifically know your network requires it."
                )

            elif check_type == "interface_inactive":
                title = "Ethernet interface is inactive"
                description = (
                    "Your Ethernet interface is not active (no link detected).\n"
                    "Steps to resolve:\n"
                    "1. Check that your Ethernet cable is firmly connected\n"
                    "2. Verify the cable is not damaged\n"
                    "3. Try connecting to a different port on your switch/router\n"
                    "4. Try a different Ethernet cable\n"
                    "5. For USB-C docks: try a different USB-C port on your Mac\n"
                    "6. Restart your Mac\n"
                    "7. If the interface still doesn't activate, the adapter may be faulty\n"
                    "\n"
                    "No link means the physical connection is not established."
                )

            elif check_type == "ethernet_summary":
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

    def _get_ethernet_interfaces(self) -> Optional[list[str]]:
        """Ethernet-type ports: [] if there are none, None if the list couldn't be read.

        Real `networksetup -listallhardwareports` layout:
            Hardware Port: AX88179B
            Device: en14
            Ethernet Address: aa:bb:...
        A USB adapter is named after its chip, not "Ethernet", so devices that
        system_profiler lists under SPEthernetDataType (BSD Device Name) count too.
        """
        try:
            result = subprocess.run(
                ["networksetup", "-listallhardwareports"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.SubprocessError, OSError):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None

        profiler_devices = self._profiler_ethernet_devices()
        interfaces: list[str] = []
        port = None
        device = None

        def consider(mac: str | None):
            if device is None or port is None:
                return
            looks_ethernet = bool(re.search(r"ethernet|\blan\b", port, re.IGNORECASE))
            listed = device in profiler_devices
            # A locally administered MAC (second-lowest bit of the first byte set) with
            # no system_profiler entry is a virtual interface: nothing to plug into.
            virtual = False
            if mac and not listed:
                try:
                    virtual = bool(int(mac.split(":")[0], 16) & 0x02)
                except ValueError:
                    virtual = False
            if (looks_ethernet or listed) and not virtual and device not in interfaces:
                interfaces.append(device)

        for raw in result.stdout.split("\n"):
            line = raw.strip()
            if line.startswith("Hardware Port:"):
                consider(None)  # previous port had no MAC line
                port = line.split(":", 1)[1].strip()
                device = None
            elif line.startswith("Device:") and port is not None:
                device = line.split(":", 1)[1].strip()
            elif line.startswith("Ethernet Address:") and device is not None:
                consider(line.split(":", 1)[1].strip())
                port = device = None
        consider(None)
        return interfaces

    def _profiler_ethernet_devices(self) -> set[str]:
        try:
            result = subprocess.run(
                ["system_profiler", "SPEthernetDataType"],
                capture_output=True,
                text=True,
                timeout=15,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.SubprocessError, OSError):
            return set()
        if result.returncode != 0:
            return set()
        return set(re.findall(r"BSD Device Name:\s*(\S+)", result.stdout))

    def _check_interface(self, interface: str) -> list[Finding]:
        """Check a single Ethernet interface for issues."""
        findings = []

        # Get interface info via ifconfig
        iface_info = self._get_interface_info(interface)
        if not iface_info:
            return findings

        # Check link status
        is_active = iface_info.get("is_active")
        if is_active is None:
            return findings  # the port reported no link status; nothing to say
        if not is_active:
            findings.append(
                Finding(
                    title=f"Your Ethernet connection ({interface}) is not active",
                    description=(
                        f"Your computer sees the Ethernet port {interface}, but it is "
                        "not currently connected to a network. This usually means the "
                        "cable is unplugged, or the other end (like your router) is off.\n\n"
                        "What to do: Check that your Ethernet cable is firmly plugged "
                        "into both your computer and your router or wall port. If it "
                        "is plugged in, try unplugging and replugging it, or try a different "
                        "cable."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.ethernet_diagnostics.interface_inactive",
                    data={
                        "check": "interface_inactive",
                        "interface": interface,
                        "target": interface,
                    },
                )
            )
            return findings

        # Get IP info
        ip_addr = iface_info.get("ip_address", "")

        # Check for self-assigned IP
        if ip_addr.startswith("169.254."):
            findings.append(
                Finding(
                    title=f"Ethernet {interface} could not get a network address",
                    description=(
                        f"Your Ethernet port {interface} is connected, but it could not "
                        "get a proper network address from your router. Instead, it assigned "
                        f"itself a temporary address ({ip_addr}), which means you likely "
                        "have no internet access.\n\n"
                        "What to do: Restart your router and wait a minute, then check "
                        "if your connection returns. If it does not, try unplugging and "
                        "replugging the Ethernet cable."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="network.ethernet_diagnostics.self_assigned_ip",
                    data={
                        "check": "self_assigned_ip",
                        "interface": interface,
                        "target": interface,
                        "ip_address": ip_addr,
                    },
                )
            )

        # Get link speed
        speed_mbps = iface_info.get("speed_mbps")
        if speed_mbps:
            findings.extend(self._check_link_speed(interface, f"{speed_mbps} Mbps"))

        # Check MTU
        mtu = iface_info.get("mtu", 0)
        if mtu > 0 and mtu != 1500:
            findings.append(
                Finding(
                    title=f"Ethernet {interface} has an unusual data size setting",
                    description=(
                        f"Your Ethernet port {interface} is set to handle data chunks "
                        f"of size {mtu}. The standard size is 1500. This setting is usually "
                        "chosen by your network equipment, not by a person. It is unlikely "
                        "to cause problems, but it can sometimes make certain websites "
                        "or apps load slowly.\n\n"
                        "What to do: Nothing right now. If you notice slow internet speeds, "
                        "try restarting your router."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.ethernet_diagnostics.non_standard_mtu",
                    data={
                        "check": "non_standard_mtu",
                        "interface": interface,
                        "target": interface,
                        "mtu": mtu,
                    },
                )
            )

        # Check packet errors
        errors = self._get_packet_errors(interface)
        if errors is not None:
            findings.extend(self._check_packet_errors(interface, errors))

        return findings

    def _get_interface_info(self, interface: str) -> dict:
        """Get interface information via ifconfig.

        Real output of an unplugged port:
            en14: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
                media: autoselect (none)
                status: inactive
        "UP" in the flags only means the port is switched on, not that a cable is in;
        the "status:" line is the link state. is_active is None when it is absent.
        """
        try:
            result = subprocess.run(
                ["ifconfig", interface],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )

            if result.returncode != 0:
                return {}

            info = {"is_active": None, "ip_address": "", "mtu": 0, "speed_mbps": None}
            output = result.stdout

            for line in output.split("\n"):
                stripped = line.strip()
                status = re.match(r"status:\s*(\w+)", stripped)
                if status:
                    info["is_active"] = status.group(1).lower() == "active"
                if stripped.startswith("inet "):
                    parts = stripped.split()
                    if len(parts) > 1:
                        info["ip_address"] = parts[1]
                m = re.search(r"\bmtu (\d+)", stripped, re.IGNORECASE)
                if m:
                    info["mtu"] = int(m.group(1))
                # media: autoselect (1000baseT <full-duplex>)
                speed = re.match(r"media:.*\((\d+)base", stripped)
                if speed:
                    info["speed_mbps"] = int(speed.group(1))

            return info
        except (subprocess.SubprocessError, Exception):
            return {}

    def _check_link_speed(self, interface: str, speed: str) -> list[Finding]:
        """Check if link speed is appropriate."""
        findings = []

        # Check for 100 Mbps on gigabit adapter
        if speed.strip() == "100 Mbps":
            # This might be a speed mismatch (gigabit adapter running at 100)
            findings.append(
                Finding(
                    title=f"Ethernet {interface} is connected at 100 Mbps",
                    description=(
                        f"Your Ethernet port {interface} is connected at {speed}. If your "
                        "adapter and router both support faster speeds (like 1000 Mbps), "
                        "this can point to a physical issue. Common causes include a damaged "
                        "cable, a loose connection, or a faulty port. Older routers and "
                        "some adapters only do 100 Mbps, in which case this is normal.\n\n"
                        "What to do: Try a different Ethernet cable. If that does not "
                        "help, try plugging into a different port on your router."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="network.ethernet_diagnostics.link_speed_mismatch",
                    data={
                        "check": "link_speed_mismatch",
                        "interface": interface,
                        "target": interface,
                        "speed": speed,
                    },
                )
            )

        return findings

    def _get_packet_errors(self, interface: str) -> Optional[dict]:
        """Packet counters for one port from `netstat -I <port>`.

        Real output (columns vary, so read the header):
            Name  Mtu   Network     Address            Ipkts Ierrs    Opkts Oerrs  Coll
            en14  1500  <Link#16>   9c:69:d3:b4:cb:c3      0     0        0     0     0
        """
        try:
            result = subprocess.run(
                ["netstat", "-I", interface],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.SubprocessError, OSError):
            return None
        if result.returncode != 0:
            return None

        lines = [l for l in result.stdout.split("\n") if l.strip()]
        if not lines:
            return None
        header = lines[0].split()
        try:
            idx = {name: header.index(name) for name in ("Ipkts", "Ierrs", "Opkts", "Oerrs")}
        except ValueError:
            return None
        for line in lines[1:]:
            parts = line.split()
            if not parts or parts[0] != interface or "<Link" not in line:
                continue
            # The Address column holds a MAC (no spaces), so counting from the right
            # of the header is safe: take columns relative to the end.
            offset = len(parts) - len(header)
            try:
                vals = {k: int(parts[i + offset]) for k, i in idx.items()}
            except (ValueError, IndexError):
                return None
            return {
                "input_errors": vals["Ierrs"],
                "output_errors": vals["Oerrs"],
                "input_packets": vals["Ipkts"],
                "output_packets": vals["Opkts"],
            }
        return None

    def _check_packet_errors(self, interface: str, errors: dict) -> list[Finding]:
        """Check if packet error rate is acceptable."""
        findings = []

        ierrs = errors.get("input_errors", 0)
        oerrs = errors.get("output_errors", 0)
        ipkts = errors.get("input_packets", 1)
        opkts = errors.get("output_packets", 1)

        # Calculate error rates; a handful of packets is too small a sample to judge.
        ierr_rate = (ierrs / ipkts * 100) if ipkts >= 100 else 0
        oerr_rate = (oerrs / opkts * 100) if opkts >= 100 else 0

        # Flag if error rate > 1%
        if ierr_rate > 1.0 or oerr_rate > 1.0:
            findings.append(
                Finding(
                    title=f"Ethernet {interface} is dropping data",
                    description=(
                        f"Your Ethernet port {interface} is making errors while sending "
                        f"or receiving data. We found {ierrs} errors on incoming data "
                        f"({ierr_rate:.2f}%) and {oerrs} on outgoing data ({oerr_rate:.2f}%). "
                        "This usually points to a physical problem, like a bad cable "
                        "or a loose connection.\n\n"
                        "What to do: Try a different Ethernet cable. If the problem continues, "
                        "try a different port on your router."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="network.ethernet_diagnostics.high_packet_errors",
                    data={
                        "check": "high_packet_errors",
                        "interface": interface,
                        "target": interface,
                        "input_error_rate": ierr_rate,
                        "output_error_rate": oerr_rate,
                        "input_errors": ierrs,
                        "output_errors": oerrs,
                    },
                )
            )

        return findings

    def _get_summary(self, interfaces: list[str]) -> Optional[Finding]:
        """Generate informational summary of Ethernet configuration."""
        summary_parts = []

        for iface in interfaces:
            info = self._get_interface_info(iface)
            active = info.get("is_active")
            status = (
                "active" if active else "not connected" if active is False
                else "link status not shown"
            )
            ip = info.get("ip_address") or "no IP"
            mtu = info.get("mtu") or "not shown"

            summary_parts.append(
                f"{iface}: {status} (IP: {ip}, MTU: {mtu})"
            )

        if not summary_parts:
            return None

        description = "\n".join(summary_parts)

        return Finding(
            title="Your Ethernet settings",
            description=description,
            severity=Severity.INFO,
            category=self.category,
            code="network.ethernet_diagnostics.ethernet_summary",
            data={
                "check": "ethernet_summary",
                "interfaces": interfaces,
            },
        )
