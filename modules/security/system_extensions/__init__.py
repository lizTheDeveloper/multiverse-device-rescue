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


_KIND_NAMES = {
    "cmio": "camera",
    "driver_extension": "hardware driver",
    "network_extension": "network",
    "endpoint_security": "security monitoring",
}


class Module(ModuleBase):
    name = "system_extensions"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.system_extensions.unusual_state",
        "security.system_extensions.active_extension",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        extensions = self._list_system_extensions()
        if extensions is None:
            return CheckResult(
                module_name=self.name,
                findings=findings,
                supported=False,
                unsupported_reason=(
                    "macOS did not let this check list your system extensions "
                    "(the systemextensionsctl tool failed or its answer could not "
                    "be read), so none were checked."
                ),
            )

        for ext in extensions:
            team_id = ext.get("team_id", "")
            name = ext.get("name") or ext.get("bundle_id", "an unnamed extension")
            state = ext.get("state", "").lower()
            category = ext.get("category", "")
            version = ext.get("version", "")
            where = f"Team ID: {team_id}. " if team_id else ""
            vers = f"Version: {version}. " if version else ""
            kind_name = _KIND_NAMES.get(category, category.replace("_", " "))
            kind = f"Type: {kind_name}. " if category else ""

            if "waiting for user" in state:
                findings.append(
                    Finding(
                        title=(
                            f"A piece of software called {name} is waiting for your approval"
                        ),
                        description=(
                            f"A background tool named '{name}' is installed but paused, "
                            f"waiting for you to allow it. {where}{kind}{vers}\n\n"
                            "What to do: If you don't recognize the name, don't approve "
                            "it; look it up first. If you do, open System Settings > "
                            "General > Login Items & Extensions (or Privacy & Security) "
                            "and allow it there."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.system_extensions.unusual_state",
                        data={
                            "check": "unusual_state",
                            "team_id": team_id,
                            "name": name,
                            "state": state,
                            "category": category,
                        },
                    )
                )
            elif state.startswith("activated") and "enabled" in state:
                findings.append(
                    Finding(
                        title=f"Active system extension: {name}",
                        description=(
                            f"The system extension '{name}' is installed and running. "
                            f"{where}{vers}{kind}"
                            "System extensions run with more access than ordinary apps, "
                            "and most come from apps you installed yourself (camera, "
                            "VPN, security or hardware tools). If you don't recognize "
                            "it, look up the app that installed it. You can manage "
                            "extensions in System Settings > General > Login Items & Extensions."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.system_extensions.active_extension",
                        data={
                            "check": "active_extension",
                            "team_id": team_id,
                            "name": name,
                            "state": state,
                            "category": category,
                        },
                    )
                )
            else:
                # Turned off, or leftover from an uninstalled app. Worth a note, not an alarm.
                findings.append(
                    Finding(
                        title=f"System extension not running: {name}",
                        description=(
                            f"The system extension '{name}' is installed but is not "
                            f"running (macOS reports: '{state}'). {where}{kind}{vers}"
                            "This is usually left over from an app that was removed or "
                            "an extension that was switched off, and it is not "
                            "active. You can review it in System Settings > General > "
                            "Login Items & Extensions."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.system_extensions.unusual_state",
                        data={
                            "check": "unusual_state",
                            "team_id": team_id,
                            "name": name,
                            "state": state,
                            "category": category,
                        },
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            name = finding.data.get("name", "unknown")
            state = finding.data.get("state", "unknown")

            if check == "active_extension":
                actions.append(
                    Action(
                        title=f"Review and manage active extension: {name}",
                        description=(
                            f"The system extension '{name}' is currently activated. "
                            "To manage this extension, open System Settings > "
                            "General > Login Items & Extensions. "
                            "Review the extension and disable it if you no longer need it."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )
            elif check == "unusual_state":
                actions.append(
                    Action(
                        title=f"Review extension in unusual state: {name}",
                        description=(
                            f"The system extension '{name}' is in state '{state}'. "
                            "To resolve this, open System Settings > "
                            "General > Login Items & Extensions and "
                            "approve the extension. If you don't trust this extension, "
                            "reject it or contact your system administrator."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                        error=None,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _list_system_extensions(self) -> list[dict] | None:
        """List all system extensions via systemextensionsctl.

        Returns a list of dicts (team_id, bundle_id, name, version, state,
        category). Returns None if the tool failed or its output could not be
        read, so the caller never reports "none installed" for a failed read.
        """
        try:
            result = subprocess.run(
                ["systemextensionsctl", "list"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None

        extensions = []
        category = ""
        stated_count = None
        for line in result.stdout.split("\n"):
            m = re.match(r"\s*(\d+) extension\(s\)", line)
            if m:
                stated_count = int(m.group(1))
                continue
            m = re.match(r"---\s+com\.apple\.system_extension\.(\S+)", line)
            if m:
                category = m.group(1)
                continue
            ext = self._parse_extension_line(line)
            if ext:
                ext["category"] = category
                extensions.append(ext)

        if stated_count is None and result.stdout.strip():
            return None
        if stated_count is not None and stated_count != len(extensions):
            # macOS said there are N extensions but we could read a different number.
            return None
        return extensions

    def _parse_extension_line(self, line: str) -> dict | None:
        """Parse one row of `systemextensionsctl list`.

        Real format (tab separated; the first two columns are `*` or blank):
        *\t*\tTEAMID\tcom.vendor.bundle (1.0/42)\tDisplay Name\t[activated enabled]
        """
        fields = line.rstrip("\n").split("\t")
        if len(fields) < 6:
            return None
        team_id, bundle_ver, name, state = (f.strip() for f in fields[-4:])
        if team_id == "teamID":
            return None  # the column header row
        m = re.match(r"^(\S+)\s+\(([^)]*)\)$", bundle_ver)
        sm = re.match(r"^\[(.*)\]$", state)
        if not m or not sm:
            return None  # header row or something else
        return {
            "team_id": team_id,
            "bundle_id": m.group(1),
            "name": name or m.group(1),
            "version": m.group(2),
            "state": sm.group(1).strip(),
        }
