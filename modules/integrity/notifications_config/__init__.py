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
    name = "notifications_config"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "1s"

    def check(self, profile: SystemProfile) -> CheckResult:
        state = self._focus_active()
        if state is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "Couldn't read whether a Focus mode (Do Not Disturb) is on; macOS "
                    "keeps that in a protected file Reclaim City couldn't open."
                ),
            )

        if state:
            line = "A Focus mode (such as Do Not Disturb) is on right now."
        else:
            line = "No Focus mode (Do Not Disturb) appears to be on right now. A Focus started by a schedule or automation may not show up here."
        description = (
            f"{line}\n\nThis check only looks at Focus. It does not read your "
            "per-app notification choices or lock-screen preview setting; see "
            "System Settings > Notifications for those."
        )
        findings = [
            Finding(
                title="Your notification settings",
                description=description,
                severity=Severity.INFO,
                category=self.category,
                data={"check": "notification_info", "focus_active": state},
            )
        ]
        if state:
            findings.append(
                Finding(
                    title="A Focus mode is on",
                    description=(
                        "Notifications may be silenced right now. If you did not turn "
                        "this on (or it is on by a schedule you set), that is fine; if "
                        "you are missing messages, you can turn it off.\n\n"
                        "What to do: Click the Focus icon in Control Center (top-right "
                        "corner), or open System Settings > Focus."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "warning_dnd_enabled"},
                )
            )
        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Fix is informational only - explains notification settings without modifying them."""
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "notification_info":
                actions.append(
                    Action(
                        title="Review notification settings",
                        description=(
                            "To change notification settings, use System Settings > "
                            "Notifications and System Settings > Focus."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "warning_dnd_enabled":
                actions.append(
                    Action(
                        title="A Focus mode is on",
                        description=(
                            "To turn it off, click the Focus icon in Control Center "
                            "(top-right corner) or open System Settings > Focus."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _assertions_path(self) -> Path:
        return Path.home() / "Library" / "DoNotDisturb" / "DB" / "Assertions.json"

    def _focus_active(self) -> bool | None:
        """True if a Focus mode is active now, False if not, None if unreadable.

        macOS records active Focus modes as "storeAssertionRecords" in
        ~/Library/DoNotDisturb/DB/Assertions.json; the key is absent when none is on.
        """
        try:
            data = json.loads(self._assertions_path().read_text())
            records = data["data"]
            if not isinstance(records, list):
                return None
            return any(r.get("storeAssertionRecords") for r in records if isinstance(r, dict))
        except (OSError, ValueError, KeyError, TypeError):
            return None
