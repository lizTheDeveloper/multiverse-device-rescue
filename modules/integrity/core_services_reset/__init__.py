import os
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
    name = "core_services_reset"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    def check(self, profile: SystemProfile) -> CheckResult:
        # Older macOS kept the app list in ~/Library/Caches/*.csstore files; macOS 26
        # has none, so the only reliable source is lsregister's own dump.
        count = self._count_app_registrations()

        if count is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "The Launch Services app list couldn't be read (lsregister "
                    "failed, was missing or took too long), so it was not checked."
                ),
            )

        return CheckResult(
            module_name=self.name,
            findings=[
                Finding(
                    title=f"App registration database: {count} entries",
                    description=(
                        f"Your Mac's Launch Services list (what it uses to decide "
                        f"which app opens which file) has {count} entries. That "
                        "count includes system components, helper tools and plug-ins "
                        "as well as apps, so a few thousand is normal. This is a "
                        "count only; it is not a sign of a problem.\n\n"
                        "What to do: Nothing, unless the wrong app opens your files. "
                        "In that case a technical helper can rebuild the list with "
                        "the lsregister tool."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "status", "registration_count": count},
                )
            ],
        )

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "status":
                count = finding.data.get("registration_count", 0)
                actions.append(
                    Action(
                        title="Launch Services database status report",
                        description=(
                            f"Launch Services lists {count} entries. If files open in the "
                            "wrong app, a technical helper can rebuild the list with the "
                            "lsregister command."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _count_app_registrations(self) -> int | None:
        """Count app registrations using lsregister -dump."""
        try:
            lsregister_path = (
                "/System/Library/Frameworks/CoreServices.framework/Frameworks/"
                "LaunchServices.framework/Support/lsregister"
            )

            # Check if lsregister exists
            if not os.path.exists(lsregister_path):
                return None

            result = subprocess.run(
                [lsregister_path, "-dump"],
                capture_output=True,
                text=True,
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=90,
            )

            if result.returncode != 0:
                return None

            # Count bundle id entries
            count = result.stdout.count("bundle id:")
            return count

        except (OSError, subprocess.SubprocessError):
            return None
