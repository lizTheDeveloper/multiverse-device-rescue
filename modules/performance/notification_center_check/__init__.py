import os
import plistlib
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

# Thresholds
APPS_WARNING_THRESHOLD = 50
DB_SIZE_WARNING_BYTES = 500 * 1024 * 1024  # 500 MB
ALERT_APPS_WARNING_THRESHOLD = 10

# Apps that typically shouldn't send notifications (notification-heavy bloat)
BLOAT_APPS = {
    "Games",
    "Flashcard Hero",
    "Poker",
    "Chess",
    "Solitaire",
    "Sudoku",
    "Minesweeper",
}


class Module(ModuleBase):
    name = "notification_center_check"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "3s"

    emits_codes = ["performance.notification_center_check.couldnt_check"]

    # Filesystem locations this module reads, as attributes so a test can point
    # them at a fixture instead of the running user's real home directory.
    # None means "derive from Path.home() at call time".
    ncprefs_path: Path | None = None
    notification_center_dir: Path | None = None

    def _ncprefs_path(self) -> Path:
        if self.ncprefs_path is not None:
            return Path(self.ncprefs_path)
        return Path.home() / "Library" / "Preferences" / "com.apple.ncprefs.plist"

    def _notification_center_dir(self) -> Path:
        if self.notification_center_dir is not None:
            return Path(self.notification_center_dir)
        return Path.home() / "Library" / "Application Support" / "NotificationCenter"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check notification database size
        db_finding = self._check_database_size()
        if db_finding:
            findings.append(db_finding)

        # Count apps with notification permissions and check styles
        apps_info = self._get_notification_apps()
        if apps_info is None:
            findings.append(
                Finding(
                    title="Couldn't read your notification settings",
                    description=(
                        "The list of apps in your notification settings could not be "
                        "read, so it was not checked. That is not the same as having "
                        "no apps listed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.notification_center_check.couldnt_check",
                    data={"check": "couldnt_check"},
                )
            )
        if apps_info:
            apps_count = apps_info.get("app_count", 0)

            # Check if too many apps have permissions
            if apps_count > APPS_WARNING_THRESHOLD:
                findings.append(
                    Finding(
                        title=(
                            f"Many apps are listed in your notification settings ({apps_count})"
                        ),
                        description=(
                            f"System Settings > Notifications lists {apps_count} apps. "
                            "Not all of them are allowed to notify you; the list also "
                            "includes apps that have never asked. A long list is normal "
                            "and not a fault, but it is easier to stay focused if you "
                            "turn off apps you don't need to hear from.\n\n"
                            "What to do: Open System Settings > Notifications and turn "
                            "off notifications for apps you rarely use. You can leave "
                            "them on for important ones like Messages or Mail."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "app_count": apps_count,
                            "check": "app_permission_count",
                        },
                    )
                )

            # Add info summary
            findings.append(
                Finding(
                    title="Your notification settings",
                    description=(
                        f"Apps listed in Notifications settings: {apps_count}\n"
                        "Alert style and Do Not Disturb were not checked (this Mac "
                        "stores them in a form this checkup does not read)."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "app_count": apps_count,
                        "check": "configuration_summary",
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """
        Provide informational actions for notification center health.
        This is a diagnostic tool - it suggests actions but never modifies settings.
        """
        actions = []

        for finding in findings.findings:
            check_type = finding.data.get("check")

            if check_type == "database_size":
                db_size = finding.data.get("db_size_bytes", 0)
                actions.append(
                    Action(
                        title="Notification database is bloated",
                        description=(
                            f"Notification Center database is {_fmt_bytes(db_size)}, "
                            f"exceeding the 500MB threshold. This can cause UI lag and performance issues.\n"
                            f"To resolve:\n"
                            f"  1. Open System Settings > Notifications\n"
                            f"  2. Review and disable notifications for apps you don't actively use\n"
                            f"  3. Consider disabling notifications for background apps\n"
                            f"  4. Disable notifications for games and entertainment apps"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check_type == "app_permission_count":
                app_count = finding.data.get("app_count", 0)
                actions.append(
                    Action(
                        title="Review the apps in your notification settings",
                        description=(
                            f"{app_count} apps are listed in your notification settings.\n"
                            f"To resolve:\n"
                            f"  1. Open System Settings > Notifications\n"
                            f"  2. Open an app you don't need to hear from\n"
                            f"  3. Turn off 'Allow Notifications'\n"
                            f"  4. Focus on keeping only essential apps (mail, messages, calendar)"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )


        return FixResult(module_name=self.name, actions=actions)

    def _check_database_size(self) -> Finding | None:
        """Check notification database size at ~/Library/Application Support/NotificationCenter/"""
        try:
            nc_path = self._notification_center_dir()
            if not nc_path.exists():
                return None

            total_size = 0
            for root, dirs, files in os.walk(nc_path):
                for file in files:
                    file_path = Path(root) / file
                    try:
                        total_size += file_path.stat().st_size
                    except OSError:
                        pass

            if total_size > DB_SIZE_WARNING_BYTES:
                return Finding(
                    title=(
                        f"Your notification storage is taking up a lot of space ({_fmt_bytes(total_size)})"
                    ),
                    description=(
                        "Your Mac stores past notifications in a file that is currently "
                        f"{_fmt_bytes(total_size)}. This is larger than usual and can "
                        "make your screen feel slow when you open the notification panel.\n\n"
                        "What to do: Click the date and time in the menu bar to open "
                        "Notification Center and clear old notifications."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "db_size_bytes": total_size,
                        "check": "database_size",
                    },
                )

        except Exception:
            # Silently ignore errors accessing the database
            pass

        return None

    def _get_notification_apps(self) -> dict | None:
        """Count the apps in the Notifications list. None if it could not be read.

        Real layout of com.apple.ncprefs: a top-level dict whose "apps" key is a
        list of dicts, each with "bundle-id", "path", "flags", and sometimes "auth".
        (`defaults read` prints it as nested text, so parse the plist itself.)
        """
        try:
            prefs_path = self._ncprefs_path()
            if not prefs_path.exists():
                return None
            result = subprocess.run(
                ["defaults", "export", str(prefs_path), "-"],
                capture_output=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0 or not isinstance(result.stdout, (bytes, bytearray)):
                return None
            data = plistlib.loads(bytes(result.stdout))
            apps = data.get("apps")
            if not isinstance(apps, list):
                return None
            bundle_ids = {
                a.get("bundle-id") for a in apps if isinstance(a, dict) and a.get("bundle-id")
            }
            if not bundle_ids:
                return None  # a Mac always has some; an empty list means we misread it
            return {"app_count": len(bundle_ids)}
        except Exception:
            return None


def _fmt_bytes(n: int) -> str:
    """Format bytes as human-readable string."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
