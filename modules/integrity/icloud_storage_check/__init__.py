import os
import plistlib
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
from rescue.module_base import ModuleBase


class Module(ModuleBase):
    name = "icloud_storage_check"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "10s"

    emits_codes = ["integrity.icloud_storage_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked = []

        accounts = self._read_account()
        if accounts is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Couldn't read this Mac's iCloud account settings "
                    "(~/Library/Preferences/MobileMeAccounts.plist), so iCloud wasn't checked."
                ),
            )
        account_info = accounts["account"]
        services = accounts["services"]

        if account_info["signed_in"]:
            findings.append(
                Finding(
                    title="iCloud account signed in",
                    description=(
                        f"iCloud account '{account_info['account_email']}' is signed in."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "account_status", "signed_in": True},
                )
            )
        else:
            findings.append(
                Finding(
                    title="Your Mac is not signed in to iCloud",
                    description=(
                        "Your Mac is not signed in to iCloud. That is a normal choice, but "
                        "it means this Mac is not backing up to iCloud and its files are "
                        "not syncing to the cloud, so make sure you back up another way.\n\n"
                        "What to do: Only if you want iCloud, open System Settings, click "
                        "'Sign in' at the top and use your Apple ID."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "account_status", "signed_in": False},
                )
            )
            # Without an account there is nothing else to report on.
            return CheckResult(module_name=self.name, findings=findings)

        # iCloud Drive: the MOBILE_DOCUMENTS service
        drive = services.get("MOBILE_DOCUMENTS")
        drive_on = bool(drive and drive.get("Enabled") is True)
        if drive_on:
            findings.append(
                Finding(
                    title="iCloud Drive is enabled",
                    description="iCloud Drive is turned on for this Mac.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "drive_status", "enabled": True},
                )
            )

            drive_info = self._check_icloud_drive()
            if drive_info["status_read"] is False:
                not_checked.append("whether iCloud Drive is syncing without errors (brctl didn't answer)")

            if drive_info.get("has_errors"):
                findings.append(
                    Finding(
                        title="iCloud Drive is having trouble syncing",
                        description=(
                            "iCloud Drive is reporting errors while trying to sync your "
                            "files. This usually means some of your documents or photos "
                            "are not being uploaded to the cloud, so they may not be backed "
                            "up.\n\n"
                            "It often happens if your internet connection is unstable "
                            "or if a specific file is causing a problem.\n\n"
                            "What to do: Open System Settings, click your name, then iCloud "
                            "> iCloud Drive to see which files are stuck. You can try "
                            "restarting your Mac or checking your internet connection."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"check": "drive_errors", "has_errors": True},
                    )
                )

            if drive_info.get("pending_items", 0) > 0:
                findings.append(
                    Finding(
                        title=f"iCloud Drive has {drive_info['pending_items']} items pending upload",
                        description=(
                            f"{drive_info['pending_items']} items are waiting to upload to iCloud Drive. "
                            "This is normal for recent changes, but if this persists, check your network "
                            "connection or restart Finder."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "pending_uploads",
                            "pending_items": drive_info["pending_items"],
                        },
                    )
                )
        else:
            findings.append(
                Finding(
                    title="iCloud Drive is disabled",
                    description="iCloud Drive is not turned on for this Mac. Turn it on in System Settings > [Your Name] > iCloud if you want files synced across devices.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "drive_status", "enabled": False},
                )
            )

        # Desktop & Documents: the CLOUDDESKTOP service
        desk = services.get("CLOUDDESKTOP")
        desk_on = bool(desk and (desk.get("status") == "active" or desk.get("Enabled") is True))
        if desk_on:
            findings.append(
                Finding(
                    title="Desktop & Documents sync is enabled",
                    description="Desktop and Documents folders are being synced to iCloud.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "docs_sync_status", "enabled": True},
                )
            )
        else:
            findings.append(
                Finding(
                    title="Desktop & Documents sync is disabled",
                    description="Desktop and Documents sync is not turned on. Turn it on in System Settings > [Your Name] > iCloud > iCloud Drive if you want those folders backed up to iCloud.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "docs_sync_status", "enabled": False},
                )
            )

        # iCloud Photos: only reported if the account list says so explicitly.
        photos = services.get("PHOTO_STREAM")
        if photos and photos.get("Enabled") is True:
            findings.append(
                Finding(
                    title="iCloud Photos is enabled",
                    description="iCloud Photos is turned on for this Mac.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "photos_status", "enabled": True},
                )
            )
        elif photos and photos.get("Enabled") is False:
            findings.append(
                Finding(
                    title="iCloud Photos is disabled",
                    description="iCloud Photos is not turned on. Turn it on in System Settings > [Your Name] > iCloud > Photos to back up photos and videos.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "photos_status", "enabled": False},
                )
            )
        else:
            not_checked.append("whether iCloud Photos is on (macOS doesn't record it where this check can read it)")

        if not_checked:
            findings.append(
                Finding(
                    title="Part of the iCloud check couldn't run",
                    description=(
                        "These things weren't checked: " + "; ".join(not_checked)
                        + ". You can see them in System Settings > [Your Name] > iCloud."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.icloud_storage_check.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "account_status":
                if not finding.data.get("signed_in"):
                    actions.append(
                        Action(
                            title="Sign in to iCloud account",
                            description=(
                                "Open System Settings > [Your Name] (at the top of the sidebar) and verify "
                                "that you are signed in with your Apple ID. If not, click 'Sign In' and enter "
                                "your Apple ID credentials. You may need to complete two-factor authentication."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

            elif check == "drive_errors":
                actions.append(
                    Action(
                        title="Resolve iCloud Drive sync errors",
                        description=(
                            "To resolve sync errors: (1) Open System Settings > [Your Name] > iCloud > iCloud Drive; "
                            "(2) Check the status and any error messages; (3) Verify you have sufficient iCloud storage; "
                            "(4) Check your internet connection; (5) If errors persist, sign out and back in to iCloud "
                            "in System Settings; (6) If a specific file is stuck, try renaming or moving it."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "pending_uploads":
                actions.append(
                    Action(
                        title="Wait for iCloud Drive uploads to complete",
                        description=(
                            "Pending uploads are normal for recently changed files. Leave your Mac connected to the "
                            "internet and plugged in if possible. If uploads are stuck: (1) Check your network connection; "
                            "(2) Verify you have sufficient iCloud storage; (3) Restart Finder (cmd+option+esc, select Finder, click Relaunch); "
                            "(4) If that doesn't work, restart your Mac."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _read_account(self) -> dict | None:
        """Read ~/Library/Preferences/MobileMeAccounts.plist.

        Returns {"account": {...}, "services": {name: service dict}}, or None if the
        file exists but couldn't be read. A missing file means no iCloud account.
        """
        plist_path = os.path.join(
            os.path.expanduser("~"), "Library/Preferences/MobileMeAccounts.plist"
        )
        none = {"account": {"signed_in": False, "account_email": None}, "services": {}}
        if not os.path.exists(plist_path):
            return none
        try:
            with open(plist_path, "rb") as f:
                data = plistlib.load(f)
        except (OSError, plistlib.InvalidFileException, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        accounts = data.get("Accounts", [])
        if not isinstance(accounts, list) or not accounts:
            return none
        first = accounts[0]
        if not isinstance(first, dict):
            return None
        email = first.get("AccountID") or first.get("AccountDescription")
        services = {
            svc["Name"]: svc
            for svc in first.get("Services", [])
            if isinstance(svc, dict) and "Name" in svc
        }
        return {
            "account": {"signed_in": bool(email), "account_email": email},
            "services": services,
        }

    def _check_icloud_drive(self) -> dict:
        """Look for sync trouble in `brctl status`. status_read is False if it didn't answer."""
        result = {"has_errors": False, "pending_items": 0, "status_read": False}

        brctl_output = self._run_brctl_status()
        if brctl_output:
            result["status_read"] = True
            if re.search(r"\berror\b", brctl_output, re.IGNORECASE):
                result["has_errors"] = True
            pending_match = re.search(r"Pending[\s:]+(\d+)", brctl_output, re.IGNORECASE)
            if pending_match:
                result["pending_items"] = int(pending_match.group(1))

        # Check CloudDocs logs for recent errors
        try:
            logs_dir = os.path.join(os.path.expanduser("~"), "Library/Logs/CloudDocs")
            if os.path.isdir(logs_dir):
                for log_file in os.listdir(logs_dir):
                    if "error" in log_file.lower():
                        result["has_errors"] = True
                        break
        except OSError:
            pass

        return result

    def _run_brctl_status(self) -> str:
        """Run brctl status and return output ("" if it didn't answer)."""
        try:
            result = subprocess.run(
                ["brctl", "status"],
                capture_output=True,
                text=True,
                timeout=20,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        return result.stdout if result.returncode == 0 else ""
