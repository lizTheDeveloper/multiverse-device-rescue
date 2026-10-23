import subprocess
import json
import re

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

# Default Windows shares that should be present
DEFAULT_ADMIN_SHARES = {"C$", "ADMIN$", "IPC$"}

# Sensitive directories that users should not be sharing
SENSITIVE_DIRS = ["Users", "Documents", "Desktop", "Downloads", "Pictures", "Videos"]


class Module(ModuleBase):
    name = "win_network_shares_audit"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.win_network_shares_audit.smb1_enabled",
        "security.win_network_shares_audit.enumeration_failed",
        "security.win_network_shares_audit.everyone_write_access",
        "security.win_network_shares_audit.everyone_read_access",
        "security.win_network_shares_audit.sensitive_directory",
        "security.win_network_shares_audit.shares_enumerated",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check SMBv1 status
        smb1_enabled = self._check_smb1_enabled()
        if smb1_enabled is None:
            findings.append(
                Finding(
                    title="Couldn't check whether the old SMBv1 file-sharing protocol is on",
                    description=(
                        "Reading the SMBv1 setting failed (it usually needs administrator "
                        "rights), so that was not checked. That is not the same as it "
                        "being off."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_network_shares_audit.enumeration_failed",
                    data={"check": "smb1_unknown"},
                )
            )
        elif smb1_enabled:
            findings.append(
                Finding(
                    title="Your computer is using an old, unsafe file-sharing protocol",
                    description=(
                        "Your computer has a very old file-sharing protocol called SMBv1 "
                        "turned on. This protocol is no longer supported by Microsoft "
                        "and has known weaknesses that criminals can exploit to steal "
                        "data or install harmful software.\n\n"
                        "What to do: Open the Start menu, type 'Turn Windows features "
                        "on or off', and click the result. In the list, find 'SMB 1.0/CIFS "
                        "File Sharing Support', uncheck the box next to it, and click "
                        "OK. You may need to restart your computer."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    code="security.win_network_shares_audit.smb1_enabled",
                    data={"check": "smb1_enabled"},
                )
            )

        # Get all shares and their details
        shares = self._get_shares_with_details()

        if shares is None:
            findings.append(
                Finding(
                    title="We couldn't list your shared folders",
                    description=(
                        "The check that lists folders this PC shares on the network didn't "
                        "run, often because the app wasn't running as an administrator. "
                        "That isn't the same as everything being fine."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_network_shares_audit.enumeration_failed",
                    data={"check": "shares_list", "shares_count": 0},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Analyze each share
        non_default_shares = []
        for share_name, share_info in shares.items():
            share_path = share_info.get("path", "")
            is_admin_share = share_name in DEFAULT_ADMIN_SHARES or share_info.get("special", False)

            # Check for shares accessible to Everyone
            access_info = share_info.get("access", [])
            def _is_everyone_allow(acc):
                account = str(acc.get("account", ""))
                return (
                    account.split("\\")[-1].lower() == "everyone"
                    and str(acc.get("control_type", "Allow")).lower() != "deny"
                )

            everyone_rights = [
                str(acc.get("access_right", "")).upper()
                for acc in access_info if _is_everyone_allow(acc)
            ]
            if everyone_rights and not is_admin_share:
                if any(r in ("FULL", "CHANGE") for r in everyone_rights):
                    findings.append(
                        Finding(
                            title=(
                                f"Share '{share_name}' lets anyone on your network change files"
                            ),
                            description=(
                                f"A folder on your computer, named '{share_name}' (located "
                                f"at {share_path}), is set up so that any computer on "
                                "your local network can read and change the files inside "
                                "it. This is risky because a guest, a neighbor, or a "
                                "compromised device on your Wi-Fi could accidentally "
                                "or intentionally modify your documents.\n\n"
                                "What to do: Open File Explorer, right-click the folder, "
                                "select 'Properties', go to the 'Sharing' tab, and click "
                                "'Advanced Sharing'. Uncheck 'Share this folder' or remove "
                                "'Everyone' from the permissions list to stop this."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            code="security.win_network_shares_audit.everyone_write_access",
                            data={
                                "check": "everyone_write_access",
                                "share": share_name,
                                "path": share_path,
                            },
                        )
                    )
                elif "READ" in everyone_rights:
                    findings.append(
                        Finding(
                            title=f"Shared folder '{share_name}' open to all users",
                            description=(
                                f"The share '{share_name}' (path: {share_path}) is accessible "
                                "to Everyone with read-only permissions. While read-only is safer "
                                "than write access, exposing shares to Everyone still poses a risk."
                            ),
                            severity=Severity.INFO,
                            category=self.category,
                            code="security.win_network_shares_audit.everyone_read_access",
                            data={
                                "check": "everyone_read_access",
                                "share": share_name,
                                "path": share_path,
                            },
                        )
                    )

            # Check for shares pointing to sensitive directories
            if not is_admin_share:
                parts = [p.lower() for p in re.split(r"[\\/]+", share_path) if p]
                for sensitive_dir in SENSITIVE_DIRS:
                    # A share of a whole Users / Documents folder, but not C:\Users\Public.
                    if sensitive_dir.lower() in parts and "public" not in parts:
                        findings.append(
                            Finding(
                                title=f"Share '{share_name}' exposes your personal files",
                                description=(
                                    f"A shared folder named '{share_name}' (located at "
                                    f"{share_path}) points to a directory like {sensitive_dir}. "
                                    "This means your personal documents, photos, or downloads "
                                    "are visible to other devices on your network. While "
                                    "this is likely just a setting error, it can expose "
                                    "private information to anyone connected to your "
                                    "Wi-Fi.\n\n"
                                    "What to do: Open File Explorer, right-click the "
                                    "folder, select 'Properties', go to the 'Sharing' "
                                    "tab, and uncheck 'Share this folder' to stop sharing "
                                    "it."
                                ),
                                severity=Severity.WARNING,
                                category=self.category,
                                code="security.win_network_shares_audit.sensitive_directory",
                                data={
                                    "check": "sensitive_directory",
                                    "share": share_name,
                                    "path": share_path,
                                    "sensitive_dir": sensitive_dir,
                                },
                            )
                        )
                        break

            # Track non-default shares
            if not is_admin_share:
                non_default_shares.append(
                    {
                        "name": share_name,
                        "path": share_path,
                        "access": access_info,
                    }
                )

        # Add INFO finding with all shares
        findings.append(
            Finding(
                title=f"Shared folders found: {len(non_default_shares)}",
                description=(
                    f"Windows lists {len(shares)} shares in total, of which "
                    f"{len(non_default_shares)} are ones other than Windows' built-in "
                    "administrative shares. Review who can reach them from time to time."
                ),
                severity=Severity.INFO,
                category=self.category,
                code="security.win_network_shares_audit.shares_enumerated",
                data={
                    "check": "shares_enumerated",
                    "total_shares": len(shares),
                    "non_default_shares": len(non_default_shares),
                    "shares": {s["name"]: s["path"] for s in non_default_shares},
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check_type = finding.data.get("check")

            if check_type == "smb1_enabled":
                actions.append(
                    Action(
                        title="Disable SMBv1 protocol",
                        description=(
                            "To disable SMBv1, run the following PowerShell command as Administrator:\n"
                            "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol\n"
                            "Or via registry: Set-ItemProperty -Path "
                            "'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' "
                            "-Name SMB1 -Value 0\n"
                            "After disabling, restart the system for changes to take effect."
                        ),
                        risk_level=RiskLevel.MODERATE,
                        success=False,
                    )
                )

            elif check_type == "everyone_write_access":
                share_name = finding.data.get("share", "")
                actions.append(
                    Action(
                        title=f"Review and restrict permissions for share '{share_name}'",
                        description=(
                            f"The share '{share_name}' should have restricted permissions. "
                            "Consider removing Everyone access or using authenticated users only. "
                            "Use 'net share <share> /grant:' to modify permissions, or use "
                            "Computer Management > Shares > Permissions."
                        ),
                        risk_level=RiskLevel.MODERATE,
                        success=False,
                    )
                )

            elif check_type == "everyone_read_access":
                share_name = finding.data.get("share", "")
                actions.append(
                    Action(
                        title=f"Review and restrict permissions for share '{share_name}'",
                        description=(
                            f"Consider whether share '{share_name}' should be accessible to Everyone. "
                            "Restrict access to specific users or groups if possible."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                    )
                )

            elif check_type == "sensitive_directory":
                share_name = finding.data.get("share", "")
                actions.append(
                    Action(
                        title=f"Remove or secure sensitive share '{share_name}'",
                        description=(
                            f"Share '{share_name}' points to a sensitive directory. "
                            "Consider if this share is necessary. If not needed, open "
                            "Computer Management > Shared Folders > Shares, right-click "
                            "it and choose Stop Sharing. "
                            "If it must remain, restrict access to authorized users only."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=False,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _run_ps(self, command: str):
        try:
            return subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None

    def _check_smb1_enabled(self) -> bool | None:
        """True / False, or None when the setting could not be read (needs admin)."""
        result = self._run_ps(
            "Get-SmbServerConfiguration -ErrorAction Stop | "
            "Select-Object -ExpandProperty EnableSMB1Protocol"
        )
        if result is None or result.returncode != 0:
            return None
        output = result.stdout.strip().lower()
        if output in ("true", "false"):
            return output == "true"
        return None

    def _get_shares_with_details(self) -> dict | None:
        """Every SMB share with its path and who may use it, or None if it failed.

        One PowerShell call. Enum values (AccessRight, AccessControlType) are
        cast to strings because Windows PowerShell 5.1 would otherwise write
        them to JSON as numbers. No share name is ever put in a command line.
        """
        result = self._run_ps(
            "$ErrorActionPreference = 'Stop'; "
            "$out = @(Get-SmbShare | ForEach-Object { "
            "$n = $_.Name; "
            "$acc = @(Get-SmbShareAccess -Name $n | ForEach-Object { "
            "@{ account = [string]$_.AccountName; right = [string]$_.AccessRight; "
            "type = [string]$_.AccessControlType } }); "
            "@{ name = $n; path = [string]$_.Path; special = [bool]$_.Special; access = $acc } }); "
            "ConvertTo-Json -InputObject $out -Depth 4 -Compress"
        )
        if result is None or result.returncode != 0 or not result.stdout.strip():
            return None
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return None
        shares = {}
        for item in data:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            access = item.get("access") or []
            if isinstance(access, dict):
                access = [access]
            shares[item["name"]] = {
                "path": item.get("path") or "",
                "special": bool(item.get("special")),
                "access": [
                    {
                        "account": a.get("account", ""),
                        "access_right": a.get("right", ""),
                        "control_type": a.get("type", ""),
                    }
                    for a in access if isinstance(a, dict)
                ],
            }
        return shares
