import json
import re
import os
import subprocess
from datetime import datetime, timedelta, timezone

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
PROFILE_SIZE_WARNING_THRESHOLD = 10 * 1024**3  # 10 GB
PROFILE_UNUSED_DAYS_THRESHOLD = 180  # days


class Module(ModuleBase):
    name = "win_user_profiles"
    category = "performance"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "30s"

    emits_codes = ["performance.win_user_profiles.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get user profiles and corresponding user accounts
        profiles = self._get_user_profiles()
        user_accounts = self._get_user_accounts()

        if profiles is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows would not list the user profiles, so they were not "
                    "checked. That is not the same as a clean result."
                ),
            )
        if not profiles:
            return CheckResult(module_name=self.name, findings=findings)

        # Local accounts and the machine's own SID prefix. Without the account
        # list we cannot tell which profiles are orphaned, so none are called so.
        accounts_known = bool(user_accounts)
        machine_prefix = ""
        if accounts_known:
            machine_prefix = next(iter(user_accounts)).rsplit("-", 1)[0] + "-"
        unmeasured = 0

        # Calculate sizes and analyze profiles
        profile_details = []
        total_size = 0
        orphaned_profiles = []
        temp_profiles = []
        large_profiles = []
        unused_profiles = []

        now = datetime.now(timezone.utc)

        for profile in profiles:
            path = profile.get("LocalPath", "")
            # Normalised for the same reason as in _get_user_accounts: a SID
            # that arrives as an object rather than a string must not make an
            # orphan-detection comparison silently meaningless.
            sid = _sid_string(profile.get("SID", ""))
            last_use_str = profile.get("LastUseTime") or ""
            is_special = profile.get("Special", False)
            is_loaded = bool(profile.get("Loaded", False))

            # Skip special profiles (System, NetworkService, etc.)
            if is_special:
                continue

            # Calculate profile size
            size = self._get_directory_size_powershell(path)
            if size is None:
                unmeasured += 1
                size = 0
            else:
                total_size += size

            # Orphaned = a LOCAL account profile whose account no longer exists.
            # Work/school (domain, Entra ID) and Microsoft-account profiles carry
            # a different SID prefix and are never called leftover; neither is a
            # profile that is signed in right now.
            is_orphaned = (
                accounts_known
                and not is_loaded
                and bool(sid)
                and sid.startswith(machine_prefix)
                and sid not in user_accounts
            )

            # Windows names its temporary profile folder TEMP or TEMP.<something>
            folder = path.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].upper()
            is_temp = folder == "TEMP" or folder.startswith("TEMP.")

            # Parse last use time
            last_use_time = _parse_last_use(last_use_str)

            # Check if profile is unused for > 180 days
            is_unused = False
            days_since_use = None
            if last_use_time:
                days_since_use = (now - last_use_time).days
                is_unused = days_since_use > PROFILE_UNUSED_DAYS_THRESHOLD

            profile_details.append({
                "path": path,
                "sid": sid,
                "size": size,
                "size_formatted": _fmt_bytes(size),
                "last_use": last_use_str,
                "days_since_use": days_since_use,
                "is_orphaned": is_orphaned,
                "is_temp": is_temp,
                "is_large": size > PROFILE_SIZE_WARNING_THRESHOLD,
                "is_unused": is_unused,
            })

            if is_orphaned:
                orphaned_profiles.append(profile_details[-1])
            if is_temp:
                temp_profiles.append(profile_details[-1])
            if size > PROFILE_SIZE_WARNING_THRESHOLD:
                large_profiles.append(profile_details[-1])
            if is_unused:
                unused_profiles.append(profile_details[-1])

        # Add INFO finding listing all profiles
        if profile_details:
            profile_list = "\n".join([
                f"  {d['path']}: {d['size_formatted']} (last used: {d['last_use'] or 'not recorded'})"
                for d in profile_details
            ])
            findings.append(
                Finding(
                    title=f"User profiles on your computer: {len(profile_details)}",
                    description=(
                        f"User profiles on system:\n{profile_list}\n\n"
                        f"Total space used by user profiles: {_fmt_bytes(total_size)}"
                        + (f" (not counting {unmeasured} folder(s) that could not be measured)" if unmeasured else "")
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "profiles_list",
                        "count": len(profile_details),
                        "total_size_bytes": total_size,
                        "total_size_formatted": _fmt_bytes(total_size),
                        "profiles": profile_details,
                    },
                )
            )

        # Flag orphaned profiles
        if orphaned_profiles:
            profile_list = "\n".join([
                f"  {p['path']} (SID: {p['sid']})"
                for p in orphaned_profiles
            ])
            findings.append(
                Finding(
                    title=f"Found {len(orphaned_profiles)} leftover user profile(s)",
                    description=(
                        "These folders exist on your computer but don't belong to any "
                        f"active user account:\n{profile_list}\n\n"
                        "They take up space but don't affect your current login.\n\n"
                        "What to do: Nothing is urgent. Before removing one, open its "
                        "folder in File Explorer and make sure it holds nothing you "
                        "need: deleting a profile erases its files for good. If you "
                        "are sure, type 'Advanced system settings' in the Start menu, "
                        "click Settings under User Profiles, select the profile and "
                        "click Delete."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "orphaned_profiles",
                        "count": len(orphaned_profiles),
                        "profiles": orphaned_profiles,
                    },
                )
            )

        # Flag temporary profiles
        if temp_profiles:
            profile_list = "\n".join([
                f"  {p['path']}"
                for p in temp_profiles
            ])
            findings.append(
                Finding(
                    title=f"Found {len(temp_profiles)} temporary user profile(s)",
                    description=(
                        "Windows created these temporary folders because it couldn't "
                        f"load your normal profile correctly:\n{profile_list}\n\n"
                        "This usually means your main profile has a problem. If you see "
                        "this, your settings or files might not be saving properly.\n\n"
                        "What to do: Log out and back in to see if the issue resolves. "
                        "If it persists, back up your important files and contact a tech "
                        "support professional to repair your main profile."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "temp_profiles",
                        "count": len(temp_profiles),
                        "profiles": temp_profiles,
                    },
                )
            )

        # Flag large profiles
        if large_profiles:
            profile_list = "\n".join([
                f"  {p['path']}: {p['size_formatted']}"
                for p in large_profiles
            ])
            findings.append(
                Finding(
                    title=f"Found {len(large_profiles)} very large user profile(s)",
                    description=(
                        f"These user folders are over 10 GB, which is larger than typical:\n{profile_list}\n\n"
                        "Large profiles can slow down your computer when you log in or "
                        "shut down.\n\n"
                        "What to do: Check your Downloads or Documents folders for large "
                        "files you no longer need and move them to an external drive "
                        "or cloud storage."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "type": "large_profiles",
                        "count": len(large_profiles),
                        "profiles": large_profiles,
                    },
                )
            )

        # Flag unused profiles
        if unused_profiles:
            profile_list = "\n".join([
                f"  {p['path']}: unused for {p['days_since_use']} days"
                for p in unused_profiles
            ])
            findings.append(
                Finding(
                    title=f"Found {len(unused_profiles)} unused user profile(s)",
                    description=(
                        f"These profiles haven't been logged into for over 180 days:\n{profile_list}\n\n"
                        "Old profiles just take up disk space. They don't pose a security "
                        "risk, but they can clutter your system. (Windows does not always "
                        "keep this date accurate.)\n\n"
                        "What to do: If you are sure you will never use these accounts "
                        "again, you can delete them: type 'Advanced system settings' in "
                        "the Start menu, click Settings under User Profiles, select the "
                        "profile and click Delete."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "type": "unused_profiles",
                        "count": len(unused_profiles),
                        "profiles": unused_profiles,
                    },
                )
            )

        if not accounts_known:
            findings.append(
                Finding(
                    title="Couldn't tell which user profiles are leftovers",
                    description=(
                        "Windows would not list this computer's user accounts, so no "
                        "profile was checked for being a leftover. That is not the "
                        "same as a clean result."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.win_user_profiles.couldnt_check",
                    data={"type": "couldnt_check"},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            finding_type = finding.data.get("type", "unknown")

            if finding_type == "profiles_list":
                actions.append(
                    Action(
                        title="User profiles inventory",
                        description=(
                            f"Found {finding.data.get('count', 0)} user profiles using "
                            f"{finding.data.get('total_size_formatted', '0 B')} of disk space. "
                            f"Review the findings below to identify profiles that can be removed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "orphaned_profiles":
                profiles = finding.data.get("profiles", [])
                count = len(profiles)
                actions.append(
                    Action(
                        title=f"Orphaned profiles ({count})",
                        description=(
                            f"Found {count} orphaned profile(s) with no corresponding user account. "
                            f"To delete: Open System Properties (sysdm.cpl) > Advanced tab > "
                            f"User Profiles section > select orphaned profile > Delete."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "temp_profiles":
                profiles = finding.data.get("profiles", [])
                count = len(profiles)
                actions.append(
                    Action(
                        title=f"Temporary profiles ({count})",
                        description=(
                            f"Found {count} temporary profile(s) indicating possible corruption. "
                            f"Review via System Properties > User Profiles. "
                            f"Delete if the user account no longer exists or is no longer needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "large_profiles":
                profiles = finding.data.get("profiles", [])
                count = len(profiles)
                actions.append(
                    Action(
                        title=f"Large profiles ({count})",
                        description=(
                            f"Found {count} profile(s) exceeding 10 GB. "
                            f"Large profiles slow login. Consider: (1) Cleaning profile cache and temp files, "
                            f"(2) Moving large files to network shares, (3) Deleting old profiles."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding_type == "unused_profiles":
                profiles = finding.data.get("profiles", [])
                count = len(profiles)
                actions.append(
                    Action(
                        title=f"Unused profiles ({count})",
                        description=(
                            f"Found {count} profile(s) unused for over 180 days. "
                            f"To delete: Open System Properties (sysdm.cpl) > Advanced tab > "
                            f"User Profiles section > select profile > Delete."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_user_profiles(self) -> list[dict] | None:
        """User profiles via PowerShell; None if Windows would not list them."""
        cmd = [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            (
                "Get-CimInstance Win32_UserProfile | "
                "Select-Object LocalPath, @{N='SID';E={[string]$_.SID}}, "
                "@{N='LastUseTime';E={if ($_.LastUseTime) { $_.LastUseTime.ToString('o') }}}, "
                "Special, Loaded | ConvertTo-Json"
            ),
        ]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        try:
            data = json.loads(result.stdout.strip())
        except json.JSONDecodeError:
            return None
        # Handle both single profile (dict) and multiple profiles (list)
        if isinstance(data, dict):
            return [data]
        return data if isinstance(data, list) else None

    def _get_user_accounts(self) -> set[str] | None:
        """The set of local user account SIDs as strings, or None if not readable.

        `Get-LocalUser` returns a SecurityIdentifier *object*, which
        `ConvertTo-Json` writes as a nested object, so the query projects the
        string out and the parser still accepts the object shape (it differs
        between PowerShell 5.1 and 7).
        """
        cmd = [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            (
                "Get-LocalUser | "
                "Select-Object @{Name='SID';Expression={$_.SID.Value}} | "
                "ConvertTo-Json"
            ),
        ]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0 or not result.stdout.strip():
            return None
        try:
            data = json.loads(result.stdout.strip())
        except json.JSONDecodeError:
            return None
        # Handle both single user (dict) and multiple users (list)
        entries = [data] if isinstance(data, dict) else data
        if not isinstance(entries, list):
            return None
        sids = set()
        for user in entries:
            if not isinstance(user, dict):
                continue
            sid = _sid_string(user.get("SID"))
            if sid:
                sids.add(sid)
        return sids or None

    def _get_directory_size_powershell(self, path: str) -> int | None:
        """Size of a folder in bytes, or None if it could not be measured."""
        # The folder name reaches PowerShell through the environment, never the
        # command text, so no character in it can end a string early.
        cmd = [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-ChildItem -LiteralPath $env:RC_DIR_PATH -Recurse -Force -File -ErrorAction SilentlyContinue | "
            "Measure-Object Length -Sum).Sum",
        ]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=45,
                stdin=subprocess.DEVNULL,
                env={**os.environ, "RC_DIR_PATH": path},
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        text = result.stdout.strip()
        if not text:
            return 0  # an empty folder has no Sum
        try:
            return int(float(text))
        except ValueError:
            return None


def _parse_last_use(value: str):
    """LastUseTime as a UTC datetime. Accepts ISO 8601 and PowerShell 5.1's /Date(ms)/."""
    if not value:
        return None
    m = re.search(r"Date\((-?\d+)", value)
    if m:
        return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=int(m.group(1)))
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _sid_string(value) -> str:
    """Normalise a SID from PowerShell JSON into the plain 'S-1-5-…' string.

    PowerShell serialises a SecurityIdentifier as an object with a ``Value``
    member, and which cmdlets do that varies between 5.1 and 7. Anything that
    is not a string or a recognisable SID object yields "" rather than raising:
    a profile whose SID cannot be read should be treated as unknown, not crash
    the check for every other profile on the machine.
    """
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        inner = value.get("Value")
        return inner.strip() if isinstance(inner, str) else ""
    return ""


def _fmt_bytes(n: int) -> str:
    """Format bytes as human-readable string."""
    if n is None or n == 0:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
