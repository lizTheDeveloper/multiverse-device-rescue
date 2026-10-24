import subprocess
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


class Module(ModuleBase):
    name = "win_group_policy_audit"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.win_group_policy_audit.stale_domain_policies",
        "security.win_group_policy_audit.restrictive_policy",
        "security.win_group_policy_audit.weak_password_policy",
        "security.win_group_policy_audit.applocker_configured",
        "security.win_group_policy_audit.status_report",
        "security.win_group_policy_audit.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        self._not_checked = []

        # Check domain status (None = could not be read)
        is_domain_joined = self._is_domain_joined()
        if is_domain_joined is None:
            self._not_checked.append("whether this computer is joined to a work or school domain")

        # Get applied GPOs (None = could not be read, e.g. gpresult needs administrator)
        computer_gpos = self._get_applied_gpos("computer")
        user_gpos = self._get_applied_gpos("user")
        if computer_gpos is None:
            self._not_checked.append("which computer-wide policies are applied (needs administrator)")
        if user_gpos is None:
            self._not_checked.append("which user policies are applied")
        computer_gpos = computer_gpos or []
        user_gpos = user_gpos or []

        # Check for stale domain policies on non-domain machine
        if is_domain_joined is False and (computer_gpos or user_gpos):
            findings.append(
                Finding(
                    title="Old work rules are still active on your personal computer",
                    description=(
                        "Your computer is no longer connected to a work or school network, "
                        "but some rules from that network are still active. These leftover "
                        "rules can cause confusing restrictions, like blocking certain "
                        "features.\n\n"
                        "What to do: If you are not currently employed by the organization "
                        "that set these rules, contact their IT support to help remove "
                        "them. If you are still employed, ask them to update your settings."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_group_policy_audit.stale_domain_policies",
                    data={
                        "computer_gpos": computer_gpos,
                        "user_gpos": user_gpos,
                        "is_domain_joined": is_domain_joined,
                    },
                )
            )

        # Check for restrictive policies
        restrictive_findings = self._check_restrictive_policies()
        findings.extend(restrictive_findings)

        # Check password policy
        password_findings = self._check_password_policy()
        findings.extend(password_findings)

        # Check audit policy
        audit_policy = self._get_audit_policy()

        # Check for AppLocker or software restriction policies
        applocker_findings = self._check_applocker()
        findings.extend(applocker_findings)

        # Add informational findings
        if self._not_checked:
            findings.append(
                Finding(
                    title="Some policy checks could not run",
                    description=(
                        "These could not be read, so they were not checked: "
                        + "; ".join(self._not_checked)
                        + ". That is not the same as a clean result."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_group_policy_audit.couldnt_check",
                    data={"not_checked": list(self._not_checked)},
                )
            )

        if computer_gpos or user_gpos or is_domain_joined:
            findings.append(
                Finding(
                    title="Your computer's policy settings",
                    description=(
                        f"Domain status: {'joined' if is_domain_joined else 'not joined' if is_domain_joined is False else 'could not be read'}. "
                        f"Computer GPOs: {len(computer_gpos)}. "
                        f"User GPOs: {len(user_gpos)}."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_group_policy_audit.status_report",
                    data={
                        "is_domain_joined": is_domain_joined,
                        "computer_gpos_count": len(computer_gpos),
                        "user_gpos_count": len(user_gpos),
                        "audit_policy_present": bool(audit_policy),
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if finding.severity == Severity.WARNING:
                if finding.code == "security.win_group_policy_audit.stale_domain_policies":
                    actions.append(
                        Action(
                            title="Remove stale Group Policies",
                            description=(
                                "Run `gpupdate /force` to refresh policies, or manually remove "
                                "stale GPO links in HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\History"
                            ),
                            risk_level=RiskLevel.MODERATE,
                            success=False,
                            error="Manual intervention required",
                            data={"gpos": finding.data},
                        )
                    )
                elif finding.code == "security.win_group_policy_audit.restrictive_policy":
                    actions.append(
                        Action(
                            title=f"Review or remove restrictive policy",
                            description=(
                                "This feature is disabled by Group Policy. Run `gpupdate /force` "
                                "after removing the GPO, or use 'Edit Group Policy' (gpedit.msc) "
                                "to modify the policy directly."
                            ),
                            risk_level=RiskLevel.MODERATE,
                            success=False,
                            error="Manual intervention required",
                            data=finding.data,
                        )
                    )
                elif finding.code == "security.win_group_policy_audit.weak_password_policy":
                    actions.append(
                        Action(
                            title="Increase password minimum length",
                            description=(
                                "Run `net accounts /minpwlen:<length>` (e.g., /minpwlen:14) "
                                "to set a stronger password policy."
                            ),
                            risk_level=RiskLevel.MODERATE,
                            success=False,
                            error="Manual intervention required",
                            data=finding.data,
                        )
                    )

        return FixResult(module_name=self.name, actions=actions)

    def _is_domain_joined(self) -> bool | None:
        """True/False from WMI, or None when it could not be read."""
        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-CimInstance Win32_ComputerSystem).PartOfDomain",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        output = result.stdout.strip().lower()
        if result.returncode != 0 or output not in ("true", "false"):
            return None
        return output == "true"

    def _get_applied_gpos(self, scope: str) -> list[str] | None:
        """Applied GPO names from ``gpresult /r``, or None if it could not run.

        Real output lists names under ``Applied Group Policy Objects`` after a
        dashed line. ``Local Group Policy`` is on every PC and ``N/A`` means none,
        so neither counts.
        """
        try:
            result = subprocess.run(
                ["gpresult", "/r", f"/scope:{scope}"],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return None
        out = result.stdout or ""
        if result.returncode != 0 or "Applied Group Policy Objects" not in out:
            return None
        section = out.split("Applied Group Policy Objects", 1)[1]
        gpos = []
        seen_name = False
        for line in section.splitlines():
            gpo = line.strip()
            if not gpo:
                if seen_name:
                    break  # a blank line ends the list of applied GPOs
                continue
            # The next block (filtered GPOs, security groups) is not a policy list.
            low = gpo.lower()
            if low.startswith("the following") or low.startswith("the user is a part") \
                    or low.startswith("the computer is a part") or "security groups" in low:
                break
            if set(gpo) <= set("-="):
                continue
            seen_name = True
            if low in ("n/a", "local group policy"):
                continue
            gpos.append(gpo)
        return gpos

    def _check_restrictive_policies(self) -> list[Finding]:
        """Check for restrictive policies that may indicate malware or issues.

        These switches live under HKCU as well as HKLM; malware usually sets
        them in HKCU, so both are read.
        """
        findings = []
        restrictive_checks = [
            ("DisableCMD", "Command Prompt disabled by policy", "Software\\Policies\\Microsoft\\Windows\\System"),
            ("DisableTaskMgr", "Task Manager disabled by policy", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"),
            ("DisableRegistryTools", "Registry Editor disabled by policy", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"),
            ("NoControlPanel", "Control Panel disabled by policy", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer"),
        ]
        unreadable = False
        for reg_name, policy_name, subkey in restrictive_checks:
            state = self._check_registry_policy(reg_name, subkey)
            if state is None:
                unreadable = True
                continue
            if state:
                findings.append(
                    Finding(
                        title=f"Your computer is blocking {policy_name}",
                        description=(
                            "A setting on your computer is currently preventing you from "
                            f"using {policy_name}. This can happen if you work for a company "
                            "that manages your device, or if a program changed your settings "
                            "without asking. It's unusual on a personal computer.\n\n"
                            "What to do: If you work for a company, ask your IT team "
                            "if they set this. If this is your personal computer and "
                            "you did not set it, search for 'Group Policy' in the Start "
                            "menu to review the settings."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_group_policy_audit.restrictive_policy",
                        data={"policy_name": policy_name, "registry_key": reg_name},
                    )
                )
        if unreadable:
            self._not_checked.append("whether Task Manager, Command Prompt, Registry Editor or Control Panel are blocked")
        return findings

    def _check_registry_policy(self, policy_key: str, subkey: str) -> bool | None:
        """True if the policy value is set (1, or 2 for DisableCMD) in HKCU or HKLM.

        None when PowerShell could not be run.
        """
        for hive in ("HKCU", "HKLM"):
            path = f"{hive}:\\{subkey}"
            try:
                result = subprocess.run(
                    [
                        "powershell",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        f"(Get-ItemProperty -Path '{path}' -Name '{policy_key}' -ErrorAction SilentlyContinue).{policy_key}",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    stdin=subprocess.DEVNULL,
                )
            except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
                return None
            if result.returncode != 0:
                return None
            if result.stdout.strip() in ("1", "2"):
                return True
        return False

    def _check_password_policy(self) -> list[Finding]:
        """Check password policy via net accounts."""
        findings = []
        try:
            result = subprocess.run(
                ["net", "accounts"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            self._not_checked.append("the minimum password length")
            return findings
        min_length = None
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                # English label; other languages fall through to "not checked".
                if "Minimum password length" in line:
                    try:
                        min_length = int(line.split()[-1])
                    except (ValueError, IndexError):
                        pass
        if min_length is None:
            self._not_checked.append("the minimum password length")
            return findings

        # Flag if minimum length is set, but less than 8
        if 0 < min_length < 8:
            findings.append(
                Finding(
                    title=f"Your password rule is too short ({min_length} characters)",
                    description=(
                        "Your computer is currently set to allow passwords that are "
                        f"only {min_length} characters long. Shorter passwords are "
                        "easier for attackers to guess. Microsoft recommends a minimum "
                        "of at least 8 characters; longer is better.\n\n"
                        "What to do: Open Command Prompt as administrator and run: net "
                        "accounts /minpwlen:12"
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.win_group_policy_audit.weak_password_policy",
                    data={"min_length": min_length},
                )
            )
        return findings

    def _get_audit_policy(self) -> dict:
        """Get audit policy settings via auditpol (needs administrator)."""
        try:
            result = subprocess.run(
                ["auditpol", "/get", "/category:*"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            return {"present": result.returncode == 0, "output": result.stdout}
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return {"present": False, "output": ""}

    def _check_applocker(self) -> list[Finding]:
        """Report AppLocker rules when present.

        ``Get-AppLockerPolicy`` only exists on Pro/Enterprise/Education; where the
        command is missing, no AppLocker policy can be set, so nothing is reported.
        """
        findings = []
        ps = (
            "if (-not (Get-Command Get-AppLockerPolicy -ErrorAction SilentlyContinue)) { 0 } "
            "else { @((Get-AppLockerPolicy -Effective -ErrorAction Stop).RuleCollections).Count }"
        )
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            self._not_checked.append("AppLocker rules")
            return findings
        text = result.stdout.strip()
        if result.returncode != 0 or not text.isdigit():
            self._not_checked.append("AppLocker rules")
            return findings
        if int(text) > 0:
            findings.append(
                Finding(
                    title="AppLocker rules are active",
                    description=(
                        "This system has AppLocker policies configured. These may restrict "
                        "which applications can run. Check AppLocker event logs if issues arise."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_group_policy_audit.applocker_configured",
                    data={"policy_type": "AppLocker"},
                )
            )
        return findings
