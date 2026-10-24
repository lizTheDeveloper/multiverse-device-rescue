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

# Targets Windows itself creates for its own sign-in plumbing (not something the user saved)
WINDOWS_OWN_TARGETS = (
    "windowslive:", "microsoftaccount:", "virtualapp/", "onedrive cached credential",
    "xboxlive", "sso_pop_device", "microsoft_oc", "windows live",
)

# Sensitive service keywords to detect Generic-type credentials to sensitive services
SENSITIVE_SERVICES = {
    "microsoft.com",
    "office.com",
    "outlook.com",
    "onedrive",
    "teams",
    "sharepoint",
    "azure",
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "aws.amazon.com",
    "console.aws.amazon.com",
    "gcp",
    "cloud.google.com",
    "dropbox",
    "box.com",
    "vault",
    "lastpass",
    "1password",
    "ssh",
    "vpn",
}


class Module(ModuleBase):
    name = "win_credential_manager_audit"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.win_credential_manager_audit.credential_sprawl",
        "security.win_credential_manager_audit.domain_credentials_non_domain_joined",
        "security.win_credential_manager_audit.generic_credentials_sensitive_services",
        "security.win_credential_manager_audit.inventory_summary",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get stored credentials
        creds_output = self._run_cmdkey_list()
        if creds_output is None:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "Windows' stored-credential list (cmdkey /list) could not be read, "
                    "so saved logins were not checked."
                ),
            )
        credentials = _parse_cmdkey_output(creds_output)
        if not credentials and "* none *" not in creds_output.lower():
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "The stored-credential list could not be understood (this check "
                    "reads English Windows output), so saved logins were not checked."
                ),
            )

        # Check if domain joined (None = could not tell)
        is_domain_joined = self._is_domain_joined()

        # Analyze credentials
        total_count = len(credentials)
        cred_types = {}
        generic_sensitive_creds = []
        domain_type_creds = []
        service_summary = {}

        for cred in credentials:
            cred_type = cred.get("type", "Unknown")
            target = cred.get("target", "")

            # Count by type
            cred_types[cred_type] = cred_types.get(cred_type, 0) + 1

            # Extract service name for summary
            service = self._extract_service_name(target)
            if service:
                service_summary[service] = service_summary.get(service, 0) + 1

            # Check for generic credentials to sensitive services
            if (
                cred_type == "Generic"
                and self._is_sensitive_service(target)
                and not target.lower().replace(":target=", ":").startswith(WINDOWS_OWN_TARGETS)
                and not any(w in target.lower() for w in WINDOWS_OWN_TARGETS)
            ):
                generic_sensitive_creds.append(
                    {
                        "target": target,
                        "user": cred.get("user", "Unknown"),
                    }
                )

            # Check for domain password credentials
            if cred_type == "Domain Password":
                domain_type_creds.append(
                    {
                        "target": target,
                        "user": cred.get("user", "Unknown"),
                    }
                )

        # WARNING: Total credential count > 50 (credential sprawl)
        if total_count > 50:
            findings.append(
                Finding(
                    title=(
                        f"Many saved passwords are cluttering your computer ({total_count})"
                    ),
                    description=(
                        f"Your computer is holding onto {total_count} saved passwords "
                        "and logins. This is usually just clutter from old accounts or "
                        "websites you no longer use.\n\n"
                        "What to do: Open the Start menu, type 'Credential Manager', "
                        "and select it. Look through the list and remove any entries "
                        "for accounts or websites you no longer use."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_credential_manager_audit.credential_sprawl",
                    data={"credential_count": total_count},
                )
            )

        # WARNING: Domain credentials on non-domain-joined machine
        if domain_type_creds and is_domain_joined is False:
            findings.append(
                Finding(
                    title=f"Saved logins for other computers or networks ({len(domain_type_creds)})",
                    description=(
                        f"We found {len(domain_type_creds)} saved network logins (of the "
                        "'Domain Password' kind). On a home computer these are usually "
                        "for a shared PC, a NAS or a printer, or leftovers from a former "
                        "work or school network.\n\n"
                        "What to do: Open the Start menu, type 'Credential Manager', "
                        "and select it. Check the list for any work or school accounts "
                        "you no longer need and remove them."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_credential_manager_audit.domain_credentials_non_domain_joined",
                    data={
                        "domain_credential_count": len(domain_type_creds),
                        "domain_credentials": domain_type_creds,
                    },
                )
            )

        # WARNING: Generic credentials to sensitive services
        if generic_sensitive_creds:
            findings.append(
                Finding(
                    title=(
                        f"Saved logins for cloud or remote-access services ({len(generic_sensitive_creds)})"
                    ),
                    description=(
                        f"We found {len(generic_sensitive_creds)} saved logins that look like "
                        "they belong to cloud, code-hosting or remote-access services. Programs "
                        "store these here so you stay signed in; that is normal.\n\n"
                        "What to do: Nothing is needed. If you do not recognise one, open "
                        "'Credential Manager' from the Start menu and review these entries."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.win_credential_manager_audit.generic_credentials_sensitive_services",
                    data={
                        "generic_sensitive_count": len(generic_sensitive_creds),
                        "credentials": generic_sensitive_creds,
                    },
                )
            )

        # INFO: Summary of credential inventory
        inventory_summary = self._format_inventory_summary(
            total_count, cred_types, service_summary, is_domain_joined
        )
        findings.append(
            Finding(
                title="Logins saved in Windows Credential Manager",
                description=inventory_summary,
                severity=Severity.INFO,
                category=self.category,
                code="security.win_credential_manager_audit.inventory_summary",
                data={
                    "total_credentials": total_count,
                    "by_type": cred_types,
                    "by_service": service_summary,
                    "is_domain_joined": is_domain_joined,
                },
            )
        )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            if finding.severity in (Severity.WARNING, Severity.INFO):
                if finding.code == "security.win_credential_manager_audit.credential_sprawl":
                    actions.append(
                        Action(
                            title="Review and clean up stored credentials",
                            description=(
                                f"Found {finding.data.get('credential_count', '?')} stored credentials. "
                                "Open Credential Manager (Win+R, then 'credential manager') and review all "
                                "stored credentials. Delete any credentials for services no longer in use, "
                                "old accounts, or archived projects. Keep the system clean by regularly "
                                "removing stale credentials."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                            data={"issue_type": "credential_sprawl"},
                        )
                    )
                elif finding.code == "security.win_credential_manager_audit.domain_credentials_non_domain_joined":
                    actions.append(
                        Action(
                            title="Review cached domain credentials",
                            description=(
                                f"Found {finding.data.get('domain_credential_count', '?')} cached domain credentials "
                                "on a machine that is not domain-joined. Open Credential Manager and review these "
                                "credentials. Delete any for computers or networks you no longer use."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                            data={"issue_type": "domain_credentials"},
                        )
                    )
                elif finding.code == "security.win_credential_manager_audit.generic_credentials_sensitive_services":
                    actions.append(
                        Action(
                            title="Review and secure generic credentials",
                            description=(
                                f"Found {finding.data.get('generic_sensitive_count', '?')} credentials stored as "
                                "Generic type for cloud or remote-access services. Open Credential Manager and review "
                                "these credentials, and remove any you do not recognise."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                            data={"issue_type": "generic_credentials"},
                        )
                    )

        return FixResult(module_name=self.name, actions=actions)

    def _run_cmdkey_list(self) -> str | None:
        """Get stored credentials via cmdkey /list; None when it could not be run."""
        try:
            result = subprocess.run(
                ["cmdkey", "/list"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return result.stdout if result.returncode == 0 else None

    def _is_domain_joined(self) -> bool | None:
        """True / False from Win32_ComputerSystem.PartOfDomain, None if it could not be read.

        (wmic, used before, is removed from current Windows 11 builds.)
        """
        try:
            result = subprocess.run(
                [
                    "powershell", "-NoProfile", "-Command",
                    "(Get-CimInstance Win32_ComputerSystem).PartOfDomain",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        lines = [ln.strip().upper() for ln in result.stdout.splitlines() if ln.strip()]
        if not lines or lines[-1] not in ("TRUE", "FALSE"):
            return None
        return lines[-1] == "TRUE"

    def _extract_service_name(self, target: str) -> str:
        """Extract service name from target string."""
        # Remove prefixes like "Domain:target=" or "LegacyGeneric:target="
        if ":target=" in target:
            target = target.split(":target=", 1)[1]

        # Extract domain or service name
        if target.startswith("http"):
            # Extract domain from URL
            try:
                from urllib.parse import urlparse

                parsed = urlparse(target)
                return parsed.netloc or target
            except (ImportError, ValueError):
                return target
        elif "@" in target:
            # Extract domain from email
            return target.split("@")[1]
        else:
            # Return first part before slash or domain
            return target.split("/")[0]

    def _is_sensitive_service(self, target: str) -> bool:
        """Check if target contains a sensitive service keyword."""
        target_lower = target.lower()
        return any(service in target_lower for service in SENSITIVE_SERVICES)

    def _format_inventory_summary(
        self, total: int, by_type: dict, by_service: dict, is_domain_joined: bool
    ) -> str:
        """Format credential inventory for display."""
        lines = [
            f"Total stored credentials: {total}",
            "Domain-joined: " + {True: "Yes", False: "No", None: "could not be read"}[is_domain_joined],
            "",
            "Credentials by type:",
        ]

        for cred_type, count in sorted(by_type.items()):
            lines.append(f"  {cred_type}: {count}")

        if by_service:
            lines.append("")
            lines.append("Credentials by service (top services):")
            # Show top 10 services by count
            top_services = sorted(by_service.items(), key=lambda x: x[1], reverse=True)[
                :10
            ]
            for service, count in top_services:
                lines.append(f"  {service}: {count}")
            if len(by_service) > 10:
                lines.append(f"  ... and {len(by_service) - 10} more services")

        lines.append("")
        lines.append("This lists Windows Credential Manager only, not passwords saved in browsers.")
        return "\n".join(lines)


def _parse_cmdkey_output(output: str) -> list[dict[str, str]]:
    """Parse `cmdkey /list` output.

    Example output::

        Currently stored credentials:

        Target: Domain:target=example.com
        Type: Domain Password
        User: DOMAIN\\username

        Target: LegacyGeneric:target=https://github.com
        Type: Generic
        User: github_user

        Target: WindowsLive:target=https://outlook.com
        Type: Generic
        User: user@outlook.com
    """
    credentials = []
    current_cred = {}

    for line in output.splitlines():
        stripped = line.strip()

        if not stripped or stripped == "Currently stored credentials:":
            # Save previous credential if exists
            if current_cred.get("target") and current_cred.get("type"):
                credentials.append(current_cred)
            current_cred = {}
            continue

        if stripped.startswith("Target:"):
            if current_cred.get("target") and current_cred.get("type"):
                credentials.append(current_cred)
            current_cred = {}
            current_cred["target"] = stripped[len("Target:") :].strip()

        elif stripped.startswith("Type:"):
            current_cred["type"] = stripped[len("Type:") :].strip()

        elif stripped.startswith("User:"):
            current_cred["user"] = stripped[len("User:") :].strip()

    # Don't forget the last credential
    if current_cred.get("target") and current_cred.get("type"):
        credentials.append(current_cred)

    return credentials
