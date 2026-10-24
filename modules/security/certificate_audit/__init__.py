import os
import re
from datetime import datetime, timezone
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
from rescue.command import run as run_command
from rescue.module_base import ModuleBase


class Module(ModuleBase):
    name = "certificate_audit"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 55
    depends_on = []
    estimated_duration = "10s"

    emits_codes = [
        "security.certificate_audit.expired_certificates",
        "security.certificate_audit.user_root_cas",
        "security.certificate_audit.total_certificates",
        "security.certificate_audit.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        not_checked: list[str] = []

        system = self._read_keychain("/Library/Keychains/System.keychain")
        login_path = self._login_keychain_path()
        login = self._read_keychain(login_path)

        if system is None and login is None:
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "The Mac's certificate lists could not be read, so nothing "
                    "was checked."
                ),
            )

        system_certs, system_bad = system if system else ([], 0)
        login_certs, login_bad = login if login else ([], 0)
        if system is None:
            not_checked.append("the System keychain could not be read")
        if login is None:
            not_checked.append("your login keychain could not be read")
        if system_bad or login_bad:
            not_checked.append(
                f"{system_bad + login_bad} certificate(s) could not be opened"
            )
        total_cert_count = len(system_certs)

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        expired_certs = [
            {"name": c["name"], "expiry": c["expiry"].strftime("%Y-%m-%d")}
            for c in system_certs
            if c["expiry"] < now
        ]
        if expired_certs:
            cert_names = ", ".join(c["name"] for c in expired_certs)
            findings.append(
                Finding(
                    title=(
                        f"Your Mac has {len(expired_certs)} expired security certificate(s)"
                    ),
                    description=(
                        f"We found {len(expired_certs)} expired certificates in the "
                        f"System keychain: {cert_names}. "
                        "A certificate is a digital ID that proves a website or app is "
                        "who it says it is. Expired ones aren't trusted for anything any "
                        "more, so this is just clutter.\n\n"
                        "What to do: Nothing. You can leave them, or delete them in "
                        "Keychain Access if you like a tidy list."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.certificate_audit.expired_certificates",
                    data={
                        "check": "expired_certificates",
                        "count": len(expired_certs),
                        "certificates": expired_certs,
                    },
                )
            )

        # Self-signed certificates in the login keychain that this account has
        # explicitly told macOS to trust (those are the ones that can matter).
        user_root_cas = []
        self_signed = [
            c for c in login_certs if c["issuer"] and c["issuer"] == c["subject"]
        ]
        if self_signed:
            trusted = self._user_trusted_names()
            if trusted is None:
                not_checked.append(
                    "which of your own certificates are trusted could not be read"
                )
            else:
                user_root_cas = [
                    {"name": c["name"]}
                    for c in self_signed
                    if c["name"] in trusted or c["subject"] in trusted
                ]
        if user_root_cas:
            ca_names = ", ".join(ca["name"] for ca in user_root_cas)
            findings.append(
                Finding(
                    title=(
                        f"Found {len(user_root_cas)} custom security certificates in your account"
                    ),
                    description=(
                        f"We found {len(user_root_cas)} custom certificates in your personal "
                        f"account that your account has told the Mac to trust: {ca_names}. "
                        "These are 'root' certificates that tell "
                        "your Mac to trust specific websites or apps. If you work for "
                        "a company that manages your Mac, these are likely normal. However, "
                        "if you don't work for a company, or you don't recognize these "
                        "names, they could be used to secretly intercept your secure "
                        "connections.\n\n"
                        "If you think someone close to you set this up to monitor you, "
                        "removing it can alert them. Talk to an advocate first (US National "
                        "Domestic Violence Hotline: 1-800-799-7233, or text START to "
                        "88788).\n\n"
                        "What to do: Open Keychain Access, go to the 'login' keychain, "
                        "and check the 'Certificates' section. If you don't recognize "
                        "a name, you can right-click it and choose 'Delete' to stop trusting "
                        "it."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.certificate_audit.user_root_cas",
                    data={
                        "check": "user_root_cas",
                        "count": len(user_root_cas),
                        "certificates": user_root_cas,
                    },
                )
            )

        if not_checked:
            findings.append(
                Finding(
                    title="Some certificates couldn't be checked",
                    description=(
                        "Part of the certificate check could not run: "
                        + "; ".join(not_checked)
                        + ". That part is not checked, which is not the same as clean."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.certificate_audit.couldnt_check",
                    data={"check": "couldnt_check", "reasons": not_checked},
                )
            )

        # Flag INFO for total certificate count
        if system is not None and total_cert_count > 0:
            findings.append(
                Finding(
                    title=f"Certificates in your system: {total_cert_count}",
                    description=(
                        f"The System keychain has {total_cert_count} total certificates. "
                        "Regularly audit certificates to remove expired or untrusted ones."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.certificate_audit.total_certificates",
                    data={
                        "check": "total_certificates",
                        "count": total_cert_count,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "expired_certificates":
                actions.append(
                    Action(
                        title="Review and remove expired certificates",
                        description=(
                            "Open Keychain Access.app and navigate to System keychains. "
                            "Search for expired certificates (look for red X icons). "
                            "Right-click and delete expired certificates that are no longer needed."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "user_root_cas":
                actions.append(
                    Action(
                        title="Review user-installed root CA certificates",
                        description=(
                            "Open Keychain Access.app and check System > Certificates. "
                            "Look for root CAs marked as trusted. Verify that each is legitimate "
                            "and expected (e.g., corporate MDM). Remove any unknown or untrusted root CAs. "
                            "Use 'Delete' if it's not recognized or 'Get Info' to inspect details."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "total_certificates":
                actions.append(
                    Action(
                        title="Periodically audit system certificates",
                        description=(
                            "Regularly review certificates in Keychain Access.app to maintain a clean "
                            "and secure certificate store. Remove expired, untrusted, or unneeded certificates."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    # ---- reading the keychains -------------------------------------------------
    # `security find-certificate -a -p <keychain>` prints every certificate in
    # the keychain as PEM. (The old `-c ""` form prints nothing on current macOS.)

    def _run(self, args: list[str], input: str | None = None):
        return run_command(args, timeout=20, input=input)

    def _read_keychain(self, path: str) -> tuple[list[dict], int] | None:
        """(certificates, number we could not read) or None if unreadable.

        `find-certificate` exits 0 with NO output for a path that doesn't exist
        or isn't a keychain, so first make sure it is a real, readable keychain
        (`show-keychain-info` fails with rc 49/50 otherwise).
        """
        if not (os.path.isfile(path) and os.access(path, os.R_OK)):
            return None
        info = self._run(["security", "show-keychain-info", path])
        if not info.ok:
            return None
        result = self._run(["security", "find-certificate", "-a", "-p", path])
        if not result.ok:
            return None
        pems = re.findall(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            result.stdout,
            flags=re.S,
        )
        certs = []
        unreadable = 0
        for pem in pems:
            info = self._describe(pem)
            if info is None:
                unreadable += 1
            else:
                certs.append(info)
        if pems and not certs:
            return None
        return certs, unreadable

    def _login_keychain_path(self) -> str:
        """The user's login keychain, as macOS reports it (falls back to the usual path)."""
        result = self._run(["security", "login-keychain"])
        if result.ok:
            m = re.search(r'"([^"]+)"', result.stdout)
            if m:
                return m.group(1)
        return str(Path.home() / "Library" / "Keychains" / "login.keychain-db")

    def _describe(self, pem: str) -> dict | None:
        result = self._run(
            ["openssl", "x509", "-noout", "-enddate", "-issuer", "-subject"],
            input=pem + "\n",
        )
        if not result.ok:
            return None
        issuer = subject = ""
        expiry = None
        for line in result.stdout.splitlines():
            if line.startswith("issuer="):
                issuer = line[len("issuer="):].strip()
            elif line.startswith("subject="):
                subject = line[len("subject="):].strip()
            elif line.startswith("notAfter="):
                expiry = self._parse_date(line[len("notAfter="):].strip())
        if not subject or expiry is None:
            return None
        return {
            "name": self._common_name(subject),
            "subject": subject,
            "issuer": issuer,
            "expiry": expiry,
        }

    @staticmethod
    def _parse_date(text: str) -> datetime | None:
        # openssl prints e.g. "Jan 23 00:55:34 2024 GMT" (day is space-padded).
        try:
            return datetime.strptime(" ".join(text.split()), "%b %d %H:%M:%S %Y %Z")
        except ValueError:
            return None

    @staticmethod
    def _common_name(subject: str) -> str:
        m = re.search(r"CN\s*=\s*([^,/]+)", subject)
        return (m.group(1).strip() if m else subject)[:120]

    def _user_trusted_names(self) -> set[str] | None:
        """Names of certificates this account has explicitly set trust for."""
        result = self._run(["security", "dump-trust-settings"])
        text = (result.stdout or "") + (result.stderr or "")
        if "No Trust Settings were found" in text:
            return set()
        if not result.ok:
            return None
        return {m.strip() for m in re.findall(r"^Cert \d+:\s*(.+)$", result.stdout, flags=re.M)}
