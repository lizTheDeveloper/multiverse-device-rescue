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


class Module(ModuleBase):
    name = "rootkit_check"
    category = "security"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.rootkit_check.sip_disabled",
        "security.rootkit_check.binary_integrity",
        "security.rootkit_check.kernel_extensions",
        # Retired, never emitted: macOS has no reliable way to compare process lists
        # (the old `sysctl kern.proc.all` does not exist). Kept declared because a
        # remediation guide still lists it: code="security.rootkit_check.hidden_processes"
        "security.rootkit_check.hidden_processes",
        "security.rootkit_check.hidden_files",
        "security.rootkit_check.all_clean",
        "security.rootkit_check.couldnt_check",
    ]

    # Why a sub-check could not run; filled in by check().
    _not_checked: list[str]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        self._not_checked = []

        # Check SIP status - rootkits require SIP to be disabled
        sip_enabled = self._check_sip_status()
        if sip_enabled is None:
            self._not_checked.append("whether System Integrity Protection is on")
        if sip_enabled is False:
            findings.append(
                Finding(
                    title="System Integrity Protection (SIP) is turned off",
                    description=(
                        "System Integrity Protection (SIP) stops any app, even one with "
                        "your password, from changing the core parts of macOS. It's switched "
                        "off. People sometimes turn it off for specialist software, but "
                        "if you didn't, something or someone else did, and hidden software "
                        "can dig in deeper while it's off.\n\n"
                        "What to do: Shut down your Mac. On a Mac with Apple silicon, "
                        "hold the power button until you see startup options, then choose "
                        "Options. On an Intel Mac, hold Command-R while it starts. Choose "
                        "Utilities > Terminal, type csrutil enable, press Return, and "
                        "restart."
                    ),
                    severity=Severity.CRITICAL,
                    category=self.category,
                    code="security.rootkit_check.sip_disabled",
                    data={"check": "sip_status"},
                )
            )

        # Check system binary integrity via code signatures
        binary_issues = self._check_binary_integrity()
        for issue in binary_issues:
            findings.append(issue)

        # Check for suspicious kernel extensions
        kext_issues = self._check_kernel_extensions()
        for issue in kext_issues:
            findings.append(issue)

        # Check for hidden files in root directory
        hidden_file_issues = self._check_hidden_root_files()
        for issue in hidden_file_issues:
            findings.append(issue)

        checked = []
        if "whether System Integrity Protection is on" not in self._not_checked:
            checked.append("System Integrity Protection is on")
        if not any("system files" in n for n in self._not_checked):
            checked.append("four core system programs pass Apple's signature check")
        if not any("kernel extensions" in n for n in self._not_checked):
            checked.append("no kernel extensions from outside Apple are loaded")
        if not any("hidden files" in n for n in self._not_checked):
            checked.append("no unusual hidden items sit at the top of the disk")

        if not findings and checked:
            findings.append(
                Finding(
                    title="Rootkit checks found nothing unusual",
                    description=(
                        "What was checked, and found fine: "
                        + "; ".join(checked)
                        + ". This is a limited set of checks. It does not look for "
                        "processes hiding themselves, and software that hides deeply "
                        "can evade checks like these, so it lowers the odds of a "
                        "problem without ruling one out."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.rootkit_check.all_clean",
                    data={"check": "all_clean", "checked": checked},
                )
            )

        if self._not_checked:
            findings.append(
                Finding(
                    title="Couldn't check part of the rootkit checkup",
                    description=(
                        "These were not checked, which is not the same as being fine: "
                        + "; ".join(self._not_checked)
                        + "."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.rootkit_check.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": list(self._not_checked)},
                )
            )

        if not checked:
            return CheckResult(
                module_name=self.name,
                findings=findings,
                supported=False,
                unsupported_reason="None of the rootkit checks could run on this Mac.",
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """
        Provide informational guidance on remediation.
        Does not modify system.
        """
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "sip_status":
                actions.append(
                    Action(
                        title="Re-enable System Integrity Protection (SIP)",
                        description=(
                            "Reboot into Recovery (Apple silicon: hold the power button "
                            "until startup options appear, then choose Options; Intel: "
                            "hold Command-R), open Terminal from Utilities, and run: "
                            "csrutil enable\n"
                            "Then reboot normally. SIP protection is critical for system security."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "binary_integrity":
                actions.append(
                    Action(
                        title="Verify and repair system binaries",
                        description=(
                            "System binaries have invalid or missing code signatures. "
                            "This may indicate rootkit infection or system corruption.\n"
                            "Steps to verify:\n"
                            "1. Run 'codesign -v /path/to/binary' to check the signature\n"
                            "2. If invalid, run full security scans (e.g., YARA, ClamAV)\n"
                            "3. Consider reinstalling macOS to restore system binaries\n"
                            "4. Boot into Recovery Mode to run First Aid on the system drive"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "kernel_extensions":
                actions.append(
                    Action(
                        title="Investigate suspicious kernel extensions",
                        description=(
                            "Non-Apple kernel extensions are loaded. "
                            "While not always malicious, this requires investigation.\n"
                            "Steps:\n"
                            "1. Review the purpose of each extension with: kextstat\n"
                            "2. Check vendor legitimacy for each extension\n"
                            "3. Remove suspicious extensions if not needed\n"
                            "4. Run security scans on binaries associated with extensions"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "hidden_files":
                actions.append(
                    Action(
                        title="Investigate hidden files in root directory",
                        description=(
                            "Unusual hidden files detected in the / root directory. "
                            "Rootkits often hide their files using dot-prefix naming.\n"
                            "Steps:\n"
                            "1. Review suspicious files with: ls -la /\n"
                            "2. Check file ownership and timestamps\n"
                            "3. Scan suspicious files with security tools\n"
                            "4. Cross-reference with standard macOS hidden directories"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _check_sip_status(self) -> bool | None:
        """
        Check SIP status via: csrutil status
        Returns: True if enabled, False if disabled, None if unable to determine
        """
        try:
            result = subprocess.run(
                ["/usr/bin/csrutil", "status"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                return None
            output = result.stdout.lower()
            if "status: enabled" in output:
                return True
            if "status: disabled" in output:
                return False
            return None
        except (OSError, subprocess.SubprocessError):
            return None

    def _check_binary_integrity(self) -> list[Finding]:
        """
        Check code signature integrity of critical system binaries.
        Returns list of CRITICAL findings if any binary fails verification.
        """
        findings = []
        critical_binaries = [
            "/usr/bin/login",
            "/usr/sbin/sshd",
            "/bin/sh",
            "/bin/bash",
        ]

        for binary in critical_binaries:
            try:
                result = subprocess.run(
                    ["/usr/bin/codesign", "-v", binary],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    stdin=subprocess.DEVNULL,
                )
                if result.returncode != 0:
                    findings.append(
                        Finding(
                            title=(
                                "A core system file on your Mac looks changed or broken "
                                f"({binary})"
                            ),
                            description=(
                                f"The system file {binary} failed Apple's signature check, "
                                "so it may have been changed or damaged. Malware that "
                                "hides itself sometimes replaces system files like this, "
                                "but disk damage can also cause it.\n\n"
                                "What to do: Back up your personal files, then reinstall "
                                "macOS from Recovery; this replaces system files and "
                                "keeps your own. Run the checkup again afterwards. The "
                                "steps below go through it."
                            ),
                            severity=Severity.CRITICAL,
                            category=self.category,
                            code="security.rootkit_check.binary_integrity",
                            data={"check": "binary_integrity", "binary": binary},
                        )
                    )
            except (OSError, subprocess.SubprocessError):
                self._not_checked.append(f"the signature of system files ({binary})")

        return findings

    def _check_kernel_extensions(self) -> list[Finding]:
        """
        Check for suspicious (non-Apple) kernel extensions.
        Returns WARNING findings for each non-Apple kernel extension.
        """
        findings = []

        try:
            result = subprocess.run(
                ["/usr/sbin/kextstat"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode != 0:
                self._not_checked.append("which kernel extensions are loaded (kextstat failed)")
                return findings

            lines = result.stdout.strip().split("\n")
            non_apple_kexts = []
            # A real answer has the "Index" header and at least one module row.
            if not (
                any(l.startswith("Index") for l in lines)
                and any(re.search(r"\S+\s+\([\d.]+\)", l) for l in lines if not l.startswith("Index"))
            ):
                self._not_checked.append(
                    "which kernel extensions are loaded (kextstat gave an empty or unreadable answer)"
                )
                return findings

            for line in lines:
                # Skip header line and empty lines
                if not line or line.startswith("Index"):
                    continue

                # Bundle identifiers are typically in format: com.something.something
                # They appear as the last element before the version in parentheses
                # Format: Index Refs Address Size Wired Name (Version)
                parts = line.split()
                if len(parts) > 5:
                    # Bundle identifier is typically before the version "(X.X)"
                    # Look for the pattern that looks like a bundle identifier
                    for i, part in enumerate(parts):
                        # Bundle IDs start with lowercase and contain dots, no parentheses
                        if (
                            "." in part
                            and not part.startswith("0x")
                            and not part.startswith("(")
                            and not part.endswith(")")
                        ):
                            if not part.startswith("com.apple"):
                                non_apple_kexts.append(part)
                                break

            if non_apple_kexts:
                findings.append(
                    Finding(
                        title=(
                            f"Kernel extensions from outside Apple are loaded ({len(non_apple_kexts)})"
                        ),
                        description=(
                            f"Your Mac has {len(non_apple_kexts)} kernel extension(s) "
                            f"from companies other than Apple: {', '.join(set(non_apple_kexts))}. "
                            "Kernel extensions run at the deepest level of the system. "
                            "Drivers for printers, audio gear, VPNs and security tools "
                            "use them; so does some malware.\n\n"
                            "What to do: Check whether each name belongs to hardware "
                            "or software you use. If one doesn't, uninstall the app it "
                            "came with, or look in System Settings > General > Login "
                            "Items & Extensions."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.rootkit_check.kernel_extensions",
                        data={"check": "kernel_extensions", "count": len(non_apple_kexts)},
                    )
                )

        except (OSError, subprocess.SubprocessError):
            self._not_checked.append("which kernel extensions are loaded (kextstat did not run)")

        return findings

    # Exact names (no wildcards) and the file type each one has on a real Mac.
    # "d" directory, "f" regular file, "l" symlink. An entry with an expected
    # name but the wrong type is still reported, so a rootkit cannot hide behind
    # a look-alike name.
    STANDARD_ROOT_DOT_ENTRIES = {
        ".DS_Store": "f",
        ".fseventsd": "d",
        ".vol": "d",
        ".metadata_never_index": "f",
        ".hotfiles.btree": "f",
        ".Spotlight-V100": "d",
        ".TemporaryItems": "d",
        ".Trashes": "d",
        ".file": "f",
        ".nofollow": "d",
        ".resolve": "d",
        ".VolumeIcon.icns": "l",
        ".DocumentRevisions-V100": "d",
        ".PKInstallSandboxManager": "d",
        ".PKInstallSandboxManager-SystemSoftware": "d",
        ".MobileBackups": "d",
        ".com.apple.nfs_lockd": "d",
    }

    @staticmethod
    def _list_root_dot_entries() -> list[tuple[str, str]]:
        """Return (name, type) for dot-entries in /, using lstat (never follows links)."""
        import os
        import stat

        entries = []
        with os.scandir("/") as it:
            for entry in it:
                if not entry.name.startswith("."):
                    continue
                mode = os.lstat(entry.path).st_mode
                if stat.S_ISLNK(mode):
                    kind = "l"
                elif stat.S_ISDIR(mode):
                    kind = "d"
                elif stat.S_ISREG(mode):
                    kind = "f"
                else:
                    kind = "o"
                entries.append((entry.name, kind))
        return entries

    def _check_hidden_root_files(self) -> list[Finding]:
        """Flag dot-entries in / that are not exact, correctly-typed standard ones."""
        findings = []
        try:
            entries = self._list_root_dot_entries()
        except OSError:
            self._not_checked.append("hidden files at the top of the disk (could not list it)")
            return findings

        hidden_items = [
            name
            for name, kind in entries
            if self.STANDARD_ROOT_DOT_ENTRIES.get(name) != kind
        ]
        if hidden_items:
            hidden_items.sort()
            findings.append(
                Finding(
                    title=(
                        f"Unusual hidden files found in your Mac's main folder ({len(hidden_items)})"
                    ),
                    description=(
                        f"We found {len(hidden_items)} hidden item(s) at the top level "
                        f"of your disk that aren't standard macOS files: {', '.join(hidden_items)}. "
                        "Apps sometimes leave things there, but it's also a hiding place "
                        "for unwanted software.\n\n"
                        "What to do: Look each name up. In Finder, press Command-Shift-G, "
                        "type /, then press Command-Shift-. (period) to show hidden files. "
                        "Don't delete anything you can't identify; ask someone you trust "
                        "to help."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    code="security.rootkit_check.hidden_files",
                    data={"check": "hidden_files", "files": hidden_items},
                )
            )
        return findings
