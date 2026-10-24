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
    name = "win_bitlocker_check"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 80
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.win_bitlocker_check.os_drive_not_encrypted",
        "security.win_bitlocker_check.encryption_suspended",
        "security.win_bitlocker_check.no_recovery_key",
        "security.win_bitlocker_check.fixed_drive_not_encrypted",
        "security.win_bitlocker_check.status_info",
        "security.win_bitlocker_check.couldnt_check",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        output, error = self._run_manage_bde_status()
        if error:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=error,
            )

        volumes = _parse_manage_bde_output(output)
        if not volumes:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "BitLocker's status tool ran but its answer could not be "
                    "understood, so drive encryption was not checked."
                ),
            )
        has_os_drive = False
        os_drive_encrypted = False

        for volume in volumes:
            mount_point = volume.get("mount_point", "").strip()
            status = volume.get("status", "").strip().lower()
            protection = volume.get("protection_status", "").strip().lower()
            encryption_method = volume.get("encryption_method", "").strip()
            key_protectors = volume.get("key_protectors", [])

            # Check if OS drive (C:)
            if not status or status == "unknown":
                # A locked or unreadable volume gives no status. Say so rather
                # than call it unencrypted.
                findings.append(
                    Finding(
                        title=f"Couldn't check encryption on {mount_point}",
                        description=(
                            f"Windows would not report whether {mount_point} is "
                            "encrypted (it may be locked). This drive was not "
                            "checked, which is not the same as a clean result."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.win_bitlocker_check.couldnt_check",
                        data={"mount_point": mount_point},
                    )
                )
                continue
            is_os_drive = bool(volume.get("is_os_drive")) or (
                mount_point.upper().startswith("C:")
            )
            if is_os_drive:
                has_os_drive = True

            # Check if volume is encrypted (fully or partially)
            is_encrypted = status in [
                "fullyencrypted",
                "partiallyencrypted",
                "encryptionsuspended",
                "encryptioninprogress",
            ]

            # CRITICAL: OS drive not encrypted
            if is_os_drive and not is_encrypted:
                os_drive_encrypted = False
                findings.append(
                    Finding(
                        title="Your main Windows drive (C:) is not encrypted",
                        description=(
                            "Your main drive (C:) is not protected by BitLocker, Windows' "
                            "built-in encryption. This means that if your computer is "
                            "lost or stolen, anyone who has physical access to the disk "
                            "can read your files.\n\n"
                            "What to do: Search for 'BitLocker' in the Start menu and "
                            "select 'Turn on BitLocker' (on Windows Home, turn on Device "
                            "encryption in Settings > Privacy & security instead). Follow the prompts to encrypt "
                            "your drive. You will be asked to save a recovery key; keep "
                            "it in a safe place, like a password manager or a printed "
                            "copy, but do not store it on the same computer."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.win_bitlocker_check.os_drive_not_encrypted",
                        data={
                            "mount_point": mount_point,
                            "status": status,
                            "is_os_drive": True,
                        },
                    )
                )
            elif is_os_drive and is_encrypted:
                os_drive_encrypted = True

            # WARNING: Encryption suspended
            if status == "encryptionsuspended":
                findings.append(
                    Finding(
                        title=f"BitLocker encryption is paused on {mount_point}",
                        description=(
                            f"BitLocker on {mount_point} is currently paused, so your "
                            "data is not actively protected by encryption. This usually "
                            "happens temporarily during updates or maintenance, but if "
                            "it stays paused, your files are vulnerable if the device "
                            "is lost.\n\n"
                            "What to do: Search for 'BitLocker' in the Start menu, find "
                            f"the entry for {mount_point}, and select 'Resume BitLocker'. "
                            "This will turn the protection back on."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_bitlocker_check.encryption_suspended",
                        data={
                            "mount_point": mount_point,
                            "status": status,
                            "protection_status": protection,
                        },
                    )
                )

            # WARNING: No recovery key protector
            has_recovery_key = any(
                "recovery" in kp.lower() or "numerical" in kp.lower()
                for kp in key_protectors
            )
            if is_encrypted and not has_recovery_key:
                findings.append(
                    Finding(
                        title=f"Missing recovery key for encrypted drive {mount_point}",
                        description=(
                            f"Your drive {mount_point} is encrypted, but there is no backup "
                            "recovery key saved. A recovery key is a long number that "
                            "can unlock your drive if your password is forgotten or your "
                            "computer's security chip fails. Without it, you could lose "
                            "access to your files permanently.\n\n"
                            "What to do: Search for 'BitLocker' in the Start menu, select "
                            "'Manage BitLocker', and look for an option to 'Back up recovery "
                            "key' or 'Save recovery key'. Save it to a USB drive or a "
                            "secure cloud account that only you can access."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_bitlocker_check.no_recovery_key",
                        data={
                            "mount_point": mount_point,
                            "key_protectors": key_protectors,
                        },
                    )
                )

            # WARNING: Fixed drive other than C: not encrypted
            if not is_os_drive and not is_encrypted:
                findings.append(
                    Finding(
                        title=f"Secondary drive {mount_point} is not encrypted",
                        description=(
                            f"Your additional drive {mount_point} is not protected by "
                            "BitLocker encryption. If this drive is removed from the "
                            "computer or the computer is stolen, the files on it can "
                            "be read by anyone. This is less critical than your main "
                            "drive, but still worth fixing for better security.\n\n"
                            "What to do: Search for 'BitLocker' in the Start menu, find "
                            f"{mount_point} in the list, and select 'Turn on BitLocker'."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_bitlocker_check.fixed_drive_not_encrypted",
                        data={
                            "mount_point": mount_point,
                            "status": status,
                        },
                    )
                )

            # INFO: Report encryption status for encrypted volumes
            if is_encrypted:
                protector_list = (
                    ", ".join(key_protectors) if key_protectors else "none listed"
                )
                findings.append(
                    Finding(
                        title=f"Disk encryption: {mount_point}",
                        description=(
                            f"{mount_point} is encrypted"
                            + (f" using {encryption_method}" if encryption_method else "")
                            + f". Protection: {protection or 'not reported'}. "
                            f"Key protectors: {protector_list}"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.win_bitlocker_check.status_info",
                        data={
                            "mount_point": mount_point,
                            "status": status,
                            "protection_status": protection,
                            "encryption_method": encryption_method,
                            "key_protectors": key_protectors,
                        },
                    )
                )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            mount_point = finding.data.get("mount_point", "")

            if finding.severity == Severity.CRITICAL:
                actions.append(
                    Action(
                        title=f"Enable BitLocker on {mount_point}",
                        description=(
                            "BitLocker must be enabled via Settings > System > About > Device encryption "
                            "(on supported Windows editions) or via PowerShell with administrator privileges: "
                            f"`Enable-BitLocker -MountPoint {mount_point} -EncryptionMethod Aes256 -UsedSpaceOnly`. "
                            "Store the recovery key in a safe location."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.severity == Severity.WARNING:
                if finding.code == "security.win_bitlocker_check.encryption_suspended":
                    actions.append(
                        Action(
                            title=f"Resume BitLocker protection on {mount_point}",
                            description=(
                                "Resume encryption via PowerShell: "
                                f"`Resume-BitLocker -MountPoint {mount_point}`. "
                                "Run `manage-bde -status` to verify."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                elif finding.code == "security.win_bitlocker_check.no_recovery_key":
                    actions.append(
                        Action(
                            title=f"Add recovery key protector to {mount_point}",
                            description=(
                                "Add a recovery key via PowerShell: "
                                f"`Add-BitLockerKeyProtector -MountPoint {mount_point} -RecoveryPasswordProtector`. "
                                "Store the recovery key in a safe location (not on this device)."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )
                elif finding.code in ("security.win_bitlocker_check.os_drive_not_encrypted", "security.win_bitlocker_check.fixed_drive_not_encrypted"):
                    actions.append(
                        Action(
                            title=f"Enable BitLocker on {mount_point}",
                            description=(
                                "Enable encryption via PowerShell: "
                                f"`Enable-BitLocker -MountPoint {mount_point} -EncryptionMethod Aes256 -UsedSpaceOnly`. "
                                "Run `manage-bde -status` to verify."
                            ),
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

        return FixResult(module_name=self.name, actions=actions)

    def _run_manage_bde_status(self) -> tuple[str, str | None]:
        """Return (stdout, error). ``error`` is plain words when it couldn't run."""
        try:
            result = subprocess.run(
                ["manage-bde", "-status"],
                capture_output=True,
                text=True,
                timeout=60,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return "", "BitLocker's status tool took too long, so drive encryption was not checked."
        except (OSError, subprocess.SubprocessError):
            return "", "BitLocker's status tool (manage-bde) could not be started, so drive encryption was not checked."
        text = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 0:
            if "denied" in text.lower() or "administrat" in text.lower():
                return "", (
                    "Windows only shows BitLocker status to an administrator. "
                    "Run Reclaim City as administrator to check drive encryption; "
                    "nothing was checked."
                )
            return "", "BitLocker's status tool failed, so drive encryption was not checked."
        return result.stdout or "", None


def _normalise_conversion(value: str) -> str:
    """Map a ``Conversion Status`` value to a compact status word."""
    v = value.strip().lower()
    if v in ("", "unknown"):
        return "unknown"
    if "decrypt" in v and "fully" in v:
        return "decrypted"
    if v == "fully encrypted" or v == "used space only encrypted":
        return "fullyencrypted"
    if "encryption in progress" in v:
        return "encryptioninprogress"
    if "paused" in v:
        return "encryptionsuspended"
    if "decryption in progress" in v:
        return "decryptioninprogress"
    return "unknown"


def _parse_manage_bde_output(output: str) -> list[dict]:
    """Parse real ``manage-bde -status`` output.

    Format (Microsoft docs)::

        Volume C: [Windows]
        [OS Volume]

            Size:                 475.69 GB
            Conversion Status:    Fully Encrypted
            Encryption Method:    XTS-AES 128
            Protection Status:    Protection On
            Lock Status:          Unlocked
            Key Protectors:
                TPM
                Numerical Password

    ``Key Protectors:       None Found`` means no protectors.
    """
    import re

    volumes: list[dict] = []
    current = None
    in_protectors = False
    for line in output.splitlines():
        stripped = line.strip()
        m = re.match(r"^Volume\s+([A-Za-z]:)", stripped)
        if m and not line.startswith(" "):
            current = {
                "mount_point": m.group(1).upper(),
                "status": "",
                "conversion_raw": "",
                "protection_status": "",
                "encryption_method": "",
                "key_protectors": [],
                "is_os_drive": False,
            }
            volumes.append(current)
            in_protectors = False
            continue
        if current is None:
            continue
        if stripped == "[OS Volume]":
            current["is_os_drive"] = True
            continue
        if not stripped:
            in_protectors = False
            continue
        key, sep, value = stripped.partition(":")
        key_l = key.strip().lower()
        value = value.strip()
        if in_protectors and (not sep or line.startswith("        ")):
            current["key_protectors"].append(stripped)
            continue
        if not sep:
            continue
        in_protectors = False
        if key_l == "conversion status":
            current["conversion_raw"] = value
            current["status"] = _normalise_conversion(value)
        elif key_l == "protection status":
            current["protection_status"] = value
        elif key_l == "encryption method":
            current["encryption_method"] = "" if value.lower() in ("none", "unknown") else value
        elif key_l == "key protectors":
            if value and value.lower() != "none found":
                current["key_protectors"].append(value)
            elif not value:
                in_protectors = True
    # "Protection Off" on an encrypted volume means protection is paused.
    for v in volumes:
        if v["status"] == "fullyencrypted" and v["protection_status"].lower() == "protection off":
            v["status"] = "encryptionsuspended"
    return volumes
