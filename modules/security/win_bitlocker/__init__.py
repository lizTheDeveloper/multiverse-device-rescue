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
    name = "win_bitlocker"
    category = "security"
    platforms = [Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 85
    depends_on = []
    estimated_duration = "5s"

    emits_codes = [
        "security.win_bitlocker.os_drive_not_encrypted",
        "security.win_bitlocker.encryption_suspended",
        "security.win_bitlocker.no_recovery_key",
        "security.win_bitlocker.status_info",
    ]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        output = self._run_manage_bde_status()
        volumes = _parse_manage_bde_output(output) if output else []
        if not volumes:
            return CheckResult(
                module_name=self.name,
                supported=False,
                unsupported_reason=(
                    "BitLocker status could not be read (this check needs "
                    "administrator rights, and only understands English "
                    "Windows output), so drive encryption was not checked."
                ),
            )

        for volume in volumes:
            mount_point = volume.get("mount_point", "").strip()
            status = volume.get("status", "")
            protection = volume.get("protection_status", "").strip().lower()
            encryption_method = volume.get("encryption_method", "").strip()
            key_protectors = volume.get("key_protectors", [])

            if volume.get("lock_status", "").lower() == "locked":
                continue  # cannot be inspected while locked

            is_os_drive = volume.get("is_os_volume") or mount_point.upper().startswith("C:")
            protection_on = protection == "protection on"

            # Fully (or used-space-only) encrypted, or encryption underway
            is_encrypted = status in ("encrypted", "encrypting", "paused")

            # CRITICAL: OS drive not encrypted
            if is_os_drive and status in ("decrypted", "decrypting"):
                findings.append(
                    Finding(
                        title="Your main Windows drive (C:) is not encrypted",
                        description=(
                            "Your computer's main drive, C:, is not protected by BitLocker. "
                            "BitLocker is a built-in Windows tool that scrambles your "
                            "files so they are unreadable without a key. Without it, if "
                            "your laptop is lost or stolen, someone with physical access "
                            "could remove the drive and read your personal files, photos, "
                            "and passwords.\n\n"
                            "What to do: Search for 'BitLocker' in the Start menu and "
                            "select 'Turn on BitLocker' (on Windows Home, turn on Device "
                            "encryption in Settings > Privacy & security instead). Follow the prompts to save your "
                            "recovery key to a USB drive or your Microsoft account. Do "
                            "not skip saving the key."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.win_bitlocker.os_drive_not_encrypted",
                        data={
                            "mount_point": mount_point,
                            "status": status,
                            "is_os_drive": True,
                        },
                    )
                )

            # WARNING: Encryption suspended
            if is_encrypted and status != "encrypting" and not protection_on:
                findings.append(
                    Finding(
                        title=f"BitLocker encryption is paused on {mount_point}",
                        description=(
                            f"BitLocker on your {mount_point} drive is currently paused. "
                            "This usually happens when you are installing updates or "
                            "making system changes. While paused, your data is not encrypted, "
                            "so it is vulnerable if the device is lost or stolen.\n\n"
                            "What to do: Search for 'BitLocker' in the Start menu. If "
                            f"you see an option to 'Resume BitLocker' for {mount_point}, "
                            "click it. If you do not see it, the drive may have already "
                            "resumed automatically."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_bitlocker.encryption_suspended",
                        data={
                            "mount_point": mount_point,
                            "status": status,
                            "protection_status": protection,
                        },
                    )
                )

            # WARNING: No recovery key protector
            has_recovery_key = any(
                kp.lower().startswith(("numerical password", "external key", "recovery"))
                for kp in key_protectors
            )
            if is_encrypted and not has_recovery_key:
                findings.append(
                    Finding(
                        title=f"No backup recovery key for {mount_point}",
                        description=(
                            f"Your {mount_point} drive is encrypted, but there is no backup "
                            "recovery key saved. A recovery key is a long code that can "
                            "unlock your drive if you forget your password or if Windows "
                            "updates cause a lockout. Without it, if you lose access "
                            "to your password, you may permanently lose the data on this "
                            "drive.\n\n"
                            "What to do: Search for 'BitLocker' in the Start menu, select "
                            "'Manage BitLocker', and choose 'Back up your recovery key' "
                            f"for {mount_point}. Save it to a USB drive or your Microsoft "
                            "account."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.win_bitlocker.no_recovery_key",
                        data={
                            "mount_point": mount_point,
                            "key_protectors": key_protectors,
                        },
                    )
                )

            # INFO: Report encryption status for encrypted volumes
            if is_encrypted:
                findings.append(
                    Finding(
                        title=f"Encryption status: {mount_point}",
                        description=(
                            f"{mount_point} is encrypted using {encryption_method}. "
                            f"Protection: {protection}. "
                            f"Key protectors: {', '.join(key_protectors) if key_protectors else 'None'}"
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        code="security.win_bitlocker.status_info",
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
            is_os_drive = finding.data.get("is_os_drive", False)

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
                if finding.code == "security.win_bitlocker.encryption_suspended":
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
                elif finding.code == "security.win_bitlocker.no_recovery_key":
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

        return FixResult(module_name=self.name, actions=actions)

    def _run_manage_bde_status(self) -> str:
        try:
            result = subprocess.run(
                ["manage-bde", "-status"],
                capture_output=True,
                text=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
            )
            return result.stdout
        except (OSError, subprocess.SubprocessError):
            return ""


def _parse_manage_bde_output(output: str) -> list[dict]:
    """Parse the English output of `manage-bde -status`.

    Real format (Microsoft docs, manage-bde status)::

        Volume C: [OS]
        [OS Volume]

            Size:                 465.17 GB
            BitLocker Version:    2.0
            Conversion Status:    Used Space Only Encrypted
            Percentage Encrypted: 100.0%
            Encryption Method:    XTS-AES 128
            Protection Status:    Protection On
            Lock Status:          Unlocked
            Identification Field: Unknown
            Key Protectors:
                TPM
                Numerical Password

        Volume D: [Data]
        [Data Volume]
            ...
            Conversion Status:    Fully Decrypted
            Protection Status:    Protection Off
            Key Protectors:       None Found

    Returns one dict per volume with a normalised "status":
    "encrypted", "encrypting", "decrypted", "decrypting", "paused" or "".
    """
    volumes: list[dict] = []
    current = None
    in_protectors = False

    for line in output.splitlines():
        stripped = line.strip()
        unindented = not line.startswith((" ", "\t"))
        if unindented and re.match(r"^Volume\s", stripped) and not re.match(
            r"^Volume\s+[A-Za-z]:(\s|\[|$)", stripped
        ):
            # A volume mounted to a folder or with no drive letter: its own, ignored block.
            if current:
                volumes.append(current)
            current = None
            in_protectors = False
            continue
        header = re.match(r"^Volume\s+([A-Za-z]:)(?:\s*\[(.*?)\])?", stripped)
        if header and unindented:
            if current:
                volumes.append(current)
            label = (header.group(2) or "").strip()
            current = {
                "mount_point": header.group(1).upper(),
                "volume_label": label,
                "is_os_volume": label.lower() == "os",
                "conversion_status": "",
                "status": "",
                "protection_status": "",
                "encryption_method": "",
                "lock_status": "",
                "key_protectors": [],
            }
            in_protectors = False
            continue
        if current is None:
            continue
        if not stripped:
            in_protectors = False
            continue
        if stripped.lower() == "[os volume]":
            current["is_os_volume"] = True
            continue
        key, sep, value = stripped.partition(":")
        key_l = key.strip().lower()
        value = value.strip()
        if sep and key_l in _FIELD_KEYS:
            in_protectors = False
            if key_l == "conversion status":
                current["conversion_status"] = value
                current["status"] = _normalise_conversion(value)
            elif key_l == "protection status":
                current["protection_status"] = value
            elif key_l == "encryption method":
                current["encryption_method"] = value
            elif key_l == "lock status":
                current["lock_status"] = value
            elif key_l == "key protectors":
                in_protectors = True
                if value and value.lower() != "none found":
                    current["key_protectors"].append(value)
            continue
        if in_protectors:
            current["key_protectors"].append(stripped)

    if current:
        volumes.append(current)
    return volumes


_FIELD_KEYS = {
    "size", "bitlocker version", "conversion status", "percentage encrypted",
    "encryption method", "protection status", "lock status",
    "identification field", "key protectors", "automatic unlock",
}


def _normalise_conversion(value: str) -> str:
    v = value.strip().lower()
    if v in ("fully encrypted", "used space only encrypted"):
        return "encrypted"
    if v == "fully decrypted":
        return "decrypted"
    if v == "encryption in progress":
        return "encrypting"
    if v == "decryption in progress":
        return "decrypting"
    if "paused" in v:
        return "paused"
    return ""
