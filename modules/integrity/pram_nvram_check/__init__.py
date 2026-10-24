import subprocess
import plistlib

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
    name = "pram_nvram_check"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Check startup disk
        startup_disk = self._get_startup_disk()
        if startup_disk is None:
            findings.append(
                Finding(
                    title="Couldn't read your startup disk setting",
                    description=(
                        "This check could not read which disk your Mac starts from, "
                        "so it doesn't know whether one is selected. You can look in "
                        "System Settings > General > Startup Disk."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.pram_nvram_check.couldnt_check",
                    data={"check": "couldnt_check", "what": "startup_disk"},
                )
            )
        elif startup_disk == "":
            findings.append(
                Finding(
                    title="Your Mac does not have a startup disk selected",
                    description=(
                        "Your Mac does not currently have a startup disk selected. This "
                        "is a basic setting that tells your computer which drive to use "
                        "when it turns on. Without it, your Mac may take longer to start "
                        "up or behave unexpectedly.\n\n"
                        "What to do: Open System Settings, click General in the sidebar, "
                        "then select Startup Disk. Choose your main drive (usually named "
                        "'Macintosh HD') and click Restart."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "startup_disk_not_set"},
                )
            )
        else:
            findings.append(
                Finding(
                    title="Your startup disk",
                    description=f"Boot device: {startup_disk}",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "startup_disk", "disk": startup_disk},
                )
            )

        # Check boot-args
        boot_args = self._get_boot_args()
        if boot_args is None:
            findings.append(
                Finding(
                    title="Couldn't read your startup settings",
                    description=(
                        "This check could not read the boot-args startup setting, so "
                        "it doesn't know whether any special startup flags are set."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.pram_nvram_check.couldnt_check",
                    data={"check": "couldnt_check", "what": "boot_args"},
                )
            )
        else:
            security_flags, dev_flags = self._check_unusual_boot_flags(boot_args)
            if security_flags:
                findings.append(
                    Finding(
                        title=f"Security protections are switched off at startup: {', '.join(security_flags)}",
                        description=(
                            "We found startup settings that turn off Mac security checks: "
                            f"{', '.join(security_flags)}. Developers sometimes set these, "
                            "but malware can also use them to run unsigned code.\n\n"
                            "What to do: If you didn't add these yourself, ask a technical "
                            "helper to clear them with 'sudo nvram -d boot-args', then restart."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={"check": "unusual_boot_args", "flags": security_flags},
                    )
                )
            if dev_flags:
                findings.append(
                    Finding(
                        title=f"Developer startup flags found: {', '.join(dev_flags)}",
                        description=(
                            "Your Mac's startup instructions include developer flags: "
                            f"{', '.join(dev_flags)}. These are used for testing and "
                            "troubleshooting (for example, showing text while starting up). "
                            "They aren't a security problem by themselves.\n\n"
                            "What to do: If you didn't add these yourself, ask a technical "
                            "helper to clear them with 'sudo nvram -d boot-args', then restart."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "dev_boot_args", "flags": dev_flags},
                    )
                )
            if not security_flags and not dev_flags:
                findings.append(
                    Finding(
                        title="Your startup settings look normal",
                        description=f"Boot args: {boot_args if boot_args.strip() else '(none set)'}",
                        severity=Severity.INFO,
                        category=self.category,
                        data={"check": "boot_args_normal", "args": boot_args},
                    )
                )

        # Check for crash/panic indicators
        crash_indicators = self._check_crash_indicators()
        if crash_indicators:
            findings.append(
                Finding(
                    title="Signs of previous system crashes",
                    description=f"NVRAM contains indicators of previous crashes: {', '.join(crash_indicators)}. Review system logs for details.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "crash_indicators", "indicators": crash_indicators},
                )
            )

        # Report key NVRAM settings
        key_settings = self._get_key_nvram_settings()
        if key_settings:
            findings.append(
                Finding(
                    title="Key startup memory (NVRAM) settings",
                    description=f"Important NVRAM variables: {', '.join(f'{k}={v}' for k, v in key_settings.items())}",
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "key_nvram_settings", "settings": key_settings},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "startup_disk_not_set":
                actions.append(
                    Action(
                        title="Set startup disk",
                        description=(
                            "To set your startup disk, go to System Settings > General > Startup Disk "
                            "and select your desired boot volume. If the startup disk is not set, your Mac may boot slowly or erratically."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check in ("unusual_boot_args", "dev_boot_args"):
                actions.append(
                    Action(
                        title="Clear the startup flags",
                        description=(
                            "Startup flags are stored in NVRAM as 'boot-args'. A technical "
                            "helper can clear them with 'sudo nvram -d boot-args' and a restart. "
                            "(On an Intel Mac, holding Command + Option + P + R while it "
                            "starts also resets NVRAM; Apple Silicon Macs have no such key "
                            "combination.)"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_startup_disk(self) -> str | None:
        """The startup disk from `bless --info --getBoot`; None if unreadable,
        "" if bless ran but reported none."""
        try:
            result = subprocess.run(
                ["bless", "--info", "--getBoot"],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        return result.stdout.strip()

    def _get_boot_args(self) -> str | None:
        """boot-args from NVRAM: the string, "" if not set, None if unreadable.

        When the variable isn't set, nvram exits 1 with
        "nvram: Error getting variable - 'boot-args': (iokit/common) data was not found".
        """
        try:
            result = subprocess.run(
                ["nvram", "boot-args"],
                capture_output=True,
                text=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        out = result.stdout.strip()
        if result.returncode == 0 and out.startswith("boot-args"):
            parts = out.split("\t", 1)
            return parts[1] if len(parts) > 1 else ""
        if "data was not found" in (result.stderr or "") + out:
            return ""
        return None

    # Flags that switch off macOS code-signing / system protections.
    _SECURITY_FLAGS = (
        "amfi_get_out_of_my_way", "amfi", "cs_enforcement_disable",
        "ssv_disable", "kext-dev-mode", "sip",
    )
    # Developer / troubleshooting flags.
    _DEV_FLAGS = ("-v", "-x", "-s", "debug", "pmuflags")

    def _check_unusual_boot_flags(self, boot_args: str) -> tuple[list[str], list[str]]:
        """Split boot-args into (security-disabling flags, developer flags)."""
        security, dev = [], []
        for token in boot_args.split():
            name = token.split("=", 1)[0]
            if name in self._SECURITY_FLAGS:
                security.append(token)
            elif name in self._DEV_FLAGS:
                dev.append(token)
        return security, dev

    def _check_crash_indicators(self) -> list[str]:
        """Check for NVRAM variables indicating previous crashes."""
        indicators = []
        try:
            result = subprocess.run(
                ["nvram", "-xp"],
                capture_output=True,
                text=True,
            )
            if result.stdout:
                try:
                    nvram_dict = plistlib.loads(result.stdout.encode())
                    if isinstance(nvram_dict, dict):
                        # Check for crash-related keys
                        crash_keys = [
                            "panic-action",
                            "paniclog",
                            "boot-error",
                            "boot-failure",
                        ]
                        for key in crash_keys:
                            if key in nvram_dict:
                                indicators.append(key)
                except Exception:
                    pass
        except (OSError, subprocess.SubprocessError):
            pass
        return indicators

    def _get_key_nvram_settings(self) -> dict[str, str]:
        """Get key NVRAM settings."""
        settings = {}
        try:
            result = subprocess.run(
                ["nvram", "-xp"],
                capture_output=True,
                text=True,
            )
            if result.stdout:
                try:
                    nvram_dict = plistlib.loads(result.stdout.encode())
                    if isinstance(nvram_dict, dict):
                        # Extract commonly important keys
                        important_keys = [
                            "efi-boot-device",
                            "efi-boot-device-data",
                            "IOKitPersonalities",
                        ]
                        for key in important_keys:
                            if key in nvram_dict:
                                value = nvram_dict[key]
                                # Convert to string representation
                                if isinstance(value, bytes):
                                    text = value.decode("utf-8", errors="replace")
                                    settings[key] = (
                                        text[:50] if text.isprintable() else "<binary data>"
                                    )
                                elif isinstance(value, (dict, list)):
                                    settings[key] = f"<{type(value).__name__}>"
                                else:
                                    settings[key] = str(value)[:50]
                except Exception:
                    pass
        except (OSError, subprocess.SubprocessError):
            pass
        return settings
