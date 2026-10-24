"""mvt_spyware_scan: wraps Amnesty International's Mobile Verification Toolkit
(MVT) to scan device backups for known mobile spyware indicators (Pegasus,
Predator, and similar mercenary spyware families).

This module is a thin, read-only wrapper around the external `mvt-ios` /
`mvt-android` CLI tools. It does not ship or bundle any spyware indicator
data itself — it defers entirely to MVT's own STIX2 indicator feeds.

Because MVT can only detect *known, published* indicators, a clean scan is
never proof of a clean device. Every "no detections" finding this module
produces carries an explicit caveat to that effect.
"""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from rescue.models import (
    Action,
    ActionKind,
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

_CLEAN_SCAN_CAVEAT = (
    "Absence of findings does NOT guarantee the device is clean. MVT can only "
    "detect indicators that have been published in known spyware IOC feeds; "
    "it cannot detect novel, unpublished, or bespoke spyware."
)


class Module(ModuleBase):
    name = "mvt_spyware_scan"
    category = "security"
    platforms = [Platform.DARWIN, Platform.LINUX, Platform.WIN32]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "instant by default; 1-10m if backup scanning is enabled"

    # A full `mvt check-backup` is a heavy forensic operation: MVT loads and
    # parses the entire device backup in its own process, so its memory use
    # scales with backup size and can reach many gigabytes on a full iPhone
    # backup — enough to freeze the host. Because check() is meant to be a cheap,
    # read-only probe (and the orchestrator runs it unattended, abandoning it on
    # timeout while MVT keeps running in the background), backup scanning is
    # OPT-IN. By default check() only reports that a scan is available.
    scan_backups: bool = False
    # When scanning is enabled, backups larger than this are skipped with a
    # clear finding rather than scanned, as a memory-safety valve.
    max_backup_bytes: int = 2 * 1024**3  # 2 GiB

    emits_codes = [
        "security.mvt_spyware_scan.mvt_requires_wsl",
        "security.mvt_spyware_scan.no_backups_found",
        "security.mvt_spyware_scan.mvt_not_installed",
        "security.mvt_spyware_scan.mvt_scan_available",
        "security.mvt_spyware_scan.mvt_backup_too_large",
        "security.mvt_spyware_scan.mvt_spyware_detected",
        "security.mvt_spyware_scan.mvt_clean_scan",
        "security.mvt_spyware_scan.couldnt_check",
    ]

    def configure(self, config: dict[str, Any]) -> None:
        """Enable/tune backup scanning from a profile's module_config.

        ``scan_backups: true`` opts in to actually running ``mvt check-backup``;
        ``max_backup_bytes`` overrides the size above which a backup is skipped.
        """
        if "scan_backups" in config:
            self.scan_backups = bool(config["scan_backups"])
        if "max_backup_bytes" in config:
            self.max_backup_bytes = int(config["max_backup_bytes"])

    def check(self, profile: SystemProfile) -> CheckResult:
        findings: list[Finding] = []

        if profile.platform == Platform.WIN32:
            findings.append(
                Finding(
                    title="Spyware scan needs a Linux setup on Windows",
                    description=(
                        "Amnesty International's Mobile Verification Toolkit (MVT) "
                        "does not run natively on Windows. Install the Windows "
                        "Subsystem for Linux (WSL), then install MVT inside the WSL "
                        "environment (`pip install mvt`) to scan iOS/Android backups "
                        "for spyware indicators."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.mvt_spyware_scan.mvt_requires_wsl",
                    data={
                        "check": "mvt_requires_wsl",
                        "confidence": "high",
                        "install_command": "wsl --install",
                    },
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        backups = self._discover_backups(profile)
        if not backups:
            findings.append(
                Finding(
                    title="No device backups found",
                    description=(
                        "No iOS/Android device backups were found at the expected "
                        "locations, so no MVT spyware scan could be performed. "
                        f"{_CLEAN_SCAN_CAVEAT}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.mvt_spyware_scan.no_backups_found",
                    data={"check": "no_backups_found", "confidence": "high"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        mvt_bin = shutil.which("mvt-ios") or shutil.which("mvt-android")
        if not mvt_bin:
            findings.append(
                Finding(
                    title=f"Spyware scanner not installed ({len(backups)} backup(s) found)",
                    description=(
                        f"Found {len(backups)} device backup(s) but MVT is not "
                        "installed, so they could not be scanned for spyware "
                        "indicators. Install it with `pip install mvt` (requires "
                        "libimobiledevice on macOS/Linux for iOS backup decryption "
                        "support)."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.mvt_spyware_scan.mvt_not_installed",
                    data={
                        "check": "mvt_not_installed",
                        "confidence": "high",
                        "install_command": "pip install mvt",
                        "backups_found": len(backups),
                    },
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        if not self.scan_backups:
            # Default path: do NOT launch the heavy forensic scan. Report that
            # backups exist and a scan is available to run explicitly.
            findings.append(
                Finding(
                    title=f"{len(backups)} device backup(s) found (scan available)",
                    description=(
                        f"Found {len(backups)} device backup(s) and MVT is "
                        "installed, but the backup spyware scan was NOT run "
                        "automatically. `mvt check-backup` loads and parses the "
                        "entire backup in memory; on a full device backup that "
                        "can consume many gigabytes and destabilize this machine, "
                        "so it is opt-in. To run it, enable backup scanning for "
                        "this module (config `scan_backups: true`) or run it "
                        "yourself:\n"
                        f"  {mvt_bin} check-backup --output <dir> <backup-path>"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.mvt_spyware_scan.mvt_scan_available",
                    data={
                        "check": "mvt_scan_available",
                        "confidence": "high",
                        "backups_found": len(backups),
                        "mvt_bin": mvt_bin,
                    },
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        iocs = self._find_indicator_files()
        if not iocs:
            findings.append(
                self._couldnt_check(
                    "MVT has no spyware indicator files on this computer, so "
                    "there was nothing to compare the backup against and no "
                    "scan was run. Download them with `mvt-ios download-iocs`, "
                    "then scan again."
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        any_detected = False
        scanned_ok = 0
        for backup in backups:
            size = self._estimate_backup_size(backup, self.max_backup_bytes)
            if size is not None and size > self.max_backup_bytes:
                findings.append(
                    Finding(
                        title=(
                            f"A backup file is too big to check automatically: {backup.name}"
                        ),
                        description=(
                            f"We found a backup file named {backup.name}, but it is larger "
                            f"than the {self.max_backup_bytes // 1024**3} GiB safety limit. "
                            "Checking such a large file can use up all your computer's "
                            "memory and freeze it, so we skipped it. This means we could "
                            "not verify if this specific backup is safe, but it is not "
                            "a sign that something is wrong with your current device.\n\n"
                            "What to do: Nothing needs to be done on this computer right "
                            "now. To check it anyway, run this on a computer with more "
                            f"free memory:\n  {mvt_bin} check-backup --output <dir> "
                            "<backup-path>"
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        code="security.mvt_spyware_scan.mvt_backup_too_large",
                        data={
                            "check": "mvt_backup_too_large",
                            "confidence": "high",
                            "backup_path": str(backup),
                            "max_backup_bytes": self.max_backup_bytes,
                        },
                    )
                )
                continue
            detections = self._run_mvt_scan(mvt_bin, backup, iocs)
            if detections is None:
                findings.append(
                    self._couldnt_check(
                        f"MVT did not finish scanning the backup {backup.name} "
                        "(it failed, timed out, or could not read it, for "
                        "example because the backup is encrypted), so that "
                        "backup was not checked."
                    )
                )
                continue
            scanned_ok += 1
            if detections:
                any_detected = True
            for detection in detections:
                module_name = detection.get("module", "unknown")
                indicator = detection.get("indicator", "unknown")
                findings.append(
                    Finding(
                        title=f"Signs of spyware found in backup: {module_name}",
                        description=(
                            f"We found a known sign of spyware ('{indicator}') inside "
                            f"the '{module_name}' part of the backup file {backup}. This "
                            "suggests the phone that was backed up may have been targeted "
                            "by sophisticated spyware, such as Pegasus or Predator.\n\n"
                            "If you think someone close to you set this up to monitor "
                            "you, removing it can alert them. Talk to an advocate first "
                            "(US National Domestic Violence Hotline: 1-800-799-7233, "
                            "or text START to 88788).\n\n"
                            "What to do: Do not restore this backup to any phone. Keep "
                            "the backup file safe as evidence and contact a security "
                            "expert or the hotline above for guidance on next steps."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        code="security.mvt_spyware_scan.mvt_spyware_detected",
                        data={
                            "check": "mvt_spyware_detected",
                            "confidence": "high",
                            "module": module_name,
                            "indicator": indicator,
                            "indicator_type": detection.get("indicator_type"),
                            "backup_path": str(backup),
                        },
                    )
                )

        if not any_detected and scanned_ok:
            findings.append(
                Finding(
                    title="No spyware indicators detected",
                    description=(
                        f"MVT scanned {scanned_ok} backup(s) and found no known "
                        f"spyware indicators. {_CLEAN_SCAN_CAVEAT}"
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="security.mvt_spyware_scan.mvt_clean_scan",
                    data={"check": "mvt_clean_scan", "confidence": "high", "backups_scanned": scanned_ok},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def _couldnt_check(self, reason: str) -> Finding:
        return Finding(
            title="Part of the spyware scan could not be done",
            description=f"{reason} This is not the same as a clean result.",
            severity=Severity.INFO,
            category=self.category,
            code="security.mvt_spyware_scan.couldnt_check",
            data={"check": "couldnt_check", "reason": reason},
        )

    def _find_indicator_files(self) -> list[str]:
        """STIX2 indicator files MVT can compare a backup against."""
        found: list[str] = []
        for raw in os.environ.get("MVT_STIX2", "").split(os.pathsep):
            if raw and os.path.isfile(raw):
                found.append(raw)
        home = Path.home()
        for folder in (
            home / ".local" / "share" / "mvt" / "indicators",
            home / "Library" / "Application Support" / "mvt" / "indicators",
        ):
            try:
                if folder.is_dir():
                    found.extend(str(p) for p in sorted(folder.rglob("*.stix2")))
            except OSError:
                continue
        return found

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """Informational-only remediation guidance.

        MVT detections indicate a potential targeted compromise. There is no
        safe automated remediation — this module never modifies the device.
        It only surfaces guidance for the user (or their security team) to
        act on manually.
        """
        actions: list[Action] = []
        detections = [
            f for f in findings.findings if f.data.get("check") == "mvt_spyware_detected"
        ]

        if detections:
            modules_hit = sorted(
                {f.data.get("module", "unknown") for f in detections}
            )
            actions.append(
                Action(
                    title="Back up essential data, then factory reset the device",
                    description=(
                        "MVT detected spyware indicators in: "
                        f"{', '.join(modules_hit)}. Back up only essential personal "
                        "data (photos, documents) — never restore apps or a full "
                        "device backup from the compromised backup itself, as that "
                        "can reinfect the device. Then perform a full factory "
                        "reset and set the device up as new."
                    ),
                    risk_level=RiskLevel.SAFE,
                    kind=ActionKind.GUIDANCE,
                    success=True,
                )
            )
            actions.append(
                Action(
                    title="Update the device operating system immediately",
                    description=(
                        "After the factory reset, update to the latest iOS/Android "
                        "version before restoring anything. Mercenary spyware "
                        "typically relies on zero-day vulnerabilities patched in "
                        "later OS updates."
                    ),
                    risk_level=RiskLevel.SAFE,
                    kind=ActionKind.GUIDANCE,
                    success=True,
                )
            )
            actions.append(
                Action(
                    title="Enable Lockdown Mode",
                    description=(
                        "If you may be a target of state-sponsored or mercenary "
                        "spyware, enable Lockdown Mode (iOS: Settings > Privacy & "
                        "Security > Lockdown Mode) to significantly reduce the "
                        "device's attack surface."
                    ),
                    risk_level=RiskLevel.SAFE,
                    kind=ActionKind.GUIDANCE,
                    success=True,
                )
            )
            actions.append(
                Action(
                    title="Contact Amnesty International's Security Lab",
                    description=(
                        "Consider contacting Amnesty International's Security Lab "
                        "(https://www.amnesty.org/en/tech/) for forensic support, "
                        "and to help them track spyware campaigns. Preserve the "
                        "original (unmodified) backup as evidence before resetting "
                        "the device."
                    ),
                    risk_level=RiskLevel.SAFE,
                    kind=ActionKind.GUIDANCE,
                    success=True,
                )
            )
        else:
            actions.append(
                Action(
                    title="No spyware indicators detected — routine hygiene only",
                    description=(
                        "No action required. As general hygiene: keep the OS "
                        "updated, and enable Lockdown Mode if you are a high-risk "
                        f"target. {_CLEAN_SCAN_CAVEAT}"
                    ),
                    risk_level=RiskLevel.SAFE,
                    kind=ActionKind.GUIDANCE,
                    success=True,
                )
            )

        return FixResult(module_name=self.name, actions=actions)

    def _discover_backups(self, profile: SystemProfile) -> list[Path]:
        """Return directories that look like device backups."""
        roots: list[Path] = []
        if profile.platform == Platform.DARWIN:
            roots.append(
                Path.home()
                / "Library"
                / "Application Support"
                / "MobileSync"
                / "Backup"
            )
        elif profile.platform == Platform.LINUX:
            roots.append(Path.home() / ".local" / "share" / "libimobiledevice" / "Backup")
            roots.append(Path.home() / "MobileSync" / "Backup")

        backups: list[Path] = []
        for root in roots:
            try:
                if not root.exists() or not root.is_dir():
                    continue
                for entry in root.iterdir():
                    # A real iOS backup holds Manifest.plist/Manifest.db; a
                    # folder with only Info.plist is an empty stub.
                    if entry.is_dir() and (
                        (entry / "Manifest.plist").exists()
                        or (entry / "Manifest.db").exists()
                    ):
                        backups.append(entry)
            except OSError:
                continue
        return backups

    def _estimate_backup_size(self, backup_path: Path, cap: int) -> int | None:
        """Total size of files under ``backup_path`` in bytes, short-circuiting
        as soon as the running total exceeds ``cap`` (so this stays cheap even on
        huge backups). Returns ``None`` if the tree cannot be walked."""
        total = 0
        try:
            for root, _dirs, files in os.walk(backup_path):
                for name in files:
                    try:
                        total += os.path.getsize(os.path.join(root, name))
                    except OSError:
                        continue
                    if total > cap:
                        return total
        except OSError:
            return None
        return total

    def _run_mvt_scan(
        self, mvt_bin: str, backup_path: Path, iocs: list[str] | None = None
    ) -> list[dict] | None:
        """Run `mvt-ios check-backup` (or mvt-android) against a backup and
        return parsed detections. Returns None when the scan did not finish
        (failure, timeout, no output): that is "couldn't check", never clean.

        MVT writes its results as JSON files into ``--output``; we parse those,
        not stdout. So its (very verbose) console output is discarded rather than
        captured — capturing it would buffer megabytes-to-gigabytes of log text
        into this process for no benefit."""
        output_dir = Path(tempfile.mkdtemp(prefix="mvt_scan_"))
        try:
            cmd = [mvt_bin, "check-backup", "--output", str(output_dir)]
            for ioc in iocs or []:
                cmd += ["--iocs", ioc]
            cmd.append(str(backup_path))
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=900,
            )
            if proc.returncode != 0 or not any(output_dir.glob("*.json")):
                return None
            return self._parse_mvt_output(output_dir)
        except (subprocess.SubprocessError, OSError):
            return None
        finally:
            shutil.rmtree(output_dir, ignore_errors=True)

    def _parse_mvt_output(self, output_dir: Path) -> list[dict]:
        """Parse MVT's JSON output files, returning entries where
        detected == True."""
        output_dir = Path(output_dir)
        detections: list[dict] = []
        if not output_dir.exists():
            return detections

        for json_file in sorted(output_dir.glob("*.json")):
            try:
                content = json.loads(json_file.read_text())
            except (json.JSONDecodeError, OSError):
                continue

            entries = content if isinstance(content, list) else [content]
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                if not entry.get("detected"):
                    continue
                matched = entry.get("matched_indicator") or {}
                detections.append(
                    {
                        "module": entry.get("module", json_file.stem),
                        "indicator": entry.get("indicator")
                        or matched.get("value", "unknown"),
                        "indicator_type": matched.get("type"),
                    }
                )
        return detections
