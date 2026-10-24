import os
import re
import time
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
    name = "gpu_health"
    category = "integrity"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 50
    depends_on = []
    estimated_duration = "5s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        # Get GPU info from system_profiler
        gpu_info = self._get_gpu_info()

        # Check if GPU info was retrieved
        if not gpu_info:
            findings.append(
                Finding(
                    title="Graphics card info not available",
                    description=(
                        "Unable to retrieve GPU configuration information from "
                        "system_profiler. GPU checks cannot be completed."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "no_gpu_info"},
                )
            )
            return CheckResult(module_name=self.name, findings=findings)

        # Report GPU model, VRAM, and configuration
        gpu_type = gpu_info.get("type", "Unknown")

        findings.append(
            Finding(
                title="Your graphics card details",
                description=self._describe_gpu(gpu_info),
                severity=Severity.INFO,
                category=self.category,
                data={
                    "check": "gpu_info",
                    "model": gpu_info.get("model"),
                    "vram": gpu_info.get("vram"),
                    "type": gpu_type,
                    "metal_support": gpu_info.get("metal_support"),
                    "driver_status": gpu_info.get("driver_status"),
                },
            )
        )

        # Check Metal support (WARNING if not supported)
        metal_support = gpu_info.get("metal_support", "Unknown")
        if metal_support.lower() == "not supported":
            findings.append(
                Finding(
                    title="Your graphics card is too old for modern macOS",
                    description=(
                        "Your graphics card doesn't support Metal, the system Apple uses "
                        "to draw images on your screen, so some modern apps might not run "
                        "or could look glitchy. "
                        "If you haven't noticed problems, you can likely ignore this.\n\n"
                        "What to do: Nothing right now unless you are experiencing visual "
                        "glitches or app crashes."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "no_metal_support"},
                )
            )

        # Check VRAM (WARNING if very low)
        vram_str = gpu_info.get("vram", "")
        vram_mb = self._parse_vram_to_mb(vram_str)
        if vram_mb is not None and vram_mb < 512:
            findings.append(
                Finding(
                    title=f"Your graphics card has very little memory ({vram_str})",
                    description=(
                        f"Your graphics card only has {vram_str} of video memory, which "
                        "is quite low. The card might struggle with high-resolution displays "
                        "or video editing, potentially causing freezing or blurry images. "
                        "If your screen looks fine, this is likely not a problem.\n\n"
                        "What to do: Nothing right now unless you notice screen freezing "
                        "or visual artifacts."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "low_vram", "vram_mb": vram_mb},
                )
            )

        # Check for GPU-related kernel panics
        gpu_panics = self._check_gpu_kernel_panics()
        if gpu_panics is None:
            findings.append(
                Finding(
                    title="Couldn't check for graphics crashes",
                    description=(
                        "This check could not read the Mac's crash reports, so it "
                        "doesn't know whether the Mac has crashed because of the "
                        "graphics card in the last 7 days. That is not the same as "
                        "no crashes."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="integrity.gpu_health.couldnt_check",
                    data={"check": "couldnt_check"},
                )
            )
        elif gpu_panics:
            findings.append(
                Finding(
                    title="Your computer crashed due to a graphics card issue",
                    description=(
                        f"We found {len(gpu_panics)} recent system crashes (called 'kernel "
                        "panics') linked to your graphics card. This usually points to "
                        "a software driver glitch or a hardware fault, and explains why your "
                        "computer might have shut down unexpectedly.\n\n"
                        "What to do: Restart your computer. If it crashes again, back "
                        "up your files and contact Apple Support."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={
                        "check": "gpu_kernel_panics",
                        "count": len(gpu_panics),
                        "panics": gpu_panics,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []

        for finding in findings.findings:
            check = finding.data.get("check")

            if check == "gpu_info":
                actions.append(
                    Action(
                        title="GPU configuration documented",
                        description=(
                            "GPU configuration has been documented. Monitor the GPU for "
                            "any display issues, freezes, or graphical artifacts. "
                            "If issues occur, consider: (1) Updating GPU drivers through "
                            "macOS updates, (2) Checking System Settings for GPU-related "
                            "options, (3) Resetting NVRAM/PRAM and SMC for GPU reset, "
                            "(4) Consulting GPU compatibility with your macOS version."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_gpu_info":
                actions.append(
                    Action(
                        title="GPU information unavailable",
                        description=(
                            "Unable to retrieve GPU configuration. This may occur on "
                            "systems with GPU issues or in certain virtualized environments. "
                            "Visit System Settings > Displays to manually verify GPU settings. "
                            "Run 'system_profiler SPDisplaysDataType' in Terminal to check GPU status."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "no_metal_support":
                actions.append(
                    Action(
                        title="GPU requires Metal support update",
                        description=(
                            "This GPU does not support Apple Metal. Metal is a low-level "
                            "graphics API required for modern macOS applications. "
                            "Options: (1) Update to a supported macOS version, "
                            "(2) Consider GPU upgrade for full modern software support, "
                            "(3) Use legacy applications that support this GPU. "
                            "Check Apple's Metal compatibility documentation for your GPU model."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "low_vram":
                vram_mb = finding.data.get("vram_mb", 0)
                actions.append(
                    Action(
                        title=f"GPU VRAM is very low ({vram_mb}MB)",
                        description=(
                            f"GPU VRAM is only {vram_mb}MB, which is below recommended 512MB. "
                            "This can cause display glitches and freezes, especially at higher "
                            "resolutions with multiple displays. Recommendations: "
                            "(1) Close graphics-intensive applications, (2) Check for GPU driver updates, "
                            "(3) Reduce display resolution or disable scaling if possible, "
                            "(4) Reset GPU via SMC reset if issues persist, (5) Consider GPU upgrade "
                            "if this is a discrete GPU or hardware limitation."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

            elif check == "gpu_kernel_panics":
                panic_count = finding.data.get("count", 0)
                actions.append(
                    Action(
                        title=f"GPU kernel panics detected ({panic_count})",
                        description=(
                            f"Found {panic_count} GPU-related kernel panic(s) in the last 7 days. "
                            "These can cause crashes and freezes. Troubleshooting steps: "
                            "(1) Update macOS to the latest version for GPU driver updates, "
                            "(2) Reset GPU via SMC reset (shutdown, then power on with specific key combination), "
                            "(3) Reset NVRAM/PRAM (older Macs), (4) Disable GPU acceleration in problematic apps, "
                            "(5) Monitor Console.app for detailed panic logs, (6) Check for hardware issues "
                            "if panics persist. Contact Apple Support if issue continues."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_gpu_info(self) -> dict:
        """Get GPU information from system_profiler SPDisplaysDataType."""
        try:
            result = subprocess.run(
                ["system_profiler", "SPDisplaysDataType"],
                capture_output=True,
                text=True,
                errors="replace",
            )
            if result.returncode != 0:
                return {}

            output = result.stdout
            gpu_info = self._parse_gpu_from_system_profiler(output)
            return gpu_info
        except (OSError, subprocess.SubprocessError):
            return {}

    def _parse_gpu_from_system_profiler(self, output: str) -> dict:
        """Parse GPU information from system_profiler output."""
        gpu_info = {}

        lines = output.split("\n")
        for i, line in enumerate(lines):
            line_stripped = line.strip()

            # Look for GPU model
            if "Chipset Model:" in line:
                gpu_info["model"] = line.split(":", 1)[1].strip()
            elif "Chip:" in line:
                gpu_info["model"] = line.split(":", 1)[1].strip()

            # Look for VRAM
            elif "VRAM (Dynamic, Shared):" in line:
                gpu_info["vram"] = line.split(":", 1)[1].strip()
            elif "VRAM (Shared):" in line:
                gpu_info["vram"] = line.split(":", 1)[1].strip()
            elif line_stripped.startswith("VRAM:"):
                gpu_info["vram"] = line.split(":", 1)[1].strip()

            # Look for GPU type (integrated vs discrete)
            elif "GPU Type:" in line:
                gpu_type = line.split(":", 1)[1].strip()
                gpu_info["type"] = gpu_type
            elif "Integrated" in line and "GPU" in line:
                gpu_info["type"] = "Integrated GPU"
            elif "Discrete" in line and "GPU" in line:
                gpu_info["type"] = "Discrete GPU"

            # Look for the Metal capability field. macOS spells this
            # differently depending on OS version:
            #   "Metal Support: Metal 3"                          (Monterey+)
            #   "Metal Family: Supported, Metal GPUFamily macOS 2" (Mojave/Catalina)
            #   "Metal: Supported" / "Metal: Not Supported"        (older releases)
            elif line_stripped.startswith("Metal Support:"):
                gpu_info["metal_raw"] = line.split(":", 1)[1].strip()
            elif line_stripped.startswith("Metal Family:"):
                gpu_info["metal_raw"] = line.split(":", 1)[1].strip()
            elif line_stripped.startswith("Metal:"):
                gpu_info["metal_raw"] = line.split(":", 1)[1].strip()

        # Metal support and driver status are both derived from the same
        # parsed "Metal ..." field reported by system_profiler. If the field
        # can't be found, report "Unknown" rather than guessing - the field
        # can be genuinely absent on some macOS/hardware combos, and treating
        # a parse miss as "Not Supported" (or "Up to date") would just trade
        # one false claim for another.
        metal_raw = gpu_info.get("metal_raw")
        gpu_info["metal_support"] = self._check_metal_support(metal_raw)
        gpu_info["driver_status"] = self._check_driver_status(metal_raw)

        return gpu_info

    def _check_metal_support(self, metal_raw: str | None) -> str:
        """Determine Metal support from the parsed system_profiler field.

        Only ever reports "Not Supported" when the field explicitly says so.
        Absence of the field is reported as "Unknown" rather than assumed to
        mean either "Supported" or "Not Supported".
        """
        if not metal_raw:
            return "Unknown"

        if "not supported" in metal_raw.lower():
            return "Not Supported"

        return "Supported"

    def _check_driver_status(self, metal_raw: str | None) -> str:
        """Report the raw Metal capability string found by system_profiler.

        macOS does not expose a GPU driver version through system_profiler,
        so this surfaces whatever was actually parsed (e.g. "Metal 3" or
        "Supported, Metal GPUFamily macOS 2") instead of a fabricated
        "Up to date" status. Reports "Unknown" when nothing could be parsed.
        """
        if not metal_raw:
            return "Unknown"

        return metal_raw

    def _parse_vram_to_mb(self, vram_str: str) -> int | None:
        """Parse VRAM string like '512 MB' or '2 GB' to megabytes."""
        if not vram_str:
            return None

        vram_lower = vram_str.lower()

        # Try to extract numeric value
        match = re.search(r"([\d.]+)\s*(mb|gb|kb)", vram_lower)
        if not match:
            return None

        value = float(match.group(1))
        unit = match.group(2)

        if unit == "kb":
            return int(value / 1024)
        elif unit == "mb":
            return int(value)
        elif unit == "gb":
            return int(value * 1024)

        return None

    PANIC_DIRS = ["/Library/Logs/DiagnosticReports"]
    _GPU_WORDS = ("gpu", "agx", "amdradeon", "intelgraphics", "iogpu", "ioaccelerator", "gfx")

    def _describe_gpu(self, gpu_info: dict) -> str:
        parts = []
        if gpu_info.get("model"):
            parts.append(f"GPU Model: {gpu_info['model']}.")
        if gpu_info.get("vram"):
            parts.append(f"VRAM: {gpu_info['vram']}.")
        if gpu_info.get("type"):
            parts.append(f"Type: {gpu_info['type']}.")
        if gpu_info.get("metal_support") not in (None, "Unknown"):
            parts.append(f"Metal Support: {gpu_info['metal_support']}.")
        if gpu_info.get("driver_status") not in (None, "Unknown"):
            parts.append(f"Driver Status: {gpu_info['driver_status']}.")
        return " ".join(parts) or "Your Mac's graphics card details could not be read."

    def _check_gpu_kernel_panics(self) -> "list[str] | None":
        """Kernel panic reports from the last 7 days whose panic message names
        the graphics hardware. None if the reports could not be read.

        Uses the panic report files (not `log show`, which takes minutes and
        matched any log line containing "error").
        """
        cutoff = time.time() - 7 * 86400
        found: list[str] = []
        readable_dirs = 0
        for d in self.PANIC_DIRS:
            try:
                names = os.listdir(d)
            except OSError:
                continue
            readable_dirs += 1
            for name in names:
                if name.startswith("."):
                    continue
                if not (name.endswith(".panic") or (name.startswith("Kernel") and name.endswith(".ips"))):
                    continue
                path = os.path.join(d, name)
                try:
                    if os.path.getmtime(path) < cutoff:
                        continue
                    with open(path, "r", errors="replace") as fh:
                        text = fh.read(262144)
                except OSError:
                    continue
                msg = self._panic_message(text)
                if any(w in msg.lower() for w in self._GPU_WORDS):
                    found.append(f"{name}: {msg[:200]}")
        if readable_dirs == 0:
            return None
        return found

    @staticmethod
    def _panic_message(text: str) -> str:
        """The panic reason: the "panicString" of an .ips report or the
        "panic(cpu N ...)" line of an older .panic file."""
        m = re.search(r'"panicString"\s*:\s*"((?:[^"\\]|\\.){0,3000})', text)
        if m:
            return m.group(1).replace("\\n", " ")
        m = re.search(r"^panic\(.*$", text, flags=re.M)
        return m.group(0) if m else ""
