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
    name = "screen_resolution_scaling"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 65
    depends_on = []
    estimated_duration = "2s"

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []

        display_info, gpu_info = self._get_display_and_gpu_info()

        if not display_info:
            return CheckResult(
                module_name=self.name,
                findings=findings,
                supported=False,
                unsupported_reason=(
                    "The Mac's display settings could not be read (no screen "
                    "was reported), so nothing was checked."
                ),
            )

        has_integrated_gpu = self._has_integrated_gpu(gpu_info)
        gpu_type = gpu_info.get("gpu_type")

        for display in display_info:
            resolution = display.get("resolution")
            native_resolution = display.get("native_resolution")
            is_scaled = display.get("is_scaled", False)
            scaling_mode = display.get("scaling_mode")

            # Scaled (non-default) resolution on an older Intel integrated GPU.
            # Apple Silicon Macs share one pool of memory, so this doesn't apply.
            if is_scaled and has_integrated_gpu:
                findings.append(
                    Finding(
                        title=f"Your display is set to a scaled resolution ({resolution})",
                        description=(
                            f"Your screen is set to look like {resolution}, which is "
                            "not the default setting for its "
                            f"{native_resolution} panel, and your Mac has integrated "
                            f"graphics ({gpu_type}). Scaled settings make the graphics "
                            "chip draw extra pixels, which can slow down an older Mac.\n\n"
                            "What to do: Only if your Mac feels slow, go to System "
                            "Settings > Displays, select the screen, and choose the "
                            "'Default' setting."
                        ),
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "scaled_with_integrated_gpu",
                            "resolution": resolution,
                            "native_resolution": native_resolution,
                            "gpu_type": gpu_type,
                        },
                    )
                )

            parts = []
            if resolution:
                parts.append(f"Looks like: {resolution}")
            if native_resolution:
                parts.append(f"Panel resolution: {native_resolution}")
            if scaling_mode:
                parts.append(f"Scaling: {scaling_mode}")
            if gpu_type:
                parts.append(f"GPU: {gpu_type}")
            findings.append(
                Finding(
                    title="Display configuration",
                    description=", ".join(parts) + "." if parts else "No details were reported for this display.",
                    severity=Severity.INFO,
                    category=self.category,
                    data={
                        "check": "display_info",
                        "resolution": resolution,
                        "native_resolution": native_resolution,
                        "scaling_mode": scaling_mode,
                        "gpu_type": gpu_type,
                    },
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        actions = []
        for finding in findings.findings:
            check = finding.data.get("check")
            if check == "scaled_with_integrated_gpu":
                gpu_type = finding.data.get("gpu_type") or "integrated graphics"
                native_res = finding.data.get("native_resolution") or "the panel's default"
                actions.append(
                    Action(
                        title="Switch to native display resolution",
                        description=(
                            "To improve performance on integrated graphics, "
                            "switch to your display's native resolution:\n"
                            f"1. Go to System Settings > Displays\n"
                            f"2. Look for the Resolution or Scaling option\n"
                            f"3. Select 'Default for display' or native resolution ({native_res})\n"
                            "4. If using an external display, also check the display's native specs\n"
                            "5. Restart your applications if needed for best results.\n\n"
                            "Note: This will increase text/UI size slightly, but provides "
                            "significant performance benefits on older Macs with "
                            f"{gpu_type}."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif check == "display_info":
                # Informational only - provide configuration details
                actions.append(
                    Action(
                        title="Review display configuration",
                        description=(
                            "Your display is configured as follows:\n"
                            f"  Looks like: {finding.data.get('resolution') or 'not reported'}\n"
                            f"  Panel resolution: {finding.data.get('native_resolution') or 'not reported'}\n"
                            f"  Scaling: {finding.data.get('scaling_mode') or 'not reported'}\n\n"
                            "If your Mac has integrated graphics and you're experiencing "
                            "performance issues, consider switching to the native resolution "
                            "for your display. This is especially important on older Macs."
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )

        return FixResult(module_name=self.name, actions=actions)

    def _get_display_and_gpu_info(self) -> tuple[list[dict], dict]:
        """Get display resolution, scaling, and GPU information using system_profiler."""
        displays = []
        gpu_info = {}

        try:
            result = subprocess.run(
                ["system_profiler", "SPDisplaysDataType"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode == 0:
                self._parse_display_and_gpu_output(result.stdout, displays, gpu_info)
        except Exception as e:
            pass

        return displays, gpu_info

    def _parse_display_and_gpu_output(self, output: str, displays: list, gpu_info: dict) -> None:
        """Parse system_profiler SPDisplaysDataType output.

        Real format (macOS 26):
            Displays:
              Color LCD:
                Resolution: 3024 x 1964 Retina
              LG ULTRAGEAR:
                Resolution: 2560 x 1440 (QHD/WQHD - Wide Quad High Definition)
                UI Looks like: 2560 x 1440 @ 120.00Hz
        "Resolution" is the panel's pixel size. "UI Looks like" (when present) is
        the scaled size. A Retina panel's default is half the pixel size.
        """
        current = None
        in_display_section = False

        def finish():
            if current and current.get("native_resolution"):
                displays.append(current)

        for line in output.split("\n"):
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())

            # GPU type from the chipset line (indent 4-6, above the Displays list)
            if not in_display_section and stripped.startswith(("Chipset Model:", "Chip:")):
                if re.search(r"\bApple M\d", stripped):
                    gpu_info["gpu_type"] = "Apple Silicon"
                    gpu_info["is_integrated"] = True
                    gpu_info["is_apple_silicon"] = True
                elif "Intel" in stripped:
                    gpu_info["gpu_type"] = "Intel integrated graphics"
                    gpu_info["is_integrated"] = True
                elif "AMD" in stripped or "Radeon" in stripped:
                    gpu_info["gpu_type"] = "AMD Radeon"
                    gpu_info["is_integrated"] = False
                elif "NVIDIA" in stripped:
                    gpu_info["gpu_type"] = "NVIDIA"
                    gpu_info["is_integrated"] = False
                continue

            if stripped == "Displays:":
                in_display_section = True
                display_indent = None
                continue
            if not in_display_section or not stripped:
                continue

            # A display header is the first indent level under "Displays:"
            if display_indent is None:
                display_indent = indent
            if indent == display_indent and stripped.endswith(":"):
                finish()
                current = {
                    "resolution": None,
                    "native_resolution": None,
                    "is_scaled": False,
                    "scaling_mode": None,
                    "_retina": False,
                }
                continue
            if current is None:
                continue

            if stripped.startswith("Resolution:"):
                m = re.search(r"(\d+)\s*x\s*(\d+)", stripped)
                if m:
                    current["native_resolution"] = f"{m.group(1)}x{m.group(2)}"
                    current["_native"] = (int(m.group(1)), int(m.group(2)))
                    current["_retina"] = "Retina" in stripped
            elif stripped.startswith("UI Looks like:"):
                m = re.search(r"(\d+)\s*x\s*(\d+)", stripped)
                nat = current.get("_native")
                if m and nat:
                    w, h = int(m.group(1)), int(m.group(2))
                    current["resolution"] = f"{w}x{h}"
                    default = (nat[0] // 2, nat[1] // 2) if current["_retina"] else nat
                    scaled = abs(w - default[0]) > 2 or abs(h - default[1]) > 2
                    current["is_scaled"] = scaled
                    current["scaling_mode"] = "Scaled (not the default)" if scaled else "Default"
        finish()
        for d in displays:
            d.pop("_native", None)
            d.pop("_retina", None)

    def _has_integrated_gpu(self, gpu_info: dict) -> bool:
        """Check if the system has integrated graphics."""
        return gpu_info.get("is_integrated", False) and not gpu_info.get("is_apple_silicon", False)
