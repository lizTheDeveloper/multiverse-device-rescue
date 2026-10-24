import os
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

# Temperature thresholds (in Celsius)
TEMP_CRITICAL_THRESHOLD = 95.0
TEMP_WARNING_THRESHOLD = 80.0


class Module(ModuleBase):
    name = "thermal_throttle_check"
    category = "performance"
    platforms = [Platform.DARWIN]
    risk_level = RiskLevel.SAFE
    priority = 60
    depends_on = []
    estimated_duration = "3s"

    emits_codes = ["performance.thermal_throttle_check.couldnt_check"]

    def check(self, profile: SystemProfile) -> CheckResult:
        findings = []
        apple_silicon = str(getattr(profile, "architecture", "")).lower() in ("arm64", "aarch64")

        temp_data = self._get_cpu_temperature()
        temp_findings = self._check_temperature(temp_data) if temp_data else []
        findings.extend(temp_findings)

        freq_data = self._get_cpu_frequency()
        freq_findings = self._check_cpu_frequency(freq_data) if freq_data else []
        findings.extend(freq_findings)

        throttle_data = self._get_thermal_throttle_state()
        throttle_findings = self._check_throttle_state(throttle_data) if throttle_data else []
        findings.extend(throttle_findings)

        fan_data = self._get_fan_speeds()
        fan_findings = self._check_fan_speeds(fan_data) if fan_data else []
        findings.extend(fan_findings)

        if not (temp_findings or freq_findings or throttle_findings or fan_findings):
            return CheckResult(
                module_name=self.name,
                findings=[],
                supported=False,
                unsupported_reason=(
                    "This Mac does not report temperature, fan speed or throttling "
                    "to a normal (non-administrator) checkup, so nothing was checked."
                ),
            )

        not_checked = []
        if not temp_findings:
            not_checked.append("the processor temperature")
        if not fan_findings:
            not_checked.append("fan speed")
        if throttle_data and not throttle_findings:
            not_checked.append("whether macOS is limiting the processor (its answer was not understood)")
        if not_checked:
            why = (
                "Apple silicon Macs only share these with programs run as an "
                "administrator, and this checkup does not ask for your password."
                if apple_silicon
                else "this Mac did not report them to a normal checkup."
            )
            findings.append(
                Finding(
                    title="Couldn't check temperature or fan speed",
                    description=(
                        "Not checked: " + " and ".join(not_checked) + ". " + why
                        + " What was checked is shown above; that is not the same "
                        "as the Mac being cool."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    code="performance.thermal_throttle_check.couldnt_check",
                    data={"check": "couldnt_check", "not_checked": not_checked},
                )
            )

        return CheckResult(module_name=self.name, findings=findings)

    def fix(self, findings: CheckResult, mode: Mode) -> FixResult:
        """
        Provide informational actions about thermal issues.
        This is a diagnostic tool - it reports thermal problems and suggests actions,
        but does NOT modify the system.
        """
        actions = []

        for finding in findings.findings:
            if finding.severity == Severity.CRITICAL:
                actions.append(
                    Action(
                        title=f"Critical thermal condition detected: {finding.title}",
                        description=(
                            f"{finding.description}\n\n"
                            "CRITICAL: Your Mac is at risk of thermal damage. Immediate action required:\n"
                            "1. Stop all intensive tasks immediately\n"
                            "2. Shut down and let the Mac cool for 30+ minutes\n"
                            "3. Check for dust in fan vents - gently clean with compressed air\n"
                            "4. Ensure the Mac is on a hard, flat surface for proper ventilation\n"
                            "5. If it keeps happening, have Apple or an authorized service provider look at it\n"
                            "6. Consider an external cooling pad (USB-powered fan mat)\n"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.severity == Severity.WARNING:
                actions.append(
                    Action(
                        title=f"Thermal warning: {finding.title}",
                        description=(
                            f"{finding.description}\n\n"
                            "WARNING: Your Mac is thermal throttling. To improve performance:\n"
                            "1. Use compressed air to clean fan vents (shut down first)\n"
                            "2. Ensure proper ventilation - use on a hard surface, not blankets or pillows\n"
                            "3. Close unnecessary applications consuming CPU\n"
                            "4. Reduce screen brightness slightly (saves power and heat)\n"
                            "5. Consider a cooling pad for extended heavy workloads\n"
                            "6. If it keeps happening, have Apple or an authorized service provider look at it\n"
                        ),
                        risk_level=RiskLevel.SAFE,
                        success=True,
                    )
                )
            elif finding.severity == Severity.INFO:
                # Only add INFO actions if they're significant thermal reports
                if finding.data.get("check") in ("fan_speed", "thermal_throttle_state"):
                    actions.append(
                        Action(
                            title=f"Thermal status: {finding.title}",
                            description=finding.description,
                            risk_level=RiskLevel.SAFE,
                            success=True,
                        )
                    )

        return FixResult(module_name=self.name, actions=actions)

    def _get_cpu_temperature(self) -> dict | None:
        """Read CPU temperature without asking for a password.

        powermetrics only works as root, so it is used only when this process
        already is root. Otherwise ioreg is tried (Intel Macs; Apple silicon
        has no AppleSMC entry, so nothing comes back).
        """
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            try:
                result = subprocess.run(
                    ["powermetrics", "--samplers", "smc", "-n", "1", "-i", "100"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    stdin=subprocess.DEVNULL,
                )
                if result.returncode == 0 and result.stdout.strip():
                    return {"source": "powermetrics", "output": result.stdout}
            except Exception:
                pass

        try:
            result = subprocess.run(
                ["ioreg", "-r", "-n", "AppleSMC"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0 and result.stdout.strip():
                return {"source": "ioreg", "output": result.stdout}
        except Exception:
            pass

        return None

    def _get_cpu_frequency(self) -> dict | None:
        """Get current and max CPU frequency."""
        try:
            current_result = subprocess.run(
                ["sysctl", "hw.cpufrequency"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
            max_result = subprocess.run(
                ["sysctl", "hw.cpufrequency_max"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
            if (
                current_result.returncode == 0
                and max_result.returncode == 0
                and re.search(r":\s*\d+", current_result.stdout or "")
                and re.search(r":\s*\d+", max_result.stdout or "")
            ):
                return {
                    "current": current_result.stdout.strip(),
                    "max": max_result.stdout.strip(),
                }
        except Exception:
            pass

        return None

    def _get_thermal_throttle_state(self) -> dict | None:
        """Read the recorded thermal limits with `pmset -g therm` (a one-shot snapshot).

        (`pmset -g thermlog` streams forever and never returns, so it must not be used.)
        """
        try:
            result = subprocess.run(
                ["pmset", "-g", "therm"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0 and result.stdout.strip():
                return {"output": result.stdout}
        except Exception:
            pass

        return None

    def _get_fan_speeds(self) -> dict | None:
        """Get fan speed info from ioreg."""
        try:
            result = subprocess.run(
                ["ioreg", "-r", "-n", "AppleSMCFan"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
            if result.returncode == 0 and result.stdout.strip():
                return {"output": result.stdout}
        except Exception:
            pass

        return None

    def _check_temperature(self, temp_data: dict) -> list[Finding]:
        """Check CPU temperature and create findings."""
        findings = []

        if temp_data["source"] == "powermetrics":
            temp = self._parse_powermetrics_temp(temp_data["output"])
        else:
            temp = self._parse_ioreg_temp(temp_data["output"])

        if temp is not None:
            if temp > TEMP_CRITICAL_THRESHOLD:
                findings.append(
                    Finding(
                        title=f"Your Mac's processor is dangerously hot ({temp:.1f}°C)",
                        description=(
                            f"Your Mac's main processor is running at {temp:.1f}°C, which "
                            f"is above the safe limit of {TEMP_CRITICAL_THRESHOLD}°C.\n\n"
                            "When it gets this hot, your Mac will automatically slow "
                            "down to protect itself. If it gets too hot, it may shut "
                            "off.\n\n"
                            "What to do: Stop using the Mac for a few minutes to let "
                            "it cool down. Ensure it is on a hard, flat surface with "
                            "good airflow. If this happens often, the internal fans may "
                            "need cleaning."
                        ),
                        severity=Severity.CRITICAL,
                        category=self.category,
                        data={
                            "check": "cpu_temperature",
                            "value": temp,
                            "threshold": TEMP_CRITICAL_THRESHOLD,
                        },
                    )
                )
            elif temp > TEMP_WARNING_THRESHOLD:
                findings.append(
                    Finding(
                        title=f"Your Mac's processor is running warm ({temp:.1f}°C)",
                        description=(
                            f"Your Mac's processor is at {temp:.1f}°C, which is higher "
                            f"than usual (above {TEMP_WARNING_THRESHOLD}°C). It is not "
                            "in immediate danger, but it is working hard to stay cool.\n\n"
                            "You might notice your Mac feels warm or the fans are louder.\n\n"
                            "What to do: Check that your Mac is not sitting on soft surfaces "
                            "like a blanket or pillow, which block airflow. If it stays "
                            "warm, try closing heavy apps or letting it rest."
                        ),
                        severity=Severity.WARNING,
                        category=self.category,
                        data={
                            "check": "cpu_temperature",
                            "value": temp,
                            "threshold": TEMP_WARNING_THRESHOLD,
                        },
                    )
                )
            else:
                findings.append(
                    Finding(
                        title="CPU temperature normal",
                        description=f"CPU die temperature is {temp:.1f}°C (normal)",
                        severity=Severity.INFO,
                        category=self.category,
                        data={
                            "check": "cpu_temperature",
                            "value": temp,
                        },
                    )
                )

        return findings

    def _check_cpu_frequency(self, freq_data: dict) -> list[Finding]:
        """Check if CPU is running at reduced frequency due to throttling."""
        findings = []

        try:
            # Parse current frequency: "hw.cpufrequency: 2000000000"
            current_match = re.search(r":\s*(\d+)", freq_data["current"])
            max_match = re.search(r":\s*(\d+)", freq_data["max"])

            if current_match and max_match:
                current_hz = int(current_match.group(1))
                max_hz = int(max_match.group(1))

                current_ghz = current_hz / 1e9
                max_ghz = max_hz / 1e9

                # Calculate percentage of max
                freq_percent = (current_hz / max_hz) * 100 if max_hz > 0 else 100

                if freq_percent < 80:
                    findings.append(
                        Finding(
                            title=(
                                f"Your Mac is running slower than it should ({freq_percent:.0f}% "
                                "of max speed)"
                            ),
                            description=(
                                f"Your Mac's processor is running at {current_ghz:.2f} "
                                f"GHz, which is only {freq_percent:.0f}% of its maximum "
                                f"speed ({max_ghz:.2f} GHz). This is likely because the "
                                "Mac is slowing itself down to manage heat.\n\n"
                                "What to do: Ensure your Mac is in a cool room with good "
                                "airflow. If it stays slow, try restarting it or closing "
                                "background apps to reduce the workload."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            data={
                                "check": "cpu_frequency",
                                "current_ghz": current_ghz,
                                "max_ghz": max_ghz,
                                "percent_of_max": freq_percent,
                            },
                        )
                    )
        except (ValueError, AttributeError):
            pass

        return findings

    def _check_throttle_state(self, throttle_data: dict) -> list[Finding]:
        """Check if thermal throttling is active from pmset output."""
        findings = []

        output = throttle_data["output"]

        # `pmset -g therm` prints CPU_Speed_Limit / CPU_Scheduler_Limit (percent)
        # when macOS is limiting the processor, and "Note: No ... has been recorded"
        # lines when it is not.
        limits = [
            int(m)
            for m in re.findall(r"CPU_(?:Speed|Scheduler)_Limit\s*=\s*(\d+)", output)
        ]
        lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
        none_thermal = any("No thermal warning level has been recorded" in ln for ln in lines)
        none_perf = any("No performance warning level has been recorded" in ln for ln in lines)
        # Any other line that is not a "Note:" and is not a limit/CPU-count line is a
        # recorded level (or something we don't understand).
        other = [
            ln for ln in lines
            if not ln.startswith("Note:")
            and not re.match(r"CPU_(?:Speed_Limit|Scheduler_Limit|Available_CPUs)\b", ln)
        ]
        recorded_warning = bool(other)
        if recorded_warning or any(v < 100 for v in limits):
            limits_low = any(v < 100 for v in limits)
        elif none_thermal and none_perf:
            limits_low = False
        else:
            return findings  # cannot tell: caller reports it as not checked

        # Look for indicators of active throttling
        if limits_low or recorded_warning:
            findings.append(
                Finding(
                    title="Your Mac is slowing itself down to stay cool",
                    description=(
                        "macOS has recorded a thermal or performance warning, meaning "
                        "it is (or recently was) running the processor slower than "
                        "usual to keep it from getting too hot.\n\n"
                        "This usually happens when the computer is working hard or if "
                        "dust has built up inside, blocking airflow. You might notice "
                        "apps taking longer to open.\n\n"
                        "What to do: Move your Mac to a cooler, well-ventilated spot (avoid "
                        "beds or sofas). If it stays loud or hot, consider having the "
                        "dust cleaned out by a professional."
                    ),
                    severity=Severity.WARNING,
                    category=self.category,
                    data={"check": "thermal_throttle_state"},
                )
            )
        else:
            findings.append(
                Finding(
                    title="No thermal throttling recorded",
                    description=(
                        "macOS reports no thermal or performance warning level, so it "
                        "is not holding the processor back to cool down right now."
                    ),
                    severity=Severity.INFO,
                    category=self.category,
                    data={"check": "thermal_throttle_state"},
                )
            )

        return findings

    def _check_fan_speeds(self, fan_data: dict) -> list[Finding]:
        """Check fan speeds for signs of thermal stress."""
        findings = []

        output = fan_data["output"]

        # Parse for fan data - ioreg output contains fan RPM info
        # Look for max RPM patterns in ioreg output
        max_rpm_matches = re.findall(r"\"ActualSpeed\"\s*=\s*(\d+)", output)
        nominal_rpm_matches = re.findall(r"\"NominalSpeed\"\s*=\s*(\d+)", output)

        if max_rpm_matches and nominal_rpm_matches:
            try:
                max_actual = max(int(m) for m in max_rpm_matches)
                max_nominal = max(int(m) for m in nominal_rpm_matches)

                # If fans running at >95% of nominal speed, system is under thermal stress
                if max_nominal > 0 and max_actual > (max_nominal * 0.95):
                    findings.append(
                        Finding(
                            title=(
                                f"Your Mac's fans are spinning very fast ({max_actual} RPM)"
                            ),
                            description=(
                                f"Your Mac's fans are running at {max_actual} RPM, which "
                                f"is very close to their maximum speed of {max_nominal} "
                                "RPM. This means the computer is working hard to cool "
                                "itself down.\n\n"
                                "This often happens when the computer is under heavy load "
                                "or if dust is blocking the vents.\n\n"
                                "What to do: Make sure your Mac is on a hard, flat surface "
                                "with space around it for air to flow. If the fans are "
                                "always loud, the inside may need a professional cleaning."
                            ),
                            severity=Severity.WARNING,
                            category=self.category,
                            data={
                                "check": "fan_speed",
                                "max_actual_rpm": max_actual,
                                "max_nominal_rpm": max_nominal,
                                "percent_of_nominal": (max_actual / max_nominal) * 100,
                            },
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            title="Fan speeds normal",
                            description=f"Maximum fan speed: {max_actual} RPM (nominal: {max_nominal} RPM)",
                            severity=Severity.INFO,
                            category=self.category,
                            data={
                                "check": "fan_speed",
                                "max_actual_rpm": max_actual,
                                "max_nominal_rpm": max_nominal,
                            },
                        )
                    )
            except (ValueError, StopIteration):
                pass

        return findings

    def _parse_powermetrics_temp(self, output: str) -> float | None:
        """Extract CPU die temperature from powermetrics output."""
        # Look for "CPU die temperature" line
        match = re.search(r"CPU die temperature\s*:\s*([\d.]+)\s*°C", output)
        if match:
            return float(match.group(1))
        return None

    def _parse_ioreg_temp(self, output: str) -> float | None:
        """Extract temperature sensor data from ioreg output."""
        # Look for temperature sensor values in ioreg
        # ioreg format often has "CurrentReading" for temperatures
        matches = re.findall(r"\"CurrentReading\"\s*=\s*(\d+)", output)
        if matches:
            # Values are typically in millidegrees, convert to Celsius
            # Heuristic: if value > 200, it's likely millidegrees
            temp_raw = int(matches[0])
            if temp_raw > 200:
                return temp_raw / 1000.0
            else:
                return float(temp_raw)
        return None
