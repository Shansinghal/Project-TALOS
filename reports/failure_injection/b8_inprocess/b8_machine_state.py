"""Machine-state header for the B8 controlled reruns (read-only checks)."""
import ctypes
import datetime
import os
import platform
import subprocess
import sys


class _PowerStatus(ctypes.Structure):
    _fields_ = [("ACLineStatus", ctypes.c_byte), ("BatteryFlag", ctypes.c_byte),
                ("BatteryLifePercent", ctypes.c_byte), ("SystemStatusFlag", ctypes.c_byte),
                ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]


def _run(cmd: list) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception as exc:  # recorded, never fatal
        return f"unavailable ({exc})"


def machine_state() -> str:
    status = _PowerStatus()
    on_ac = "unknown"
    if ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
        on_ac = {0: "battery", 1: "AC (plugged in)"}.get(status.ACLineStatus, "unknown")
    tasks = _run(["tasklist", "/fo", "csv", "/nh"]).lower()
    watched = ["com.docker.backend.exe", "docker desktop.exe", "wslrelay.exe", "vmmemwsl",
               "code.exe", "chrome.exe", "msedge.exe", "ollama.exe"]
    running = [name for name in watched if name in tasks]
    cpu_spec = _run([
        "powershell", "-NoProfile", "-Command",
        "Get-CimInstance Win32_Processor | ForEach-Object { \"$($_.Name.Trim()) | "
        "base(MaxClockSpeed) $($_.MaxClockSpeed) MHz | current $($_.CurrentClockSpeed) MHz | "
        "cores $($_.NumberOfCores) / logical $($_.NumberOfLogicalProcessors)\" }",
    ])
    plan = _run(["powercfg", "/getactivescheme"])
    warnings = []
    if "high performance" not in plan.lower() and "ultimate performance" not in plan.lower():
        warnings.append("power plan is not High performance")
    if on_ac != "AC (plugged in)":
        warnings.append("not on AC power")
    if running:
        warnings.append("watched processes running: " + ", ".join(running))
    lines = [
        f"timestamp:      {datetime.datetime.now().isoformat(timespec='seconds')}",
        f"os:             {platform.platform()}",
        f"python:         {sys.version.split()[0]}",
        f"cpu:            {platform.processor()}  ({os.cpu_count()} logical)",
        f"cpu spec:       {cpu_spec}",
        f"note:           Windows reports base clock only; look up the max boost clock for this model",
        f"power plan:     {plan}",
        f"power source:   {on_ac}",
        f"watched procs:  {', '.join(running) if running else 'none of ' + ', '.join(watched)}",
        f"PROTOCOL:       {'OK' if not warnings else 'DEVIATION - ' + '; '.join(warnings)}",
    ]
    return "\n".join("# " + line for line in lines)
