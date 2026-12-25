"""Office-VM scheduler generators & non-admin installers (systemd --user, Windows Task Scheduler, cron)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from ratewatch.config import Settings, get_project_root


def _project_root() -> Path:
    return get_project_root()


def _python_executable() -> Path:
    return Path(sys.executable).resolve()


def generate_systemd_user_units(settings: Settings) -> tuple[str, str]:
    """Generate rootless systemd --user service + Persistent=true daily timer (Best for Linux office VMs)."""
    root = _project_root()
    py = _python_executable()
    hour = f"{settings.daily_run_hour:02d}"
    minute = f"{settings.daily_run_minute:02d}"

    service = f"""[Unit]
Description=RateWatch AI — Daily Due Assessment Rate Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
WorkingDirectory={root}
EnvironmentFile=-{root}/.env
ExecStart={py} -m ratewatch run-due
# Hardening (works under unprivileged user systemd)
NoNewPrivileges=true
PrivateTmp=true
UMask=0077
TimeoutStartSec=900
"""

    timer = f"""[Unit]
Description=Run RateWatch AI daily due-site check (catches up missed runs after VM reboot)

[Timer]
OnCalendar=*-*-* {hour}:{minute}:00
RandomizedDelaySec=300
Persistent=true
Unit=ratewatch.service

[Install]
WantedBy=timers.target
"""
    return service, timer


def generate_crontab_line(settings: Settings) -> str:
    """Generate a safe user crontab entry (Classic Linux fallback)."""
    root = _project_root()
    py = _python_executable()
    log_file = (settings.logs_dir / "cron.log").resolve()
    return (
        f"{settings.daily_run_minute} {settings.daily_run_hour} * * * "
        f"cd \"{root}\" && \"{py}\" -m ratewatch run-due >> \"{log_file}\" 2>&1"
    )


def generate_windows_task_script(settings: Settings) -> str:
    """Generate a portable, non-admin PowerShell script to register a daily Windows Scheduled Task."""
    time_str = f"{settings.daily_run_hour:02d}:{settings.daily_run_minute:02d}"
    return f"""# Register RateWatch AI Daily Monitor in Windows Task Scheduler (Current User — No Admin Required)
# Dynamically resolves its own project directory at runtime (zero hardcoded paths).
$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$PythonExe = Join-Path $ProjectRoot ".venv\\Scripts\\python.exe"
if (-not (Test-Path $PythonExe)) {{
    $PythonExe = (Get-Command python -ErrorAction Stop).Source
}}

$TaskName = "RateWatchAI_DailyCheck"
$Action = New-ScheduledTaskAction `
    -Execute $PythonExe `
    -Argument "-m ratewatch run-due" `
    -WorkingDirectory $ProjectRoot

$TriggerDaily = New-ScheduledTaskTrigger -Daily -At "{time_str}"
$TriggerLogon = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME

$Settings = New-ScheduledTaskSettingsSet `
    -StartWhenAvailable `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Hours 1) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger @($TriggerDaily, $TriggerLogon) `
    -Settings $Settings `
    -Description "RateWatch AI automated regulatory assessment rate monitor (dormant outside watch windows)" `
    -Force

Write-Host "Registered Windows Scheduled Task '$TaskName' for '$ProjectRoot' (runs daily at {time_str} and catches up missed runs)."
"""


def install_scheduler(settings: Settings, mode: str, *, apply: bool = False) -> str:
    """Generate scheduler files/scripts into data/scheduler/ and optionally apply them."""
    out_dir = settings.data_dir / "scheduler"
    out_dir.mkdir(parents=True, exist_ok=True)

    if mode == "systemd-user":
        service_txt, timer_txt = generate_systemd_user_units(settings)
        svc_path = out_dir / "ratewatch.service"
        tmr_path = out_dir / "ratewatch.timer"
        svc_path.write_text(service_txt, encoding="utf-8")
        tmr_path.write_text(timer_txt, encoding="utf-8")
        if apply:
            if os.name != "posix":
                raise RuntimeError("systemd-user installation requires Linux.")
            user_unit_dir = Path.home() / ".config" / "systemd" / "user"
            user_unit_dir.mkdir(parents=True, exist_ok=True)
            (user_unit_dir / "ratewatch.service").write_text(service_txt, encoding="utf-8")
            (user_unit_dir / "ratewatch.timer").write_text(timer_txt, encoding="utf-8")
            subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
            subprocess.run(["systemctl", "--user", "enable", "--now", "ratewatch.timer"], check=True)
            return f"Installed and enabled systemd --user timer in {user_unit_dir}."
        return (
            f"Generated {svc_path} and {tmr_path}.\n"
            "To install on a Linux office VM (no root required):\n"
            "  mkdir -p ~/.config/systemd/user\n"
            f"  cp \"{svc_path}\" \"{tmr_path}\" ~/.config/systemd/user/\n"
            "  systemctl --user daemon-reload && systemctl --user enable --now ratewatch.timer\n"
            "  # Optional (if IT allows user linger so timers run even when logged out):\n"
            "  loginctl enable-linger $USER"
        )

    if mode == "windows-task":
        ps_txt = generate_windows_task_script(settings)
        ps_path = out_dir / "register_windows_task.ps1"
        ps_path.write_text(ps_txt, encoding="utf-8")
        if apply:
            if sys.platform != "win32":
                raise RuntimeError("windows-task installation requires Windows.")
            res = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(f"Task registration failed: {res.stderr or res.stdout}")
            return res.stdout.strip()
        return (
            f"Generated {ps_path}.\n"
            "To register on a Windows office VM (no admin required):\n"
            f"  powershell -ExecutionPolicy Bypass -File \"{ps_path}\""
        )

    if mode == "cron":
        cron_line = generate_crontab_line(settings)
        cron_path = out_dir / "crontab.txt"
        cron_path.write_text(cron_line + "\n", encoding="utf-8")
        return (
            f"Generated {cron_path}.\n"
            "Add this line via `crontab -e`:\n"
            f"  {cron_line}"
        )

    raise ValueError(f"Unknown scheduler mode: {mode!r}. Use systemd-user, windows-task, or cron.")
