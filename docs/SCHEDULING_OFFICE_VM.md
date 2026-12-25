# Automatic Scheduling on an Office-Managed VM (Research & Recommendation)

Running automated background jobs on a corporate / office-managed VM has very different constraints than running on a personal server:
- You often **do not have root / sudo / local administrator rights**.
- Corporate IT pushes **OS patches and overnight reboots** that can interrupt scheduled times.
- Outbound HTTPS traffic may require **corporate proxy variables** (`HTTPS_PROXY`, `SSL_CERT_FILE`).
- `crontab` is sometimes blocked by `/etc/cron.allow`, doesn't exist on Windows VMs, and **silently skips missed jobs** if the VM was rebooting at the scheduled minute.

## Why RateWatch AI Uses a Two-Layer Design

Instead of creating separate OS cron jobs per website, RateWatch AI keeps **all per-website schedules inside SQLite**:
- A single lightweight command (`python -m ratewatch run-due`) checks the SQLite database once per day.
- Websites in `DORMANT` state (outside their expected posting window) are skipped in milliseconds with **0 HTTP calls and 0 Gemini API calls**.
- Websites in `WATCHING` state run **daily** (using a zero-token SHA-256 content+link hash check first, waking up Gemini only when content or links actually change).
- The instant a rate update is confirmed, the site transitions back to **`DORMANT` until the next cycle** and stops daily checking immediately.
- An OS file lock (`data/run.lock`) ensures overlapping runs can never collide.

## Comparison of Schedulers for Office-Managed VMs

| Option | Works Without Admin/Root? | Survives VM Reboot & Catches Missed Runs? | OS Support | Verdict |
|---|---|---|---|---|
| **`systemd --user` Timer** (`Persistent=true`) | Yes (rootless user session; `loginctl enable-linger` optional) | **Yes** (`Persistent=true` catches up automatically) | Linux (Ubuntu, RHEL, Debian, Rocky, Alma) | **Best choice on Linux office VMs** |
| **Windows Task Scheduler (Current User)** | **Yes** (user-scoped task, no UAC/admin needed) | **Yes** (`StartWhenAvailable` + `AtLogOn` trigger) | Windows 10/11 / Windows Server VMs | **Best choice on Windows office VMs** |
| **Built-in `ratewatch daemon`** (`APScheduler`) | **Yes** (100% pure Python user process) | Starts catch-up immediately on launch; also auto-detects newly added sites every 2 minutes | Linux & Windows | **Best universal fallback** when IT locks down OS schedulers (or when running alongside the local Web UI) |
| **User `crontab`** | Depends on `/etc/cron.allow` | **No** (missed runs during VM maintenance are skipped; does not inherit proxy env vars automatically) | Linux only | Classic fallback only if `systemd --user` is unavailable |

## One-Command Setup for Your Office VM

### 1. Linux Office VM (Recommended: `systemd --user` Timer)
```bash
python -m ratewatch install-scheduler --mode systemd-user --apply
```
To inspect generated files first without applying:
```bash
python -m ratewatch install-scheduler --mode systemd-user
```
Verify timer status and logs anytime:
```bash
systemctl --user list-timers ratewatch.timer
journalctl --user -u ratewatch.service -n 50
```
> **Note:** On some Linux VMs, user timers run while your session is active unless IT enables linger (`loginctl enable-linger $USER`). If linger is blocked by IT, keep `python -m ratewatch daemon` inside a persistent user session (`tmux`/`screen`) or ask IT to approve the generated `ratewatch.service` + `ratewatch.timer`.

### 2. Windows Office VM (Recommended: Current-User Task Scheduler)
```powershell
.\.venv\Scripts\python.exe -m ratewatch install-scheduler --mode windows-task --apply
```
This registers `RateWatchAI_DailyCheck` under your normal Windows account (no administrator elevation needed), runs daily at `DAILY_RUN_HOUR:DAILY_RUN_MINUTE` (default `08:00`), runs at logon, and sets `StartWhenAvailable` so missed runs after overnight corporate patching automatically catch up.

### 3. Locked-Down VM Fallback (Zero OS Scheduler Permissions Needed)
```bash
python -m ratewatch daemon --with-ui
```
This runs the daily scheduler, checks for newly added `NEW` sites every 2 minutes, writes a live heartbeat to `data/daemon.heartbeat`, and serves the localhost-only (`127.0.0.1`) dashboard in a single unprivileged Python process.

### 4. Classic Linux `crontab` Fallback
```bash
python -m ratewatch install-scheduler --mode cron
```
Then paste the generated line from `data/scheduler/crontab.txt` into `crontab -e`. If your office VM requires an HTTP proxy, add `HTTPS_PROXY=http://proxy.corp:8080` at the top of your crontab.
