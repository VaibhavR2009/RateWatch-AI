# RateWatch AI — Free, Secure Assessment & Surcharge Rate Monitor

**RateWatch AI** is a 100% free, security-hardened intelligent agent system designed for **office-managed VMs** (Linux or Windows, no root/admin required). It autonomously navigates official regulatory/insurance websites (including linked subpages and PDF rate orders), extracts current assessment/surcharge rates, determines when the next rate cycle will be posted, sleeps dormant until that window arrives, checks daily during the window, emails a clean before/after summary when rates update, and immediately stops daily checking until the next cycle.

## Cost Breakdown: \$0 / Month
| Component | Solution | Cost |
|---|---|---|
| AI Navigation, Verbatim Verification & Trend Reports | Google Gemini API Free Tier (`google-genai` SDK, supports `AQ.` Auth Keys) | **\$0** |
| Cloud Database, History & Login Auth | Supabase Free Tier (PostgreSQL + Row Level Security + Invite-Only Auth over HTTPS 443; local SQLite fallback) | **\$0** |
| Web & PDF Fetching | Pure-Python `httpx` + `BeautifulSoup4` + `pypdf` | **\$0** |
| Automatic Scheduler | `systemd --user` / Windows Task Scheduler / Built-in `APScheduler` daemon | **\$0** |
| Email Alerts | Free SMTP (Corporate SMTP Relay, Gmail App Password, or Outlook SMTP) | **\$0** |
| Local Web Dashboard | FastAPI + Jinja2 bound strictly to `127.0.0.1` | **\$0** |

## Quick Start (Portable — Works From Any Folder on Any PC)

No paths are hardcoded anywhere in this repository. All runtime files (`.env`, `data/`, SQLite DB, logs, and schedulers) automatically resolve relative to wherever you clone or move the `RateWatch-AI` folder.

### 1. One-Command Launch (Auto-Sets Up `.venv` & Dependencies)

**Windows (PowerShell):**
```powershell
.\start.ps1
```
**Linux / macOS:**
```bash
chmod +x start.sh
./start.sh
```
On first run (or if you move the folder to another directory), `start.ps1` / `start.sh` automatically creates a fresh `.venv`, installs free dependencies from `requirements.txt`, copies `.env.example` to `.env` if missing, and starts the background scheduler + localhost Web Dashboard (`http://127.0.0.1:8765`).

### 2. Configure Your Free API Key (`.env`)
Open `.env` (never committed to git) and set `GEMINI_API_KEY` from [Google AI Studio](https://aistudio.google.com/apikey).
Verify security checks and live API connectivity:
```powershell
.\start.ps1 doctor --check-api
```
*(Linux/macOS: `./start.sh doctor --check-api`)*

### 3. Add Websites + Your Email (Web Dashboard or CLI)

**Option A — Local Web Dashboard (Easiest for adding links & emails):**
Run `.\start.ps1` (or `./start.sh`), open `http://127.0.0.1:8765`, enter the access token printed in your terminal (also saved in `data/.ui_token`), paste one or dozens of URLs + your email, and click **Add & Start AI Discovery**.

**Option B — CLI (Single URL or Bulk Import):**
```powershell
# Bulk import from file (e.g. Montana, Missouri, Florida test sites) and run immediately:
.\start.ps1 add --file urls.sample.txt --email you@company.com --analyze-now

# Or add one site at a time:
.\start.ps1 add "https://labor.mo.gov/dwc/employers/sif-surcharge" --email you@company.com --analyze-now

# View extracted rates and automated next-check schedules:
.\start.ps1 list
.\start.ps1 show 1
```

### 4. Connect Supabase Backend & Invite-Only Login (Free Tier, HTTPS Port 443)
RateWatch AI talks to Supabase strictly over **HTTPS port 443** (works through corporate proxies and IPv4-only office VMs — no IPv6 port 5432 issues!), and daily due-checks naturally prevent Supabase Free Tier's 7-day inactivity pause.

1. **Apply the PostgreSQL Schema & Strict RLS:**
   Run [`supabase/migrations/001_ratewatch_schema.sql`](supabase/migrations/001_ratewatch_schema.sql) in your Supabase Dashboard (**SQL Editor → New Query → Run**) or via the Supabase MCP plugin.
2. **Disable Public Sign-Ups & Invite Your Team:**
   In Supabase Dashboard → **Authentication → Sign In / Providers**, disable **"Allow new users to sign up"** (invite-only). Then create/invite your office users under **Authentication → Users**.
3. **Add Your Keys to `.env` (Never Commit `.env`):**
   ```env
   SUPABASE_URL=https://YOUR-PROJECT-REF.supabase.co
   SUPABASE_PUBLISHABLE_KEY=sb_publishable_...
   # From Supabase Dashboard -> Settings -> API Keys -> Secret keys (needed for unattended `run-due`)
   SUPABASE_SECRET_KEY=sb_secret_...
   AUTH_MODE=auto
   STORAGE_BACKEND=auto
   ```
4. **Verify & Migrate Existing Local Data:**
   ```powershell
   .\start.ps1 doctor --check-supabase
   .\start.ps1 migrate-to-supabase
   ```

### 5. Configure Free Email Delivery (Brief + Exact Official Wording + Trend Report)
By default (`SMTP_ENABLED=false`), exact HTML + plain-text email previews are written to `data/outbox/` so you can inspect them safely before sending real emails.

To enable live free emails in `.env`:
- **Option 1: Corporate Internal SMTP Relay (Office VM)**
  ```env
  SMTP_ENABLED=true
  SMTP_HOST=smtp.yourcompany.internal
  SMTP_PORT=25
  SMTP_SECURITY=internal_relay
  SMTP_FROM_EMAIL=ratewatch@yourcompany.com
  ```
- **Option 2: Free Gmail SMTP (with 2FA App Password — up to 500 emails/day free)**
  ```env
  SMTP_ENABLED=true
  SMTP_HOST=smtp.gmail.com
  SMTP_PORT=587
  SMTP_SECURITY=starttls
  SMTP_USERNAME=yourname@gmail.com
  SMTP_PASSWORD=your-16-char-app-password
  SMTP_FROM_EMAIL=yourname@gmail.com
  ```
Test email delivery anytime:
```powershell
.\.venv\Scripts\python.exe -m ratewatch test-email --email you@company.com
```

### 5. Enable Hands-Free Automatic Execution on Your Office VM
See [docs/SCHEDULING_OFFICE_VM.md](docs/SCHEDULING_OFFICE_VM.md) for the full office-VM comparison. Quick commands:
```bash
# Linux Office VM (recommended, no root needed):
python -m ratewatch install-scheduler --mode systemd-user --apply

# Windows Office VM (recommended, no admin needed):
.\.venv\Scripts\python.exe -m ratewatch install-scheduler --mode windows-task --apply

# Locked-down VM fallback (pure Python daemon, zero OS scheduler permissions needed):
python -m ratewatch daemon --with-ui
```

## Scaling to 100+ Websites on the Free Tier
1. **Dormant state skips:** Sites outside their posting window use **0 HTTP calls and 0 Gemini calls**.
2. **Zero-LLM content+link fingerprinting:** Even during an active daily watch window, RateWatch AI hashes the normalized page text and high-value PDF/subpage links first. Unchanged pages consume **0 Gemini tokens**.
3. **Adaptive free-tier guardrails:** Built-in sliding-window RPM throttling (`GEMINI_MAX_RPM=8`) and daily RPD caps (`GEMINI_MAX_RPD=200`) smoothly pace large lists and automatically defer overflow to the next day without ever incurring paid usage.

## Documentation
- [Security Architecture & Threat Model](docs/SECURITY.md)
- [Office-VM Scheduling Guide](docs/SCHEDULING_OFFICE_VM.md)
