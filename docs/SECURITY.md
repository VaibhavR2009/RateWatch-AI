# Security Architecture & Threat Model

RateWatch AI is engineered for deployment on **office-managed corporate VMs** where untrusted external websites are fetched and analyzed by an LLM. Every layer follows defense-in-depth and least-privilege principles.

## 1. Prompt Injection Defense
Untrusted websites or linked PDFs could contain hidden prompt injections attempting to hijack the agent (e.g., exfiltrating secrets, visiting internal corporate URLs, or emailing arbitrary recipients).

**Controls implemented:**
- **Zero privileged LLM tools:** The Gemini agent has **no shell tool, no file write tool, no email tool, and no arbitrary HTTP POST tool**. It can only pick numeric IDs from a pre-validated, in-scope link menu and output strictly validated Pydantic JSON schemas.
- **Hidden DOM stripping:** `<script>`, `<style>`, `<iframe>`, HTML comments, `aria-hidden="true"`, and `display:none` / `visibility:hidden` elements are stripped before the LLM sees any text.
- **XML data boundary framing:** All scraped text is wrapped inside `<untrusted_web_content>` delimiters with closing-tag neutralization and explicit system instructions to treat it strictly as passive data.
- **Trusted recipient isolation:** Notification email recipients are read **exclusively** from the local SQLite database (entered by the user), never from LLM output.

## 2. SSRF & Corporate Network Protection (`ratewatch/security/net.py`)
A malicious or misconfigured government link/redirect must never reach internal corporate intranets (`10.x.x.x`, `192.168.x.x`, `172.16.x.x`), localhost (`127.0.0.1`, `::1`), or cloud VM metadata endpoints (`169.254.169.254`, `metadata.google.internal`).

**Controls implemented:**
- **Manual redirect validation:** Automatic HTTP redirects are disabled (`follow_redirects=False`). Every redirect hop (max 5) is re-validated for HTTPS scheme, port (`80`/`443` only), no embedded credentials, public TLD suffix, domain trust scope, and globally routable DNS IP resolution (including unwrapping IPv4-mapped IPv6 addresses like `::ffff:127.0.0.1` and blocking CGNAT `100.64.0.0/10`).
- **Domain scope lock:** Autonomous navigation is strictly restricted to the monitored site's own host or same registrable domain (e.g., `erd.dli.mt.gov` may follow official PDFs on `dli.mt.gov` or `mt.gov`, never arbitrary external sites; shared multi-tenant hosts like `github.io` / `amazonaws.com` are excluded from registrable-domain widening).
- **Streaming size & MIME caps:** Responses are streamed with strict caps (5 MB HTML, 15 MB PDF) and restricted to text/HTML/PDF MIME types.
- **Offline public-suffix list:** `tldextract` runs with `suffix_list_urls=()` so no unexpected third-party network calls occur.
- **Corporate proxy & CA support:** `httpx` honors `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`, and `SSL_CERT_FILE` while preserving TLS certificate verification (`verify=True`).

## 3. Secret & Credential Hygiene
- **Never hardcoded or committed:** `.env`, `data/`, `*.db`, `*.log`, and `.ui_token` are strictly listed in `.gitignore`.
- **Automatic permission tightening:** `.env`, `data/ratewatch.db`, `data/.ui_token`, and outbox previews are locked down to current-user-only permissions (`chmod 600` on Linux, `icacls` user-only ACL on Windows).
- **Automatic log redaction:** `SecretRedactingFilter` automatically masks all configured secrets, `AQ.*` Gemini auth keys, `AIza*` keys, and `password=`/`token=` patterns before anything reaches stdout or `data/logs/ratewatch.log`.
- **Key Rotation Reminder:** If an API key was ever pasted into a chat, ticket, or screenshot, rotate it in Google AI Studio (`aistudio.google.com`) and update `.env` on your office VM.

## 4. Local Web Dashboard Security (`ratewatch/web/app.py`)
- **Strict loopback binding:** `WEB_HOST` validator refuses any non-loopback address (`127.0.0.1`, `localhost`, `::1` only).
- **Token auth + signed HttpOnly cookie:** Requires a 256-bit local access token (`data/.ui_token`), compared in constant time (`hmac.compare_digest`), issuing an `HttpOnly; SameSite=Strict` HMAC-signed session cookie.
- **CSRF protection:** Every state-changing POST route validates a session-bound HMAC CSRF token.
- **Zero-JavaScript strict CSP:** `script-src 'none'` + Jinja2 auto-escaping eliminates XSS completely, even if scraped regulatory pages contain malicious HTML/JS.
- **Parameterized SQL:** Every SQLite query uses `?` bind parameters exclusively (zero SQL injection surface).

## 5. Email Security (`ratewatch/notifier/email.py`)
- Strict RFC-style email validation and CR/LF/NUL stripping on all headers (prevents SMTP header injection).
- Every dynamic field from scraped sites is HTML-escaped via `html.escape(..., quote=True)`.
- SMTP enforces **TLS 1.2+** (`STARTTLS` on 587 or `SMTP_SSL` on 465) with CA verification.
## 6. Supabase Backend & Invite-Only Authentication Security
- **HTTPS-only over port 443:** Uses Supabase PostgREST + GoTrue Auth over TLS (`verify=True`, `trust_env=True` for corporate proxies), avoiding raw database password exposure and IPv6 port-5432 firewall issues.
- **Row Level Security (RLS) on every table:** [`supabase/migrations/001_ratewatch_schema.sql`](../supabase/migrations/001_ratewatch_schema.sql) revokes ALL privileges from `anon` and `PUBLIC` on every table and RPC function. Anonymous requests with `sb_publishable_...` receive zero rows.
- **Per-user JWT forwarding:** Logged-in Web Dashboard requests send `apikey: sb_publishable_...` plus `Authorization: Bearer <user_jwt>` so PostgreSQL enforces RLS natively for every action.
- **Server-side session isolation:** Raw Supabase access & refresh tokens are kept strictly in server memory keyed by an HMAC-signed opaque `HttpOnly; SameSite=Strict` cookie — JWTs never enter browser cookies or HTML.
- **Invite-only login:** Public sign-up routes do not exist in the UI (`ALLOW_PUBLIC_SIGNUP=false`), and administrators disable public signups in Supabase Auth Dashboard.
- **Unattended worker key isolation:** `SUPABASE_SECRET_KEY` (`sb_secret_...`) is sent strictly in the `apikey` header server-side for unattended daily `run-due` jobs, never exposed to browsers, and automatically redacted by `SecretRedactingFilter`.
- **Programmatic Verbatim Verification:** Exact official rate wording is programmatically verified against the raw fetched webpage/PDF text before storage or emailing, and strictly HTML-escaped to prevent XSS.

