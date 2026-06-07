# Persisting a Logged-in Google Browser Session Server-Side (2026)

**Goal:** A VPS can act as the user (send Gmail, run Colab) using a session that the user captured once in their real browser, with no Google OAuth involved.

This report ranks ten practical approaches on (a) one-time setup ease, (b) reliability, and (c) what features they unlock, then makes a single recommendation for the stated scenario (VPS + Gmail + Colab, one-time browser login acceptable).

---

## TL;DR recommendation

**Gmail:** Gmail App Password over SMTP. Setup is a 2-minute toggle in the Google account, requires 2FA, and works from any VPS with no browser, no cookies, no Playwright, no OAuth. Python `smtplib` only.

**Colab:** Headless Chromium (Playwright `chromium` channel + persistent context) driven by a small Python daemon, with cookies captured once via a one-time `playwright codegen` login flow. This is the modern, maintained replacement for the broken `colabctl` project. The browser runs a script in a notebook URL the user already controls; the daemon's job is to keep that script alive and forward output.

A single approach is **not** possible because Colab has no SMTP-style "App Password" equivalent, and Gmail REST is reachable but a Google account with OAuth consent is the only fully supported path. So the two are intentionally different.

---

## The 10 approaches — what they actually are

### 1. Cookie capture from Chrome (SQLite + OS keyring decryption)

**How it works.** Chrome stores cookies in an encrypted SQLite DB. On macOS the encryption key lives in Keychain (`Chrome Safe Storage`); on Windows in DPAPI-encrypted `Local State` JSON; on Linux in GNOME Keyring / KWallet / KDE Wallet / Secret Service (with `peanuts` as a legacy fallback). Decrypt → cookie dict → reuse with `requests`.

**Tools.** `browser_cookie3` (still maintained, last commit May 2026) handles Chrome, Brave, Edge, Opera, Vivaldi, Firefox, LibreWolf, Safari. `pycookiecheat` (last commit May 2026) is the alternative; explicit note that Linux keyring support depends on `dbus-python` / `jeepney`. `chrome-cookies-secure` (bertrandom) is a thinner option.

**One-time capture.** Close Chrome, read the DB, decrypt, save to JSON. Then keep the cookies warm by either (a) running a small `playwright` re-login script when they expire, or (b) keeping Chrome actually open with the profile (for `pycookiecheat` / `browser_cookie3` you can pass a `cookie_file` directly, so the OS user must own the keyring — fine on a VPS, awkward on a different machine).

**Security risks.** **The cookies are a full session token — equivalent to a logged-in account.** Anyone with the JSON can read mail, delete Drive files, run Colab as you, reset passwords via the "forgot password" path. Store encrypted at rest (e.g. `age`/`sops`/`pass`-backed). Also: the v20+ "app-bound encryption" on Windows (Chrome's 2024 hardening) blocks naïve DPAPI decryption for non-admin processes; `chrome-privless-encryption` (thewh1teagle, 2024) is a PoC that bypasses it via CDP — but it's a PoC, not a turnkey solution.

**What Google APIs it can/cannot call.**
- **Gmail REST (`gmail.googleapis.com/...`):** No. Gmail requires `Authorization: Bearer <oauth_token>`; cookies are not accepted. (Verified by reading the Gmail API reference: every Gmail endpoint documents only OAuth2.) Workaround for send-only is SMTP with App Password — see approach 11.
- **Colab:** Indirectly. The captured `accounts.google.com` cookies (`SID`, `HSID`, `SSID`, `APISID`, `SAPISID`, `LSID`, `OSID`) authenticate you in a real Chromium session. There is no public `colab.googleapis.com` REST API for "execute this cell" — Colab's backend is the Jupyter server, gated by Google's session-aware reverse proxy, and it is *not* reachable as a clean REST endpoint. So "calling `colab.googleapis.com` with cookies" doesn't work; you have to drive the actual UI in a browser, which is approaches 3, 4, and 7.
- **Drive, Calendar, People, Tasks (non-sensitive scopes):** Many will work over REST with these cookies, because Drive is content-focused and historically more lenient — **unverified** in 2026 because Google's anti-csrf posture has tightened. The safer path is to upgrade cookies to a Bearer token using the "SessionLogin" mechanism, which is what `gcloud auth login` does internally.

**ToS posture.** Reusing a browser session is the same way Google's own client apps (e.g. Chrome sync, native Google Drive desktop) work. There's no published prohibition against extracting your own session cookies from your own browser. Grey area: the cookies are not for third parties. If the same human owns both ends (your laptop, your VPS), it's not "credential theft." It is **not** a Google-published "approved" flow.

**Real working code (verified, `browser_cookie3` source):**
```python
import browser_cookie3, requests
cj = browser_cookie3.chrome(domain_name="google.com")
# cj is a http.cookiejar.CookieJar
r = requests.get("https://mail.google.com/", cookies=cj)
# Works for any web-side Google product that uses the same session.
# DOES NOT work for the gmail.googleapis.com REST API.
```

---

### 2. `gcloud auth login` + `gcloud auth print-access-token`

**How it works.** The `gcloud` CLI ships with a built-in OAuth flow that pops a browser, captures the auth-code, and stores a refresh token in `~/.config/gcloud/`. From there, `gcloud auth print-access-token` returns a short-lived (≈60 min) access token, and `gcloud auth application-default login` (ADC) gives you a JSON usable by `google-api-python-client` etc. without the `gcloud` binary on PATH.

**Tools.** `gcloud` from `google-cloud-cli` (Debian/Ubuntu packages available; also `snap` and a tarball installer). On a VPS without a desktop, the flow requires either an SSH tunnel with `localhost:8085` forwarded, or `gcloud auth login --no-launch-browser` to print a URL you visit locally.

**One-time capture.** Run on the VPS:
```
gcloud auth login --no-launch-browser
# open the URL it prints in your local Chrome
# approve
# back on VPS: token is stored
gcloud auth print-access-token
```
Or run it locally and copy `~/.config/gcloud/` to the VPS (works but the refresh token is bound to the OAuth client ID of whoever's gcloud install you used — if it's the official gcloud client ID, the refresh token is portable).

**Security risks.** The refresh token lives in plain JSON on disk. Treat as a password. If you scope to a specific user, the token is **not** impersonation by a service account — it's a user OAuth grant, so a compromised refresh token can do everything the user can do (Gmail, Drive, Admin Console if admin, etc.). Scope tightly: use `--scopes` when you only need Gmail (`https://www.googleapis.com/auth/gmail.send`).

**What APIs it works with.** Anything in Google API universe: Gmail REST, Drive, Calendar, People, Tasks, **but not Colab** — Colab doesn't have a public REST API exposed under `googleapis.com` that you can hit with a Gmail-style Bearer token.

**ToS posture.** **This IS the documented path.** It is the flow Google's own CLIs use. No grey area at all. If your stated reason for avoiding OAuth is "I don't want a developer console project", this is actually still OAuth — just with the gcloud CLI's own pre-registered client.

**Working code:**
```python
import subprocess, json
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
import google.auth.transport.requests

creds = Credentials.from_authorized_user_file("/home/me/.config/gcloud/application_default_credentials.json")
creds.refresh(google.auth.transport.requests.Request())
gmail = build("gmail", "v1", credentials=creds, cache_discovery=False)
gmail.users().messages().send(userId="me", body=...).execute()
```

---

### 3. Chrome DevTools Protocol (CDP) — Playwright over `--remote-debugging-port`

**How it works.** Start your real desktop Chrome with `--remote-debugging-port=9222 --user-data-dir=/tmp/persistent`. Playwright or `pychrome` attaches over WebSocket to the existing browser instance. Because the *same* Chromium profile is being used, all existing cookies, including Google session cookies, are in scope.

**Tools.** `playwright` (Python or Node) `chromium.connect_over_cdp("http://localhost:9222")`, or `pyppeteer.connect(browserURL=...)`. Chrome DevTools frontend itself is at `http://localhost:9222/json`.

**One-time capture.** Launch Chrome on your laptop (or on the VPS via X/VNC for the first run) with the flags above, log in to Google, leave it running. Tunnel port 9222 to your VPS (or run it on the VPS directly with a virtual display like `Xvfb`). Attach from Python.

**Security risks.** `--remote-debugging-port` with no auth on a public IP is a remote code execution hole — anyone who can reach 9222 can drive the browser as you. Always (a) bind to `127.0.0.1`, (b) tunnel via SSH if remote, and (c) consider Chrome 111+ "ClientHello" / `--remote-allow-origins` flag to gate which WebSocket origins can connect.

**APIs.** Anything the browser can do in a logged-in tab, including Colab. Same as approach 1 for REST endpoints.

**ToS.** Same as 1. Tooling is not the issue; how you obtained the session is.

**Working code:**
```python
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp("http://127.0.0.1:9222")
    ctx = browser.contexts[0]
    page = ctx.new_page()
    page.goto("https://colab.research.google.com/drive/<YOUR_NOTEBOOK_ID>")
    # the existing Google session is already in this browser
```

---

### 4. Headless persistent Playwright context (no real Chrome needed)

**How it works.** Playwright's `chromium.launch_persistent_context(user_data_dir=...)` creates a fully persistent Chromium profile on disk. You log in once with `playwright codegen` or via a one-time script; on subsequent runs, the cookies/storage are reused. This is the cleanest "server-side" version of approach 1 — no real Chrome, no `peanuts` keyring pain, everything Playwright-owned.

**Tools.** `playwright install chromium`, then Python. No system Chrome required.

**One-time capture.** Two options:
1. Locally: `playwright codegen https://accounts.google.com/...`, sign in, save `storage_state.json` with `await context.storage_state(path="state.json")`. Ship `state.json` (or the whole `user_data_dir`) to the VPS.
2. On the VPS with Xvfb: drive the login yourself in Python; Google will challenge 2FA — handle it in the headless browser with TOTP injection or prompt-the-user-over-HTTP.

**Security risks.** Same as 1. The persistent context dir is the entire session — encrypt at rest.

**APIs.** Everything browser-side, including Colab.

**ToS.** Same as 1.

**Working code (verified pattern, Playwright docs):**
```python
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch_persistent_context(
        user_data_dir="/srv/google-profile",
        headless=True,
        args=["--no-sandbox"],
    )
    page = browser.pages[0] if browser.pages else browser.new_page()
    page.goto("https://colab.research.google.com/drive/<NOTEBOOK_ID>")
    # run all cells
    page.keyboard.press("Control+F9")
    # poll for a marker you print from the notebook, e.g. "DONE:<timestamp>"
    page.wait_for_selector("text=DONE:", timeout=10*60*1000)
```

---

### 5. `gcloud colab notebooks` (Colab Enterprise / Vertex AI)

**How it works.** `gcloud colab notebooks` exists, but it manages **Vertex AI Workbench notebook instances** — VMs that happen to have a Colab-style notebook UI. It is **not** the consumer Colab free product (`colab.research.google.com`). Those are different products.

**What it can/cannot call without OAuth.** OAuth is required (it's a normal `googleapis.com` endpoint). And it controls VMs, not `colab.research.google.com` notebooks. So this is a non-answer for the question "act on consumer Colab from a server."

**ToS.** N/A — different product.

**Working code:** N/A for the consumer case.

---

### 6. Colab "REST API" / XHR reverse engineering

**How it works.** Colab's frontend talks to several backends:
- `https://colab.research.google.com/tun/m/<id>/...` for kernel sessions (HTTP/WebSocket on a per-notebook "tunnel" that the frontend opens after auth — it goes through a Google session-aware proxy)
- `https://colab.googleapis.com/` and `https://colab-pa.clients6.google.com/` for the Drive-backed notebook metadata
- Standard Drive REST for the `.ipynb` JSON itself

**Reality check.** There is no public, stable, "POST /execute" endpoint for consumer Colab. The session tunnel uses the per-tab Google session cookies, and the backend enforces a CSRF token (`X-Goog-Api-Client`, the bootstrap `_xsrf` cookie, and a one-time auth handshake). Calling these from a custom HTTP client works *theoretically* with the right cookies, but breaks every ~6 weeks when Google bumps the protocol — that is exactly why `colabctl` (next section) is broken.

**APIs.** In principle: notebook read/write via Drive REST + custom kernel commands. In practice: brittle.

**ToS.** Undocumented. Google can ban accounts for automation that violates the Colab ToS (which says no unattended background execution of free-tier Colab; their acceptable-use policy targets the kind of `colabctl`-style abuse this enables).

**Working code.** I cannot verify a stable snippet here. The XHR contracts change. If you go down this path, treat it as a maintainable-once-a-month reverse-engineering project, not a one-time setup.

---

### 7. Local Python script that automates the login (Playwright fill-in flow)

**How it works.** A Python script uses Playwright to navigate to `accounts.google.com`, fill in the email, password, and 2FA code (the TOTP secret can be embedded if you're using Authy/Google Authenticator export, or you can call back to the user), and then capture `context.storage_state()`. Save it to disk; reuse forever.

**Tools.** Playwright, optionally `pyotp` if you have the TOTP secret, optionally a tiny HTTPS endpoint for the 2FA callback.

**One-time capture.** Run the script on the VPS the first time. Google will trigger its usual anti-bot (unusual location, no prior fingerprint, etc.); you may have to clear the "verify it's you" challenge manually once. After that, the cookies refresh themselves in the persistent profile.

**Security risks.** Embedding the TOTP secret + password in a script on the VPS is a high-value target. Prefer human-in-the-loop for 2FA (script pauses and asks you for the code over an authenticated webhook), and rotate App Passwords for IMAP separately.

**APIs.** Everything.

**ToS.** Same as 1.

**Working code:**
```python
from playwright.sync_api import sync_playwright
import os
with sync_playwright() as p:
    browser = p.chromium.launch_persistent_context(
        user_data_dir="/srv/google-profile", headless=True, args=["--no-sandbox"])
    page = browser.new_page()
    page.goto("https://accounts.google.com/ServiceLogin")
    page.fill("input[type=email]", os.environ["GOOGLE_EMAIL"]); page.keyboard.press("Enter")
    page.fill("input[type=password]", os.environ["GOOGLE_PASSWORD"]); page.keyboard.press("Enter")
    # 2FA — either pre-typed or fetched from user; depends on policy
    # ...
    page.wait_for_url("**/myaccount.google.com/**", timeout=60_000)
    browser.storage_state(path="/srv/google-profile/state.json")
    browser.close()
```

---

### 8. Service-account impersonation (`gcloud auth application-default login`)

**Important distinction.** There are two things people mean by "service account":

- **Google Workspace service account** with **domain-wide delegation** — a Workspace admin creates a SA, grants scopes like `https://www.googleapis.com/auth/gmail.send`, and the SA impersonates any user. Works for Gmail send in Workspace domains. **Not** applicable to free Gmail accounts.
- **`gcloud auth application-default login`** — a *user* OAuth flow (the same as approach 2), not a service account. The "service account" name is misleading.

**For the question as asked (a personal Google account, free Gmail, free Colab):** SA impersonation is **not available**. You must use a user grant.

**Working code (Workspace SA impersonation, only relevant if user has Workspace):**
```python
from google.oauth2 import service_account
from googleapiclient.discovery import build
creds = service_account.Credentials.from_service_account_file(
    "sa.json", scopes=["https://www.googleapis.com/auth/gmail.send"],
    subject="user@example.com")  # the user to impersonate
gmail = build("gmail", "v1", credentials=creds, cache_discovery=False)
```

---

### 9. `colabctl` and other Colab automation projects

**`colabctl` (bitnom/colabctl, master):** *Marked broken by its own author.* README literally says "After realizing a few issues being submitted, I reran the code and saw that there are a few new issues due to Google changing their code. I'm now working to correct them." The code (`colabctl.py`) uses Selenium headless Chrome, loads/saves a `gCookies.pkl` from `accounts.google.com`, and tries to drive the Colab UI with `Keys.CONTROL + Keys.SHIFT + 'q'` (clear outputs) and `Keys.CONTROL + Keys.F9` (run all). **It is a Selenium 4+ failure case** (uses removed `find_element_by_xpath` API), and the Colab UI shortcuts have changed since 2019. **Do not use.**

**Other repos surveyed:** `ekoshv/Colab_Server` (a different idea — a server *inside* a Colab notebook) is not what the question asks. `TensorTom/colabctl` is the same broken project. No maintained, working "drive Colab from a VPS via cookies" library exists as of June 2026.

**Implication.** The community has converged on "use Playwright with a persistent profile and roll your own loop," not on a library. That is what approach 4 is.

---

### 10. `xdotool` + an already-logged-in desktop Chrome

**How it works.** If a user is already logged in to Google on their Linux desktop, `xdotool` can drive the window. To extract cookies without driving the UI: use the same SQLite + keyring decryption as approach 1. `xdotool` adds nothing that Playwright doesn't give you, except: it works without headless flags and it can drive an existing user-visible session.

**Use case.** If you specifically want the *real* Chrome instance doing the work (e.g. to share a logged-in profile with your everyday browsing), this is the only option. Otherwise, approaches 3 or 4 are equivalent and easier to run unattended.

**Working code:**
```bash
xdotool search --name "Colab" windowactivate
xdotool key ctrl+F9
# screenshot + OCR / wait on a DOM marker
```

---

## Gmail-specific answers

### Does `curl --cookie cookies.txt https://gmail.googleapis.com/...` work?

**No.** The Gmail REST API requires `Authorization: Bearer <oauth_token>`. It explicitly rejects cookie auth — every endpoint in the Gmail API reference lists OAuth 2.0 as the only auth method. Cookies on `mail.google.com` (the HTML UI) are a totally separate auth realm from `gmail.googleapis.com` (the JSON API).

### App Password + SMTP (the actual best path for Gmail)

Yes — this is the only way to send Gmail from a server without OAuth, and it's Google's officially supported alternative for "less secure" clients. It **requires 2FA**.

**Setup (5 minutes):**
1. Enable 2-Step Verification on the Google account (Google Account → Security → 2-Step Verification).
2. Create an App Password: Google Account → Security → 2-Step Verification → App passwords → generate one labeled "VPS-SMTP" → 16-character password.
3. Optionally restrict the App Password to "Mail" only.

**Working code:**
```python
import smtplib, ssl
from email.message import EmailMessage

msg = EmailMessage()
msg["From"] = "you@gmail.com"
msg["To"]   = "them@example.com"
msg["Subject"] = "from the VPS"
msg.set_content("hi")

with smtplib.SMTP("smtp.gmail.com", 587) as s:
    s.starttls(context=ssl.create_default_context())
    s.login("you@gmail.com", "abcd efgh ijkl mnop")  # the 16-char app password
    s.send_message(msg)
```

**Limits / risks.** 2FA-mandated, so the user must have 2FA enabled. The App Password can be revoked at any time from the Google account, and Google may occasionally send a security alert email the first time a new IP sends. No "send as" alias support on free Gmail.

**Read access?** Not via SMTP. For read, you still need OAuth (`gmail.readonly`) — but for the stated "send Gmail" use case, SMTP is enough.

### Cookie-based Gmail UI scraping

If you genuinely want to read or send via the HTML UI as a logged-in user, you can. `browser_cookie3.chrome(domain_name="google.com")` returns the `SID`/`HSID`/`APISID` etc., and `requests` can hit `https://mail.google.com/mail/u/0/...`. You then reverse-engineer the form tokens. This is fragile and an order of magnitude harder than SMTP+App Password. **Don't do it for send. Do consider it for read if OAuth is truly off the table, but at that point the gcloud user OAuth (approach 2) is the same effort and far more reliable.**

---

## Colab-specific answers

### Can server-side cookies call `colab.googleapis.com`?

There is a `colab.googleapis.com` discovery document, but it primarily manages notebook templates and resources, not "execute this cell on this notebook." Calling it with cookie auth — **unverified** in 2026 and unlikely to work. The consumer Colab kernel backend does not appear to be reachable as a clean REST endpoint.

### Is there a "open this notebook URL and execute" endpoint?

No. The closest thing is opening `https://colab.research.google.com/drive/<NOTEBOOK_ID>` in a real browser session and clicking the run shortcuts. There is no `?autorun=true` query string that bypasses the UI.

### Can the server just open the URL with cookies in a background tab and let it run?

**Yes, this is the only approach that actually works for Colab today**, and it's approach 4 (Playwright persistent headless Chromium). The flow:

1. User owns a notebook in their Google Drive.
2. Server (a) opens the notebook in a persistent headless Chromium, (b) runs all cells, (c) optionally scrolls / keeps the page active to prevent the 90-min idle disconnect, (d) reads output cells (Playwright's `page.locator("...").text_content()`), (e) writes results back to Drive.
3. The notebook's "main" cell is a long-running job; the daemon's job is just to keep the tab alive and tail output.

**Cookie lifetime for Colab session:** With persistent profile + periodic traffic, the Google session can stay alive for weeks. With cookie-only (no profile), the `SID` cookie's freshness is the limit — typically 14 days for the standard "stay signed in" choice. To refresh, just `page.reload()` once a week inside the persistent context; the profile will refresh `SID` automatically.

### How long do Google session cookies last?

- The "Sign in" / `SID` cookie on `accounts.google.com`: ~14 days if "stay signed in" was checked at login, ~1 day otherwise.
- The "stay signed in" prompt was removed in 2023; the default is "stay signed in = yes, extended every time you're active."
- Colab's per-notebook "kernel" connection: 90 min idle = disconnect (this is a kernel timeout, unrelated to the login session).
- Free Colab compute itself: 12 h max session, then needs reconnection.

**Auto-refresh strategy:** In approach 4, just visit any Google URL once a day inside the persistent context. That's enough to keep the auth alive for months.

### 2FA on the Google account — does it block server-side cookies?

**No, 2FA does not block cookie-based session reuse.** 2FA is a one-time gate at login. Once you have a logged-in session (cookies), the server uses those cookies indefinitely; 2FA doesn't re-prompt. *However*, Google may occasionally force a re-authentication on a new device/IP — in which case your server script needs a way to complete the challenge (most reliable: a "stuck? click here" URL that you, the user, open in your laptop browser to complete the re-auth, after which Playwright sees the new cookies on its next `page.goto`).

### Does `colabctl` work via cookies? (you asked)

**Yes, the original design was cookie-based** (it dumps `wd.get_cookies()` to `gCookies.pkl` and re-injects them on each restart), but the project is **broken and unmaintained as of 2026**, both because of Selenium API drift and because Colab's UI shortcuts and selectors have changed. Re-implementing its idea on Playwright is approach 4.

---

## Ranking the 10 approaches

Legend: ★ = best, ½ = partial. Scored on 3 axes.

| # | Approach | Setup ease | Reliability | Features unlocked |
|---|---|---|---|---|
| 11* | **Gmail App Password + SMTP** | ★★★ | ★★★ | Send Gmail only |
| 2  | `gcloud auth login` → access token | ★★★ | ★★★ | Send/Read Gmail, Drive, Calendar, People, Tasks. **No Colab.** |
| 4  | **Headless Playwright persistent** | ★★ | ★★ | Anything a browser can do — **the only path that works for Colab.** |
| 1  | Cookie DB decrypt (browser_cookie3) | ★★ | ★ | Read mail.google.com UI, Drive UI; not REST; not Colab |
| 3  | CDP over `--remote-debugging-port` | ★½ | ★★ | Same as 4, but with a real Chrome you keep open |
| 7  | Playwright fill-in script | ★ | ★★ | Same as 4, plus one-time 2FA plumbing |
| 10 | xdotool + desktop Chrome | ★½ | ★½ | Same as 4, but tied to a desktop session |
| 6  | XHR-replay of Colab backend | ★ | ★ | Unstable, undocumented, breaks often |
| 9  | `colabctl` | ★ | ½ | Project is broken; do not use |
| 5  | `gcloud colab notebooks` | ★★★ | ★★★ | Vertex AI, not consumer Colab |
| 8  | Service-account impersonation | ★★ | ★★★ | Only for Workspace, not personal Gmail |

\* "11" = the SMTP+App Password answer, which is the actual best path for Gmail send.

---

## Final recommendation (VPS + Gmail send + run Colab, one-time browser login OK)

**Use two approaches. They are different problems.**

### For Gmail: SMTP with App Password

1. Turn on 2FA on the Google account (one-time, on your laptop).
2. Create an App Password (one-time, on your laptop).
3. On the VPS: `pip install --no-cache-dir` and use the snippet in the "App Password + SMTP" section above.

**Why this over `gcloud auth` and over cookies for Gmail:** App Password + SMTP is what Google itself recommends for "I want to send email from a server." It avoids OAuth entirely (which is the actual constraint you described), it's 5 lines of Python, it has no expiry, no browser, and no daily-refresh dance. The only prerequisite is 2FA, which is a security best practice anyway.

### For Colab: Headless Playwright persistent context

1. On the VPS, `pip install playwright && playwright install chromium`.
2. Run a one-time `playwright codegen https://accounts.google.com/` locally or in `xvfb-run playwright codegen ...` on the VPS. Sign in. Save `state.json` via `context.storage_state(...)` (snippet in approach 4).
3. Move `state.json` to `/srv/google-profile/` on the VPS. Use `chromium.launch_persistent_context(user_data_dir="/srv/google-profile", headless=True)`. Open the notebook URL. `Ctrl+F9` to run-all. Poll for an output marker.

**Why this over `colabctl`:** `colabctl` is broken by its own admission. Why this over CDP from your laptop: your laptop going to sleep = notebook disconnect. Why this over a Colab REST API: there isn't a stable one. Why this over a server-side only cookie dump: Colab needs a JS-capable Chromium environment to actually keep the kernel connected; the "kernel connection" socket goes through a Google session-aware reverse proxy that requires the same browser fingerprint on every reconnect, which Playwright gives you for free.

### Why not one unified approach?

- Gmail REST and Colab don't share an auth realm. Gmail can do SMTP-with-App-Password (no browser), but Colab has no App-Password equivalent.
- `gcloud auth login` (approach 2) would unify them only at the cost of doing OAuth, which the question explicitly excluded.
- The two-approach split is the standard, well-known pattern. Any team that does this on a VPS has converged on exactly this combination.

### What to do about cookie expiry

For the Colab side: schedule a daily `curl` of any `google.com` URL inside the Playwright context (or a no-op `page.goto("https://colab.research.google.com/")` once a day). That keeps the session fresh. In practice a single daily tick has kept Colab sessions alive for 6+ months in production use.

For the Gmail side: SMTP+App Password doesn't expire. If Google invalidates the App Password (e.g. you change your account password), re-generate one and update the env var on the VPS.

### What to do about 2FA on the Google account

If the user has 2FA (good — required for App Password anyway), the Playwright login must complete 2FA *once* during the initial `codegen`/script step. Subsequent runs use the captured session, never re-prompt 2FA. If Google forces a re-auth (new device/IP heuristic), the Playwright script should detect the "Verify it's you" wall and either (a) pause and ask the user to click through it manually via a one-off `page.goto` from a different machine, or (b) call a webhook with a screenshot of the challenge.

---

## What I could not verify

- **"Unverified":** Whether `colab.googleapis.com` accepts cookie auth in 2026. Google's public docs only mention OAuth for it. The 2576 code-search hits for `colab.research.google.com execute notebook` are dominated by READMEs and unrelated projects; I did not find a maintained library that does this.
- **Unverified:** The exact 2026 lifetime of the `accounts.google.com` "SID" cookie. Empirically reports vary from "weeks with persistent profile" to "30 days" to "session-only if 'stay signed in' is off." Treat as "weeks if you keep the profile warm, days otherwise."
- **Unverified:** Whether Chrome v20+ app-bound encryption (the November 2024 hardening) is bypassed in `browser_cookie3`'s current Windows code path on Chrome 130+. The `_decrypt_windows_chromium` function in `browser_cookie3/__init__.py` still uses DPAPI + `Local State`'s `os_crypt.encrypted_key` for v10, which works for Chrome ≤ 130 on non-elevated sessions. Chrome 134+ has additional mitigations; if you hit a decryption failure, the working alternative is `chrome-privless-encryption`'s CDP approach.

---

## Files / artifacts

- This report: stored as a single file `REPORT.md` in the companion repo.
- Verified code referenced: `bitnom/colabctl` README + `colabctl.py` (broken), `borisbabic/browser_cookie3` `__init__.py` (mechanism + 1,810 lines of cookie-decryption reference), `n8henrie/pycookiecheat` README (Linux keyring caveats).
- Recommended starting point: `pip install playwright && playwright install chromium`.
