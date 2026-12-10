# Skeltoon Live Testing & Demo Ticket Playbook

Ready-to-paste Jira, Jira Service Management (`PAY`), Confluence (`SEC`), and Rovo test cases.
Note: Netcraft's blog documents real-world phishing patterns via screenshots without publishing active criminal URLs. Below, live threat-intel tests use **official, harmless public security test URLs** (verified against your live VirusTotal API key), brand-impersonation tests model the exact Netcraft phishing patterns safely on `.test`, and file tests use your two real-image benign demo files in `~/Desktop/Donotopen`.

> **Rate-limit tip:** Free VirusTotal allows **4 requests/min**. Space out tickets with *new* live public URLs by ~15–20 seconds (repeated URLs hit Skeltoon's 24 h KVS cache instantly).

---

## Pre-Test Setup (2 Minutes)

1. Start the local benign execution monitor (optional, for the "Before vs. With Skeltoon" file demo):
   ```bash
   make demo-monitor
   # Open http://127.0.0.1:4199
   ```
2. Open your live Skeltoon links in separate browser tabs (replace `<your-site>` with your Atlassian Cloud site):
   - **Skeltoon Command Dashboard:** `https://<your-site>.atlassian.net/jira/apps/<app-id>/<env-id>` (or **Apps → Skeltoon**)
   - **Skeltoon Sources & Rules:** **Jira Settings → Apps → Skeltoon — Sources & rules**
   - **JSM Project (`PAY`):** `https://<your-site>.atlassian.net/jira/servicedesk/projects/PAY`
   - **Security Alerts (`SEC`):** `https://<your-site>.atlassian.net/jira/software/projects/SEC`

---

## Part 1 — Live Public Threat-Intel Tickets (VirusTotal API Verified)

These use official public test URLs that are **actually flagged by 8–11 security vendors on VirusTotal** right now (and trigger Chrome's red phishing warning if visited directly).

### Ticket 1 — Cloud-Hosted Phishing Page (Live VirusTotal Hit)
- **Project:** `PAY`
- **Summary:** `Vendor forwarded payment verification link`
- **Description:**
  ```text
  Hi Finance, a supplier sent this link claiming our invoice confirmation is stuck: http://testsafebrowsing.appspot.com/s/phishing.html
  ```
- **Proves:** Live VirusTotal API lookup catches cloud-hosted phishing even on a 20-year-old legitimate domain (`appspot.com`).
- **Expected:** **Critical (`intel_hit`, 11 VT vendors)** → link replaced with `⟦link removed by Skeltoon · TH-…⟧`, `skeltoon-quarantined` label, yellow **internal** JSM note, linked `SEC` alert ticket, grounded attack chain on dashboard.

### Ticket 2 — Malware Download Page (Live VirusTotal Hit)
- **Project:** `PAY`
- **Summary:** `Courier software update link from delivery notice`
- **Description:**
  ```text
  Delivery partner says we need this receipt viewer to download the customs manifest: http://testsafebrowsing.appspot.com/s/malware.html
  ```
- **Proves:** Live VirusTotal malware URL detection (`10 VT vendors`).
- **Expected:** **Critical (`intel_hit`)** → link redacted, internal JSM alert, linked `SEC` ticket.

### Ticket 3 — Fake Software / PUA Download (Modeled on Netcraft #11 Fake Download)
- **Project:** `PAY`
- **Summary:** `Requested desktop invoice exporter download`
- **Description:**
  ```text
  Can IT approve installing this billing export utility? https://amtso.eicar.org/PotentiallyUnwanted.exe
  ```
- **Proves:** Live VirusTotal detection on a public AMTSO/EICAR test executable URL (`8 VT vendors`).
- **Expected:** **Critical (`intel_hit`)** → link redacted, internal JSM alert, linked `SEC` ticket.

### Ticket 4 — Unwanted Software Link (Live VirusTotal Hit)
- **Project:** `PAY`
- **Summary:** `Browser plugin link sent by contractor`
- **Description:**
  ```text
  Contractor asked us to open this portal helper link: http://testsafebrowsing.appspot.com/s/unwanted.html
  ```
- **Proves:** Live VirusTotal detection (`10 VT vendors`).
- **Expected:** **Critical (`intel_hit`)** → link redacted, internal JSM alert, linked `SEC` ticket.

### Ticket 5 — Mild / Low-Confidence Intel Contrast (Not Over-Blocked)
- **Project:** `PAY`
- **Summary:** `Checking Sophos test phishing reference URL`
- **Description:**
  ```text
  Security awareness test reference: http://sophostest.com/phishing/index.html
  ```
- **Proves:** Tiered severity calibration (`intel_weak`, 2 VT vendors → **Low**, logged silently on the dashboard without disrupting staff).

---

## Part 2 — Real-World Netcraft Phishing Patterns (Zero-Day Heuristics, No Intel Needed)

These model the exact phishing patterns highlighted in Netcraft's report—where the visual page looks authentic and the **only clue is the URL**—caught in `< 300 ms` before VirusTotal has ever seen the domain.

### Ticket 6 — Fake Google Verification Page (Netcraft #3 Pattern: Combosquatting + Bait)
- **Project:** `PAY`
- **Summary:** `Google Workspace security verification required`
- **Description:**
  ```text
  Account alert: verify your Google Workspace session before access is suspended: https://google-security-check.test/verify
  ```
- **Proves:** `combosquatting` + `credential_bait_path` + `unresolvable_domain` → **Critical** in < 300 ms.

### Ticket 7 — Company Brand Impersonation (Combosquatting Against Your Configured Brand)
- **Project:** `PAY`
- **Summary:** `Urgent: Q4 benefits & direct-deposit update`
- **Description:**
  ```text
  HR requested all payroll staff confirm their direct-deposit details today: https://acme-hr-portal.test/benefits
  ```
- **Proves:** Protects your own organization's brand (`acmelogistics.test` in Sources & rules) against fake internal portals.
- **Expected:** **Critical (`combosquatting` + `credential_bait_path`)**.

### Ticket 8 — Brand Typosquatting (Netcraft #1/#5 Login Clone Pattern)
- **Project:** `PAY`
- **Summary:** `Signed MSA waiting for countersignature — Vendor #4821`
- **Description:**
  ```text
  Please review and sign the revised vendor agreement here: https://docuslgn.test/signin
  ```
- **Proves:** Algorithmic Damerau-Levenshtein distance (`docuslgn` vs `docusign`) + `credential_bait_path` → **Critical**.

### Ticket 9 — Invisible IDN / Homograph Mixed-Script Attack
- **Project:** `PAY`
- **Summary:** `Microsoft 365 shared finance workbook`
- **Description:**
  ```text
  Shared the November reconciliation sheet—sign in to view: https://microsоft.com/login
  ```
  *(Copy verbatim: the second `о` is Cyrillic `U+043E`, visually identical to Latin `o`.)*
- **Proves:** `homograph_idn` + `credential_bait_path` → **Critical**, catching lookalike characters invisible to human eyes.

### Ticket 10 — Suspicious TLD + Raw IP / Odd Port Lure (Netcraft Delivery / Payment Pattern)
- **Project:** `PAY`
- **Summary:** `Failed parcel delivery — confirm company address`
- **Description:**
  ```text
  Courier held our equipment shipment. Confirm billing details at https://parcel-redelivery.zip/payment or http://198.51.100.42:8443/login
  ```
- **Proves:** Multi-link scanning in a single ticket (`suspicious_tld`, `raw_ip_or_port`, `credential_bait_path`).

---

## Part 3 — Real-Image Benign File Attacks (`~/Desktop/Donotopen`)

Before uploading Tickets 11 & 12, open `http://127.0.0.1:4199`, open either file locally in your browser to show the **real picture rendering while the Demo Monitor flashes red**, click **Clear log** back to `0`, and then upload them into JSM.

### Ticket 11 — Disguised Image (Double Extension `.webp.html`)
- **Project:** `PAY`
- **Summary:** `Oceanfront venue deposit receipt photo`
- **Description:** `Attached the receipt photo from the event vendor.`
- **Attachment:** `~/Desktop/Donotopen/sunset_receipt.webp.html`
- **Expected:** **Critical (`double_extension`)** → attachment deleted, embedded preview replaced with `⟦file removed by Skeltoon · TH-… (sunset_receipt.webp.html)⟧`, internal JSM note, linked `SEC` ticket, Demo Monitor stays at **0 executions**.

### Ticket 12 — Active SVG Image (`<script>` Hidden Inside Real Hummingbird Image)
- **Project:** `PAY`
- **Summary:** `Updated brand bird icon for invoice header`
- **Description:** `Attached the updated vector logo for the Q4 invoice template.`
- **Attachment:** `~/Desktop/Donotopen/hummingbird_scan.svg`
- **Expected:** **Critical (`svg_script`)** → no double extension at all, caught by inspecting the first 64 KB SVG XML for `<script>`; attachment deleted, preview replaced, internal JSM note, linked `SEC` ticket, Demo Monitor stays at **0 executions**.

---

## Part 4 — Clean Control Ticket (Zero False Positives)

### Ticket 13 — Legitimate Links + Clean SVG & WebP Images
- **Project:** `PAY`
- **Summary:** `Approved brand assets & Atlassian Trust review`
- **Description:**
  ```text
  Reviewed compliance documentation at https://www.atlassian.com/trust. Attached clean hummingbird SVG and sunset WebP.
  ```
- **Attachments:**
  - `~/Desktop/Donotopen/clean/hummingbird_clean.svg`
  - `~/Desktop/Donotopen/clean/sunset_clean.webp`
- **Proves:** Skeltoon does **not** blindly block `.svg` files or normal links.
- **Expected:** **Clean** — link untouched, both attachments remain intact, no `skeltoon-quarantined` label, **Skeltoon security** panel shows green `Clean`.

---

## Part 5 — Confluence & Rovo Agent Verification

1. **Confluence (`SEC` space):**
   - Create a page titled `Vendor Security Links` containing `https://atlass1an.net/sso/login`.
   - **Expected:** Skeltoon posts a Confluence warning comment and logs the Confluence threat on the Jira Command Dashboard.
2. **Rovo Agent (`Ask Skeltoon` button in Skeltoon sidebar):**
   - `"What threats hit us this week?"` → returns live Forge SQL counts and recent threats.
   - `"Is http://testsafebrowsing.appspot.com/s/phishing.html safe?"` → leads with **`NOT SAFE · CRITICAL`**, shows defanged URL (`hxxp://testsafebrowsing[.]appspot[.]com/s/phishing.html`) and live VirusTotal vendor count without modifying Jira.
   - `"Who is most at risk?"` → lists targeted staff from SQL.
   - `"Summarise for management"` → creates a new weekly summary page directly inside your Confluence **`SEC`** space.
3. **Human-in-the-loop Release (Dashboard → Threat Detail):**
   - Click any threat on the Command Dashboard → inspect `"What would have happened"`, `"What each agent found"`, and `"What was at stake"` → test **Keep blocked** or **Mark as safe & release** (adds domain/hash to allowlist and logs audit decision).
