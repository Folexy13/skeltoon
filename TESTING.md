# Skeltoon Live Testing & Demo Ticket Playbook

Ready-to-paste Jira, Jira Service Management (`PAY`), Confluence (`SEC`), and Rovo test cases.
Note: Netcraft's blog documents real-world phishing patterns via screenshots without publishing active criminal URLs. Below, live threat-intel tests use **official, harmless public security test URLs** (verified against live VirusTotal), and brand-impersonation tests model the exact Netcraft phishing patterns safely on `.test`.

> **Rate-limit tip:** Free VirusTotal allows **4 requests/min**. Space out tickets with *new* live public URLs by ~15–20 seconds (repeated URLs hit Skeltoon's 24 h KVS cache instantly).

---

## Pre-Test Setup (2 Minutes)

1. Start the local benign execution monitor (optional, for the "Before vs. With Skeltoon" file demo):
   ```bash
   make demo-monitor
   # Open http://127.0.0.1:4199
   ```
2. Open the live Skeltoon pages in separate browser tabs:
   - **Skeltoon Command Dashboard:** https://folajimiopeyemialuko.atlassian.net/jira/apps/6cb5cac4-6c5c-4d37-900d-6e39a46a543a/dab80e5b-e168-490b-8be5-70f8fbb22615
   - **Example Threat Detail (`TH-210001`):** https://folajimiopeyemialuko.atlassian.net/jira/apps/6cb5cac4-6c5c-4d37-900d-6e39a46a543a/dab80e5b-e168-490b-8be5-70f8fbb22615/threats/TH-210001
   - **Skeltoon Sources & Rules:** https://folajimiopeyemialuko.atlassian.net/jira/settings/apps/6cb5cac4-6c5c-4d37-900d-6e39a46a543a/dab80e5b-e168-490b-8be5-70f8fbb22615
   - **JSM Project (`PAY`):** https://folajimiopeyemialuko.atlassian.net/jira/servicedesk/projects/PAY
   - **Security Alerts (`SEC`):** https://folajimiopeyemialuko.atlassian.net/jira/software/projects/SEC
   - **Confluence Space (`SEC`):** https://folajimiopeyemialuko.atlassian.net/wiki/spaces/SEC/overview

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

