# Skeltoon Privacy Policy

Effective date: December 20, 2026

Skeltoon is an Atlassian Forge application for Jira, Jira Service Management, and Confluence that inspects links and attachments for phishing and file-masquerading threats.

## Data Processed
- **In-transit inspection:** URLs and the first 64 KB + SHA-256 hash of uploaded attachments are inspected by Skeltoon's Forge Functions and Forge Container service (`skeltoon-engine`). Uploaded files are never executed and never uploaded to third-party services.
- **Stored in Atlassian Forge Storage (SQL & KVS):** Threat verdicts, defanged URLs, filenames, SHA-256 hashes, severity scores, Atlassian account IDs, and encrypted original URLs (stored via Forge KVS secrets for admin-approved safe release). Skeltoon does not operate an external database.
- **External threat intelligence (Full mode):** When enabled, normalized URLs and file SHA-256 hashes (never file contents) may be checked against VirusTotal, Google Safe Browsing, URLScan, RDAP, and Cloudflare DNS-over-HTTPS. Administrators can disable all external threat-intel egress at any time by switching to **Heuristics only** mode in **Sources & rules**.

## Data Retention & Contact
All threat records reside inside the customer's Atlassian Forge installation storage and are removed when the app is uninstalled. For questions or support, open an issue at https://github.com/Folexy13/skeltoon/issues.
