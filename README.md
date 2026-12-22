# Skeltoon

Multi-agent link and attachment threat interception for Atlassian Jira, Jira Service Management (JSM), and Confluence, built on Forge, Forge Containers (Python + LangGraph), Forge SQL, Forge LLMs, and Rovo.

Skeltoon inspects links and attachments entering Jira issues, JSM customer requests, and Confluence pages before staff interact with them. Blocking decisions are deterministic; an async LLM agent explains the blast radius in plain English using each targeted employee's actual Jira/Confluence access.

## Architecture

Skeltoon splits work into two speeds and two runtimes:

1. **Phase 1 — Deterministic Interception (target < 1.5 s p50):**
   - **Scout (`src/scout/`):** Node.js Forge trigger handler listening on Jira issue/comment/attachment/view events and Confluence page/comment/attachment events. Extracts and normalizes URLs, slices the first 64 KB + SHA-256 of attachments, enforces loop guards (`selfGenerated`, `appAccountId`, `skeltoon:` marker, changelog filtering), and checks a 24 h KVS cache.
   - **Scanning Engine (`engine/`):** Stateless Python FastAPI + LangGraph service (`scan_graph`) running inside Forge Containers:
     - `link_inspector`: typosquatting (Damerau-Levenshtein + homoglyph folding), IDN mixed-script homographs, combosquatting against configured company brands, credential-bait paths, URL shortener `HEAD` expansion, raw IP/non-standard ports, suspicious TLDs, dangerous schemes, and DNS-over-HTTPS NXDOMAIN.
     - `file_inspector`: cross-platform masquerading detection (double extensions for macOS/Linux/Windows/browser, Unicode RTLO spoofing, padded extensions, magic-byte disguised executables—ELF, Mach-O, MZ, LNK, `#!`—and active SVG `<script>` payloads).
     - `scorer`: weighted sum + severity floors + combo rules + external-author multiplier (`1.2x`).
   - **External Threat Intel (`src/shared/intel.ts`):** Parallel VirusTotal (URL + SHA-256 hash-only, never uploading files), Google Safe Browsing, and RDAP domain-age enrichment in Node using Forge's encrypted variables and egress controls.
   - **Responder (`src/responder/`):** Idempotently redacts links in Jira ADF (`⟦link removed by Skeltoon · TH-…⟧`), removes disguised attachments and strips leftover `mediaSingle` preview cards, adds `skeltoon-quarantined`, posts **internal** notes on JSM requests (never alerting external requesters), links alert tickets in `SEC`, persists threats/findings to Forge SQL, audits race-window exposure via `avi:jira:viewed:issue`, and queues Phase 2.

2. **Phase 2 — Grounded Impact Analysis & Rovo (`src/impact-worker/`, `src/rovo/`):**
   - Consumes `skeltoon-impact` async queue events, gathers the target staff member's real Jira projects, groups, and Confluence spaces, and calls `impact_graph` (`POST /impact`) to draft a plain-English `"What would have happened"` attack chain with Pydantic + grounding validation, 1x repair, and deterministic templates.
   - **Skeltoon Rovo Agent (`src/rovo/`):** Answers security queries (`get-threat-summary`, `check-link`, `get-threat`, `list-targeted-staff`) and generates weekly management summary pages in Confluence (`create-report-page`).

3. **Custom UI (`static/app/`):**
   - Single Vite + React + TypeScript bundle (`assetsInlineLimit: 0`, zero inline styles, bundled `@fontsource/*` fonts) rendering 4 Forge modules: Command Dashboard (`jira:globalPage`), Threat Detail, Held File view, Pre-Click Concept view, Sources & Rules (`jira:adminPage`), Issue Banner (`jira:issuePanel`), and Issue Security Card (`jira:issueContext`).

## Repository Layout

```text
manifest.yml            Forge app manifest (triggers, consumer, container, SQL, LLM, UI, Rovo)
src/                    Node.js Forge functions (scout, responder, impact-worker, rovo, resolvers, store)
engine/                 Python FastAPI + LangGraph scanning & impact container + pytest suite
static/app/             Vite + React + TypeScript Custom UI bundle
demo-monitor/           Localhost-only benign execution monitor for Before/After demos
scripts/                Schema contract codegen (gen-types.ts) and container push helper
tests/                  Shared Python/Node defang test vectors
TESTING.md              Copy-paste Jira/JSM/Confluence/Rovo live test playbook
PRIVACY.md              Privacy policy for Forge distribution
```

## Live Instance Links

- **Skeltoon Command Dashboard:** https://folajimiopeyemialuko.atlassian.net/jira/apps/6cb5cac4-6c5c-4d37-900d-6e39a46a543a/dab80e5b-e168-490b-8be5-70f8fbb22615
- **Example Threat Detail (`TH-210001`):** https://folajimiopeyemialuko.atlassian.net/jira/apps/6cb5cac4-6c5c-4d37-900d-6e39a46a543a/dab80e5b-e168-490b-8be5-70f8fbb22615/threats/TH-210001
- **Confluence Security Space (`SEC`):** https://folajimiopeyemialuko.atlassian.net/wiki/spaces/SEC/overview

## Prerequisites

- Node.js 22+ and npm
- Python 3.12+ and [uv](https://docs.astral.sh/uv/)
- Docker / Podman (for building and pushing the `skeltoon-engine` container image)
- Atlassian Forge CLI (`npm install -g @forge/cli`)

## Local Setup & Verification

```bash
# Install root, Custom UI, and Python engine dependencies
make setup

# Regenerate TypeScript contract metadata from Python Pydantic schemas
make gen-types

# Run all automated tests (Node tests, pytest acceptance matrix, tsc)
make test

# Run linters and format checks
make lint

# Build the Custom UI production bundle (static/app/dist)
make build-ui
```

To run the Python engine locally:

```bash
cd engine && uv run uvicorn app.main:app --port 8080
curl -s http://127.0.0.1:8080/health
```

## Deploy to Atlassian Forge

```bash
forge login
forge register
forge containers create -k engine

# Build and push the linux/amd64 container image to Forge Container Registry
# (update services[0].containers[0].tag in manifest.yml to match)
./scripts/push-engine.sh v0.3.0

# Optional: configure threat-intel and demo-seeder secrets (Forge CLI prompts for values)
forge variables set --encrypt -e development VT_API_KEY
forge variables set --encrypt -e development GSB_API_KEY
forge variables set --encrypt -e development URLSCAN_API_KEY
forge variables set --encrypt -e development SKELTOON_SEED_TOKEN

# Build UI, deploy, and install on Jira/JSM and Confluence
make deploy
forge install --site folajimiopeyemialuko.atlassian.net --product jira -e development
forge install --site folajimiopeyemialuko.atlassian.net --product confluence -e development
forge show containers -e development -s skeltoon-engine
```

## Demo Fixtures & Live Testing

See [`TESTING.md`](./TESTING.md) for the complete ticket-by-ticket test playbook.

```bash
# Generate safe synthetic demo files into ./demo-files/ (gitignored)
make demo-files

# Start the localhost-only benign execution monitor on http://127.0.0.1:4199
make demo-monitor
```

## Known Limitations

- **Async race window:** Forge triggers run asynchronously after Jira persists a comment or attachment (~1–5 s). Skeltoon mitigates this by auditing ticket views via `avi:jira:viewed:issue` and alerting the `SEC` ticket if any staff member viewed the issue during the interception window.
- **Confluence redaction:** Confluence triggers currently post warning comments and log threats to the dashboard rather than rewriting Confluence storage XHTML in place.
- **Public VirusTotal rate limits:** Free VirusTotal API keys are capped at 4 requests/minute; configuring `GSB_API_KEY` or enabling `heuristics_only` mode avoids rate-limit throttling.
