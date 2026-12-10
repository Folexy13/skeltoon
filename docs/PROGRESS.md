# Skeltoon Build Progress (`docs/PROGRESS.md`)

Updated: 2026-12-05

## Completed (Local Build & Automated Verification)

- **Phase 0 (Scaffold & SDK Verification):** Root Forge TypeScript app, Python FastAPI + LangGraph engine (`engine/`), Vite React Custom UI (`static/app/`), `Makefile`, `scripts/gen-types.ts`, `scripts/push-engine.sh`, and Forge 15 offline manifest validation.
- **Phase 1 (Scout + Link Inspector + `scan_graph`):**
  - Rewritten v3 scoring with severity floors and combo rules (`typosquatting`, `homograph_idn`, `combosquatting`, `credential_bait_path`, `new_domain`, `url_shortener`, `redirect_offsite`, `raw_ip_or_port`, `suspicious_tld`, `unresolvable_domain`, `dangerous_scheme`, `intel_hit`, `intel_weak`).
  - All 9 link rows in `implementation.md` §5.1 acceptance matrix pass in pytest.
  - Shared `tests/defang_vectors.json` passes byte-for-byte in both Python (`normalize.py`) and Node (`src/shared/defang.ts`).
- **Phase 2 (Forge SQL + Responder):**
  - Forge SQL v3 schema (`BIGINT AUTO_INCREMENT`, `UNIQUE KEY uq_threat_location`, `is_demo`, `attack_type`, `findings.floor`).
  - Idempotent Responder with ADF link redaction + visibility-restriction fallback (V8), JSM **internal** comments (V9), linked SEC ticket creation, KVS secret URL storage (`kvs.setSecret`), and release/allowlist workflow.
  - Token-guarded demo seeder webtrigger (`src/demo/seed.ts`).
- **Phase 3 (File Inspector Masquerading + Intel):**
  - v3 Masquerading-only `file_inspector.py` covering all attachments (first 64 KB + SHA-256): `double_extension`, `rtlo_spoof`, `padded_extension`, `exec_disguised`, `dangerous_type_plain`, `hash_intel_hit`, `hash_intel_weak`, `type_mismatch_benign`.
  - All 9 file rows in `implementation.md` §5.1 acceptance matrix pass in pytest.
  - Slow-intel timeout test confirms deadline enforcement and `evidence.intel = "pending"`.
- **Phase 4 (Impact Analyst + Rovo):**
  - `impact_graph` with truthfulness rules (`allowed_consequences`, rejects "by viewing/previewing"), grounding filter, 1x repair, and deterministic `impact_templates.py` fallback.
  - Async `impact-worker` + Skeltoon Rovo agent (`prompt.md` + 5 compact-JSON actions).
- **Phase 5 (Custom UI — All 7 Screens, 4 Forge Modules):**
  - CSP-compliant Vite React app (`assetsInlineLimit: 0`, zero inline `style={{}}` props, bundled `@fontsource/*` fonts, `skeltoon-icon.svg`).
  - v3 Screen 5 masquerading copy (`Held.tsx`), Command Dashboard (`Dashboard.tsx`), Threat Detail (`ThreatDetail.tsx`), Concept Blocked (`ConceptBlocked.tsx`), Sources & Rules (`Setup.tsx`), Issue Banner & Context (`IssuePanelViews.tsx`).

## Measured Local Latencies

- Local FastAPI `/scan` (heuristics-only, 1 link + 1 masqueraded file): **~240 ms** (budget: `< 300 ms`).
- Single link heuristics (`inspect_link_heuristics`): **< 10 ms** (budget: `< 300 ms`).

## Remaining Live Atlassian Cloud Steps

1. Run `forge login` and `forge register` (updates `app.id` in `manifest.yml`).
2. Run `forge lint` to confirm live CLI validation.
3. Build and push `skeltoon-engine` container image (`make push-engine TAG=v0.1.0`).
4. Set encrypted variables (`forge variables set --encrypt VT_API_KEY ...`, `GSB_API_KEY`, `URLSCAN_API_KEY`, `SKELTOON_SEED_TOKEN`).
5. Run `make deploy && make install SITE=<your-site>.atlassian.net`.
6. Execute live checks V5–V18 and live link plan L1–L6 (`implementation.md` §9.1).
