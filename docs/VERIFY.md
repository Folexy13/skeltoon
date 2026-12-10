# Skeltoon Platform Verification Log (`docs/VERIFY.md`)

Tracks V1–V18 from `implementation.md` §4.

| # | Item | Status | Result / Notes |
|---|---|---|---|
| V1 | Trigger event names (Jira + Confluence) | Verified live deploy | Deployed & accepted by Forge server-side validation (`Version 2`) and installed on Jira + Confluence. |
| V2 | Custom UI modules omit `render` | Verified live deploy | Confirmed live: `jira:globalPage`, `jira:adminPage`, `jira:issuePanel`, `jira:issueContext` installed. |
| V3 | Minimal OAuth scopes | Verified live install | Installed on development Atlassian Cloud site for both Jira and Confluence with all 9 scopes granted. |
| V4 | `invokeService` import & body format | Verified SDK + deploy | Confirmed in `@forge/api@8.5.1` `.d.ts` and deployed cleanly. Hidden behind `src/shared/engine-client.ts`. |
| V5 | Container env, `SERVER_PORT`, `FORGE_EGRESS_PROXY_URL`, proxy auth header | Container healthy | `engine:v0.1.0` running `Healthy` (100.55 MiB RAM, UID/GID 1000:1000, read-only rootfs, `eu-central-1`). Encrypted `VT_API_KEY` & `SKELTOON_SEED_TOKEN` set. Verify live env booleans on first trigger. |
| V6 | Forge LLMs `/forge/llm` from container | Pending live deploy | Startup discovery implemented in `engine/app/llm/forge_llm.py`; automatic fallback to `impact_templates.py`. |
| V7 | `invokeService` payload with 64 KB `head_b64` + 50 links | Built-in batching | Scout caps files at 64 KB `head_b64` and batches scans into chunks of 20 assets. |
| V8 | Cross-user JSM comment editing | Fallback ready | `src/responder/jira.ts` tries `PUT`, falls back to restricting comment `visibility` to `settings.securityGroup`. Test live on dev site. |
| V9 | JSM internal comment from app | Fallback ready | `src/responder/jsm.ts` posts to `/rest/servicedeskapi/request/{key}/comment` with `public: false`, falls back to `sd.public.comment = { internal: true }`. |
| V10 | `jira:issuePanel` default visibility | Pending live install | `jira:issueContext` and app comment links are implemented alongside `jira:issuePanel`. |
| V11 | Bridge (`view.createHistory`, `router.navigate`, `rovo.open`, `showFlag`, `view.theme.enable`) | Verified SDK | Verified against `@forge/bridge@7.4.0` `.d.ts` (history v4 listener `(location, action)`, `InvokeResponse<T>` unwrap). |
| V12 | Queue consumer manifest syntax | Verified offline | `consumer` with `queue: skeltoon-impact` + `function: impactWorker` passes Forge 15 schema. |
| V13 | Forge SQL `AUTO_INCREMENT` + `migrationRunner` | Verified SDK | Uses `@forge/sql@4.0.11` `migrationRunner` in `src/store/migrations.ts` with `BIGINT AUTO_INCREMENT PRIMARY KEY`. |
| V14 | VirusTotal / GSB / URLScan quotas | Defaulted | Token bucket defaulted to 4 req/min in `engine/app/intel/rate_limit.py`. |
| V15 | Container cold start | Pending live deploy | Measure after `forge deploy`; local uvicorn cold scan measured at ~240 ms. |
| V16 | Attachment download (`Range` + SHA-256 ≤ 25 MB) | Implemented | `src/scout/index.ts` reads first 64 KB and computes SHA-256 up to 25 MB. Verify live redirect handling. |
| V17 | RDAP + Cloudflare DoH egress | Pending live deploy | Both `https://rdap.org` and `https://cloudflare-dns.com` declared in `manifest.yml` `permissions.external.fetch.backend`. |
| V18 | Shortener `HEAD` expansion via egress proxy | Pending live deploy | Implemented in `engine/app/agents/link_inspector.py` (max 5 hops, 1.5 s timeout, never reads body). |
