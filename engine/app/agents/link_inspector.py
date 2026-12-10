from __future__ import annotations

import asyncio
import ipaddress
import re
import unicodedata
from urllib.parse import urlparse

import httpx
import idna
import tldextract
from rapidfuzz.distance import DamerauLevenshtein

from app import config as app_config
from app.agents.normalize import defang_url, normalize_confusables
from app.agents.triage import extract_host_and_reg_domain, is_domain_or_subdomain
from app.config import (
    CREDENTIAL_BAIT_TOKENS,
    DEFAULT_PROTECTED_BRANDS,
    DEFAULT_SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    EngineConfig,
)
from app.intel import doh, rdap, safebrowsing, urlscan, virustotal
from app.models import Asset, Context, Finding, ProtectedBrand, ScanMode

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def _is_raw_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _decode_idn(host: str) -> tuple[str, bool]:
    has_punycode = "xn--" in host.lower()
    has_non_ascii = any(ord(ch) > 127 for ch in host)
    if has_punycode:
        try:
            return idna.decode(host), True
        except idna.IDNAError:
            return host, True
    return host, has_non_ascii


def _has_mixed_scripts_in_label(host: str) -> bool:
    for label in host.split("."):
        scripts: set[str] = set()
        for ch in label:
            if not ch.isalpha():
                continue
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
            elif name:
                scripts.add(name.split()[0])
        if len(scripts) > 1:
            return True
    return False


def _domain_base_label(reg_domain: str) -> str:
    ext = _EXTRACTOR(reg_domain)
    if ext.domain and ext.suffix:
        return ext.domain.lower()
    parts = reg_domain.split(".")
    return parts[0].lower() if parts else reg_domain.lower()


def _check_brand_impersonation(
    asset_id: str,
    host: str,
    reg_domain: str,
    brands: list[ProtectedBrand],
) -> list[Finding]:
    findings: list[Finding] = []
    decoded_host, is_idn = _decode_idn(host)
    _, decoded_reg = extract_host_and_reg_domain(f"https://{decoded_host}")
    base_label = _domain_base_label(decoded_reg)
    norm_base = normalize_confusables(base_label)

    # Skip if host actually belongs to a protected brand domain (or subdomain).
    for brand in brands:
        if any(is_domain_or_subdomain(decoded_host, d) for d in brand.domains):
            return []

    # 1. Homograph (IDN) attack: mixed scripts in a label or IDN confusable skeleton equals a protected domain.
    mixed = _has_mixed_scripts_in_label(decoded_host)
    if is_idn:
        skeleton_host = normalize_confusables(decoded_host)
        skeleton_base = normalize_confusables(base_label)
        matched_brand: ProtectedBrand | None = None
        for brand in brands:
            for dom in brand.domains:
                dom_base = _domain_base_label(dom)
                if skeleton_base == normalize_confusables(dom_base) or skeleton_host == dom.lower():
                    matched_brand = brand
                    break
            if matched_brand:
                break
        if matched_brand or mixed:
            target_desc = matched_brand.name if matched_brand else "a trusted site"
            findings.append(
                Finding(
                    asset_id=asset_id,
                    agent="link_inspector",
                    signal="homograph_idn",
                    weight=35,
                    floor="high",
                    evidence={
                        "host": host,
                        "decoded_host": decoded_host,
                        "matched_brand": matched_brand.name if matched_brand else None,
                        "mixed_script": mixed,
                    },
                    plain_english=f"Homograph (IDN) attack: mixes lookalike characters to imitate {target_desc}.",
                )
            )
            return findings

    # 2. Combosquatting: whole segment (split on . and -) after homoglyph normalization matches a brand token (>= 4 chars).
    raw_segments = [
        seg
        for lbl in decoded_host.split(".")[:-1]
        if lbl and lbl != "www"
        for seg in re.split(r"[-_]", lbl)
        if len(seg) >= 4
    ]
    norm_segments = [(seg, normalize_confusables(seg)) for seg in raw_segments]

    for brand in brands:
        tokens = [t.strip().lower() for t in brand.tokens if len(t.strip()) >= 4]
        for raw_seg, norm_seg in norm_segments:
            for tok in tokens:
                norm_tok = normalize_confusables(tok)
                if norm_seg == norm_tok:
                    # Distinguish combosquatting (extra words/different domain) vs direct typosquatting of bare domain.
                    if len(raw_segments) > 1 or raw_seg != norm_base:
                        findings.append(
                            Finding(
                                asset_id=asset_id,
                                agent="link_inspector",
                                signal="combosquatting",
                                weight=25,
                                floor="high",
                                evidence={
                                    "brand": brand.name,
                                    "token": tok,
                                    "segment": raw_seg,
                                    "domain": decoded_reg,
                                },
                                plain_english=(
                                    f"Combosquatting: uses the name '{tok}' on a site "
                                    f"{brand.name} doesn't own."
                                ),
                            )
                        )
                        return findings

    # 3. Typosquatting: registered domain (minus TLD) within Damerau-Levenshtein <= 2 after homoglyph normalization.
    for brand in brands:
        for dom in brand.domains:
            dom_base = _domain_base_label(dom)
            if len(dom_base) < 4:
                continue
            norm_dom_base = normalize_confusables(dom_base)
            dist = DamerauLevenshtein.distance(norm_base, norm_dom_base)
            if dist <= 2 and decoded_reg != dom.lower():
                findings.append(
                    Finding(
                        asset_id=asset_id,
                        agent="link_inspector",
                        signal="typosquatting",
                        weight=30,
                        floor="high",
                        evidence={
                            "brand": brand.name,
                            "protected_domain": dom,
                            "domain": decoded_reg,
                            "distance": dist,
                        },
                        plain_english=f"Typosquatting: domain closely misspells {dom} ({brand.name}).",
                    )
                )
                return findings

    return findings


def inspect_link_heuristics(asset_id: str, url: str, context: Context) -> list[Finding]:
    """Pure in-memory link heuristics (< 300 ms, zero network I/O)."""
    findings: list[Finding] = []
    raw_url = url.strip()
    lower_url = raw_url.lower()

    if lower_url.startswith(("javascript:", "data:", "vbscript:")):
        scheme = lower_url.split(":", 1)[0]
        findings.append(
            Finding(
                asset_id=asset_id,
                agent="link_inspector",
                signal="dangerous_scheme",
                weight=40,
                floor="critical",
                evidence={"scheme": scheme},
                plain_english=f"Script link: uses dangerous '{scheme}:' code instead of a web address.",
            )
        )
        return findings

    parsed = urlparse(raw_url if "://" in raw_url else f"https://{raw_url}")
    host, reg_domain = extract_host_and_reg_domain(raw_url)
    if not host:
        return findings

    brands = context.protected_brands or list(DEFAULT_PROTECTED_BRANDS)
    findings.extend(_check_brand_impersonation(asset_id, host, reg_domain, brands))

    if reg_domain in URL_SHORTENERS or host in URL_SHORTENERS:
        findings.append(
            Finding(
                asset_id=asset_id,
                agent="link_inspector",
                signal="url_shortener",
                weight=10,
                evidence={"shortener": reg_domain},
                plain_english=f"Hidden behind a shortener ({reg_domain}) that hides the final destination.",
            )
        )

    ext = _EXTRACTOR(host)
    haystack = f"{ext.subdomain}.{ext.domain}/{parsed.path}?{parsed.query}".lower()
    matched_bait = [tok for tok in CREDENTIAL_BAIT_TOKENS if tok in haystack]
    if matched_bait:
        findings.append(
            Finding(
                asset_id=asset_id,
                agent="link_inspector",
                signal="credential_bait_path",
                weight=8,
                evidence={"tokens": matched_bait[:5]},
                plain_english="Credential harvesting: address uses sign-in, verification, or payroll lure words.",
            )
        )

    is_ip = _is_raw_ip(host)
    non_standard_port = parsed.port is not None and parsed.port not in (80, 443)
    if is_ip or non_standard_port:
        reason = "raw IP address" if is_ip else f"unusual port ({parsed.port})"
        findings.append(
            Finding(
                asset_id=asset_id,
                agent="link_inspector",
                signal="raw_ip_or_port",
                weight=12,
                evidence={"host": host, "is_ip": is_ip, "port": parsed.port},
                plain_english=f"Raw IP / odd port: links directly to a {reason} instead of a normal website.",
            )
        )

    suspicious_tlds = {
        t.strip().lower().lstrip(".") for t in (context.suspicious_tlds or DEFAULT_SUSPICIOUS_TLDS)
    }
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld and tld in suspicious_tlds:
        findings.append(
            Finding(
                asset_id=asset_id,
                agent="link_inspector",
                signal="suspicious_tld",
                weight=6,
                evidence={"tld": tld},
                plain_english=f"Uses the '.{tld}' domain ending frequently abused in phishing links.",
            )
        )

    # RFC 2606 .test fixtures are deterministically unresolvable even in heuristics_only mode.
    if host.endswith((".test", ".invalid")):
        findings.append(
            Finding(
                asset_id=asset_id,
                agent="link_inspector",
                signal="unresolvable_domain",
                weight=10,
                evidence={"domain": reg_domain, "reason": "reserved_test_tld"},
                plain_english="Unresolvable domain: this web address does not exist in public DNS.",
            )
        )

    return findings


async def expand_short_url(url: str, config: EngineConfig) -> str | None:
    """Follow up to 5 HEAD redirects under 1.5 s timeout. Never reads page body."""
    current = url
    proxy = config.egress_proxy_url or None
    try:
        async with httpx.AsyncClient(
            timeout=config.shortener_timeout_s,
            proxy=proxy,
            follow_redirects=False,
        ) as client:
            for _ in range(config.shortener_max_redirects):
                resp = await client.head(current)
                location = resp.headers.get("location")
                if resp.status_code in (301, 302, 303, 307, 308) and location:
                    current = str(httpx.URL(current).join(location))
                else:
                    break
        return current if current != url else None
    except httpx.HTTPError:
        return None


async def inspect_link(
    asset: Asset,
    context: Context,
    mode: ScanMode = "full",
    config: EngineConfig | None = None,
) -> tuple[list[Finding], bool]:
    cfg = config or app_config.load_config()
    findings = inspect_link_heuristics(asset.id, asset.value, context)
    intel_pending = False

    if any(f.signal == "dangerous_scheme" for f in findings):
        return findings, False

    target_url = asset.value
    _, orig_reg = extract_host_and_reg_domain(asset.value)

    # Expand shorteners (HEAD only) even when mode is full; skip network if heuristics_only unless mocked.
    if any(f.signal == "url_shortener" for f in findings):
        expanded = await expand_short_url(asset.value, cfg)
        if expanded:
            target_url = expanded
            _, final_reg = extract_host_and_reg_domain(expanded)
            for f in findings:
                if f.signal == "url_shortener":
                    f.plain_english = (
                        f"Hidden behind a shortener: {orig_reg} -> {defang_url(expanded)}"
                    )
                    f.evidence["expanded_defanged"] = defang_url(expanded)
            if final_reg and final_reg != orig_reg:
                findings.append(
                    Finding(
                        asset_id=asset.id,
                        agent="link_inspector",
                        signal="redirect_offsite",
                        weight=8,
                        evidence={
                            "from_domain": orig_reg,
                            "to_domain": final_reg,
                            "via": "redirect",
                        },
                        plain_english=f"Redirect chain: bounces from {orig_reg} to a different site ({final_reg.replace('.', '[.]')}).",
                    )
                )
            extra = inspect_link_heuristics(asset.id, expanded, context)
            for item in extra:
                if item.signal != "url_shortener":
                    item.evidence["via"] = "redirect"
                    findings.append(item)

    if mode == "heuristics_only":
        return findings, False

    host, reg_domain = extract_host_and_reg_domain(target_url)
    skip_dns = (
        not host or _is_raw_ip(host) or host.endswith((".test", ".local", ".localhost", ".invalid"))
    )

    proxy = cfg.egress_proxy_url or None
    async with httpx.AsyncClient(timeout=cfg.intel_deadline_s, proxy=proxy) as client:
        tasks: dict[str, asyncio.Task] = {
            "vt": asyncio.create_task(virustotal.lookup_url(target_url, cfg, client)),
            "gsb": asyncio.create_task(safebrowsing.lookup_url(target_url, cfg, client)),
            "urlscan": asyncio.create_task(urlscan.lookup_domain(reg_domain, cfg, client)),
        }
        if not skip_dns:
            tasks["rdap"] = asyncio.create_task(rdap.lookup_domain_age(reg_domain, cfg, client))
            tasks["doh"] = asyncio.create_task(doh.check_nxdomain(reg_domain, cfg, client))

        done, pending = await asyncio.wait(tasks.values(), timeout=cfg.intel_deadline_s)
        if pending:
            intel_pending = True
            for p in pending:
                p.cancel()

        results: dict[str, object] = {}
        for name, task in tasks.items():
            if task in done and not task.cancelled():
                try:
                    results[name] = task.result()
                except Exception:
                    continue

    rdap_res = results.get("rdap")
    doh_res = results.get("doh")

    if isinstance(rdap_res, rdap.RdapResult) and rdap_res.age_days is not None:
        if rdap_res.age_days < 30:
            weight = 25 if rdap_res.age_days <= 7 else 20
            age_label = (
                "today"
                if rdap_res.age_days == 0
                else ("1 day ago" if rdap_res.age_days == 1 else f"{rdap_res.age_days} days ago")
            )
            findings.append(
                Finding(
                    asset_id=asset.id,
                    agent="link_inspector",
                    signal="new_domain",
                    weight=weight,
                    evidence={
                        "domain": reg_domain,
                        "age_days": rdap_res.age_days,
                        "registered_at": rdap_res.registered_at.isoformat()
                        if rdap_res.registered_at
                        else None,
                    },
                    plain_english=f"Newly registered: created {age_label}.",
                )
            )
    elif (
        isinstance(rdap_res, rdap.RdapResult)
        and rdap_res.status == "unavailable"
        and isinstance(doh_res, doh.DohResult)
        and doh_res.nxdomain
    ):
        findings.append(
            Finding(
                asset_id=asset.id,
                agent="link_inspector",
                signal="unresolvable_domain",
                weight=10,
                evidence={"domain": reg_domain, "rdap": "404", "dns": "NXDOMAIN"},
                plain_english="Unresolvable domain: domain is not registered and does not exist in DNS.",
            )
        )

    strong_sources: list[str] = []
    intel_evidence: dict[str, object] = {}

    vt_res = results.get("vt")
    if isinstance(vt_res, virustotal.VirusTotalResult):
        if vt_res.malicious >= 3:
            strong_sources.append(f"VirusTotal ({vt_res.malicious} vendors)")
            intel_evidence["virustotal"] = {
                "malicious": vt_res.malicious,
                "total": vt_res.total_engines,
            }
        elif 1 <= vt_res.malicious <= 2:
            findings.append(
                Finding(
                    asset_id=asset.id,
                    agent="link_inspector",
                    signal="intel_weak",
                    weight=20,
                    evidence={
                        "virustotal": {"malicious": vt_res.malicious, "total": vt_res.total_engines}
                    },
                    plain_english=f"Suspicious URL: flagged by {vt_res.malicious} security vendor(s) on VirusTotal.",
                )
            )

    gsb_res = results.get("gsb")
    if isinstance(gsb_res, safebrowsing.SafeBrowsingResult) and gsb_res.flagged:
        strong_sources.append("Google Safe Browsing")
        intel_evidence["safebrowsing"] = {"threat_types": list(gsb_res.threat_types)}

    us_res = results.get("urlscan")
    if isinstance(us_res, urlscan.UrlScanResult) and us_res.flagged:
        strong_sources.append("URLScan")
        intel_evidence["urlscan"] = {"score": us_res.score, "categories": list(us_res.categories)}

    if strong_sources:
        findings.append(
            Finding(
                asset_id=asset.id,
                agent="link_inspector",
                signal="intel_hit",
                weight=40,
                floor="critical",
                evidence=intel_evidence,
                plain_english=f"Known-malicious URL: flagged by {', '.join(strong_sources)}.",
            )
        )
    elif intel_pending and findings:
        findings[0].evidence["intel"] = "pending"

    return findings, intel_pending
