from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re

import httpx

from app import config as app_config
from app.agents.normalize import has_bidi_control, normalize_filename, visible_bidi_filename
from app.config import EngineConfig
from app.intel import virustotal
from app.models import Asset, Context, Finding, ScanMode

DECOY_EXTENSIONS: frozenset[str] = frozenset(
    {
        "jpg",
        "jpeg",
        "png",
        "gif",
        "bmp",
        "webp",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "txt",
        "csv",
        "zip",
    }
)

DANGEROUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        # Windows
        "exe",
        "scr",
        "com",
        "pif",
        "bat",
        "cmd",
        "ps1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "wsf",
        "hta",
        "lnk",
        "msi",
        "iso",
        "img",
        "cpl",
        "jar",
        # macOS & Linux
        "sh",
        "command",
        "dmg",
        "pkg",
        "app",
        "desktop",
        "run",
        "py",
        # Cross-platform browser phishing
        "html",
        "htm",
    }
)

_MACHO_MAGICS: tuple[bytes, ...] = (
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
)
_LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00"
_OLE_MAGIC = b"\xd0\xcf\x11\xe0"

_PADDED_EXT_RE = re.compile(
    r"\.([a-z0-9]{2,5})([ ._\u00a0]{5,})\.([a-z0-9]{2,5})$",
    re.IGNORECASE,
)

_EXT_TO_FAMILY: dict[str, str] = {
    "jpg": "jpeg",
    "jpeg": "jpeg",
    "png": "png",
    "gif": "gif",
    "bmp": "bmp",
    "webp": "webp",
    "pdf": "pdf",
    "docx": "ooxml",
    "xlsx": "ooxml",
    "pptx": "ooxml",
    "doc": "ole",
    "xls": "ole",
    "ppt": "ole",
    "zip": "zip",
    "txt": "text",
    "csv": "text",
}


def detect_magic_kind(head: bytes) -> tuple[str, str]:
    """Classify first 64 KB into executable/script vs benign file families."""
    if not head:
        return "empty", "empty file"
    if head.startswith(b"MZ"):
        return "executable", "Windows program (MZ)"
    if head.startswith(b"\x7fELF"):
        return "executable", "Linux executable (ELF)"
    if head[:4] in _MACHO_MAGICS:
        return "executable", "macOS executable (Mach-O)"
    if head.startswith(_LNK_MAGIC):
        return "executable", "Windows shortcut (LNK)"
    if head.startswith(b"#!"):
        return "executable", "Shell script (#!)"
    if b"<hta:" in head[:1024].lower():
        return "executable", "HTML Application (HTA)"

    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg", "JPEG image"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "PNG image"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif", "GIF image"
    if head.startswith(b"BM"):
        return "bmp", "BMP image"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp", "WebP image"
    if head.startswith(b"%PDF-"):
        return "pdf", "PDF document"
    if head.startswith(_OLE_MAGIC):
        return "ole", "Legacy Office document (OLE)"
    if head.startswith(b"PK\x03\x04"):
        # Distinguish OOXML (.docx/.xlsx/.pptx) from plain ZIP
        if b"[Content_Types].xml" in head[:4096]:
            return "ooxml", "Office document (OOXML)"
        return "zip", "ZIP archive"

    stripped_lower = head[:1024].lstrip().lower()
    if stripped_lower.startswith(b"<svg") or (
        stripped_lower.startswith(b"<?xml") and b"<svg" in stripped_lower
    ):
        return "svg", "SVG vector image"

    sample = head[:512]
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
    if sample and printable / len(sample) > 0.85:
        return "text", "Plain text"
    return "unknown", "Binary data"


def _claims_image_or_document(final_ext: str, earlier_exts: set[str], mime: str | None) -> bool:
    if final_ext in DECOY_EXTENSIONS or bool(earlier_exts & DECOY_EXTENSIONS):
        return True
    m = (mime or "").lower()
    return m.startswith(("image/", "text/")) or any(
        tok in m for tok in ("pdf", "word", "excel", "powerpoint", "officedocument", "msword")
    )


async def inspect_file(
    asset: Asset,
    context: Context,
    mode: ScanMode = "full",
    config: EngineConfig | None = None,
) -> tuple[list[Finding], bool]:
    """v3 Masquerading-only File Inspector (all attachments; first 64 KB + SHA-256)."""
    cfg = config or app_config.load_config()
    findings: list[Finding] = []
    intel_pending = False

    raw_name = os.path.basename(asset.value)
    norm_name = normalize_filename(raw_name)
    visible_name = visible_bidi_filename(raw_name)

    # 1. RTLO / Bidi control character spoofing
    has_rtlo = has_bidi_control(raw_name)
    if has_rtlo:
        findings.append(
            Finding(
                asset_id=asset.id,
                agent="file_inspector",
                signal="rtlo_spoof",
                weight=40,
                floor="critical",
                evidence={"filename": visible_name, "trick": "Right-to-left override"},
                plain_english=(
                    f"Masquerading (RTLO): '{visible_name}' uses hidden direction characters to reverse its real extension."
                ),
            )
        )

    # Strip bidi chars for extension analysis
    clean_for_ext = re.sub(r"[\u202a-\u202e\u2066-\u2069]", "", norm_name)
    lower_name = clean_for_ext.lower()
    raw_parts = [p.strip() for p in lower_name.split(".") if p.strip()]
    final_ext = raw_parts[-1] if len(raw_parts) >= 2 else ""
    earlier_exts = set(raw_parts[1:-1]) if len(raw_parts) >= 3 else set()

    # 2. Padded extension (e.g. photo.jpg       .exe)
    padded_match = _PADDED_EXT_RE.search(clean_for_ext)
    is_padded = False
    if padded_match:
        decoy_ext = padded_match.group(1).lower()
        real_ext = padded_match.group(3).lower()
        if decoy_ext in DECOY_EXTENSIONS and real_ext in DANGEROUS_EXTENSIONS:
            is_padded = True
            findings.append(
                Finding(
                    asset_id=asset.id,
                    agent="file_inspector",
                    signal="padded_extension",
                    weight=20,
                    floor="high",
                    evidence={
                        "filename": visible_name,
                        "decoy_ext": decoy_ext,
                        "real_ext": real_ext,
                        "padding_len": len(padded_match.group(2)),
                    },
                    plain_english=(
                        f"Masquerading (hidden extension): spaces hide the real '.{real_ext}' ending after '.{decoy_ext}'."
                    ),
                )
            )

    # 3. Double extension (decoy extension followed by dangerous final extension)
    is_double_ext = final_ext in DANGEROUS_EXTENSIONS and bool(earlier_exts & DECOY_EXTENSIONS)
    if is_double_ext:
        decoy = sorted(earlier_exts & DECOY_EXTENSIONS)[0]
        findings.append(
            Finding(
                asset_id=asset.id,
                agent="file_inspector",
                signal="double_extension",
                weight=40,
                floor="critical",
                evidence={
                    "filename": visible_name,
                    "decoy_ext": decoy,
                    "real_ext": final_ext,
                    "trick": "Double extension",
                },
                plain_english=(
                    f"Masquerading (double extension): looks like a '.{decoy}' file but actually ends in '.{final_ext}'."
                ),
            )
        )

    # 4. Magic-byte inspection (first 64 KB only)
    head = base64.b64decode(asset.head_b64)[:65536] if asset.head_b64 else b""
    is_exec_disguised = False
    if head:
        detected_family, detected_desc = detect_magic_kind(head)
        claims_benign = _claims_image_or_document(final_ext, earlier_exts, asset.mime)

        if detected_family == "svg" or final_ext == "svg":
            svg_lower = head.decode("utf-8", errors="ignore").lower()
            svg_hits: list[str] = []
            if "<script" in svg_lower:
                svg_hits.append("<script> tag")
            if re.search(r"\bon[a-z]+\s*=", svg_lower):
                svg_hits.append("inline event handler")
            if "javascript:" in svg_lower:
                svg_hits.append("javascript: URI")
            if "<foreignobject" in svg_lower:
                svg_hits.append("<foreignObject>")
            if svg_hits:
                findings.append(
                    Finding(
                        asset_id=asset.id,
                        agent="file_inspector",
                        signal="svg_script",
                        weight=40,
                        floor="critical",
                        evidence={
                            "filename": visible_name,
                            "detected_type": "SVG image with embedded JavaScript",
                            "issues": svg_hits,
                            "trick": "Active SVG script",
                        },
                        plain_english=(
                            "Active SVG image: looks like a picture but contains embedded JavaScript "
                            "that runs in the browser when opened."
                        ),
                    )
                )

        if detected_family == "executable" and claims_benign:
            is_exec_disguised = True
            findings.append(
                Finding(
                    asset_id=asset.id,
                    agent="file_inspector",
                    signal="exec_disguised",
                    weight=40,
                    floor="critical",
                    evidence={
                        "filename": visible_name,
                        "detected_type": detected_desc,
                        "declared_mime": asset.mime,
                        "trick": "Disguised program",
                    },
                    plain_english=(
                        f"Masquerading (disguised executable): file claims to be an image or document "
                        f"but starts with {detected_desc} bytes."
                    ),
                )
            )
        elif final_ext in _EXT_TO_FAMILY:
            expected_family = _EXT_TO_FAMILY[final_ext]
            if detected_family != expected_family and detected_family != "executable":
                # Harmless type mismatch (e.g. PNG saved as .jpg, text/EICAR saved as .jpg, OLE saved as .docx)
                findings.append(
                    Finding(
                        asset_id=asset.id,
                        agent="file_inspector",
                        signal="type_mismatch_benign",
                        weight=5,
                        evidence={
                            "filename": visible_name,
                            "expected_family": expected_family,
                            "detected_family": detected_family,
                            "detected_type": detected_desc,
                        },
                        plain_english=(
                            f"File extension '.{final_ext}' does not match its contents ({detected_desc})."
                        ),
                    )
                )

    # 5. Plain dangerous attachment (no disguise: e.g. setup.exe, or RTLO + .exe)
    if (
        final_ext in DANGEROUS_EXTENSIONS
        and not is_double_ext
        and not is_padded
        and not is_exec_disguised
    ):
        findings.append(
            Finding(
                asset_id=asset.id,
                agent="file_inspector",
                signal="dangerous_type_plain",
                weight=25,
                floor="medium",
                evidence={"filename": visible_name, "extension": final_ext},
                plain_english=f"Executable attachment: '.{final_ext}' files can run programs if opened.",
            )
        )

    # 6. Hash-only VirusTotal intel (never upload customer bytes)
    digest = (asset.sha256 or (hashlib.sha256(head).hexdigest() if head else "")).strip().lower()
    if mode == "full" and len(digest) == 64 and cfg.vt_api_key:
        proxy = cfg.egress_proxy_url or None
        async with httpx.AsyncClient(timeout=cfg.intel_deadline_s, proxy=proxy) as client:
            task = asyncio.create_task(virustotal.lookup_file_hash(digest, cfg, client))
            done, pending = await asyncio.wait({task}, timeout=cfg.intel_deadline_s)
            if pending:
                intel_pending = True
                task.cancel()
            elif task in done and not task.cancelled():
                vt_res = task.result()
                if isinstance(vt_res, virustotal.VirusTotalResult):
                    if vt_res.malicious >= 3:
                        findings.append(
                            Finding(
                                asset_id=asset.id,
                                agent="file_inspector",
                                signal="hash_intel_hit",
                                weight=40,
                                floor="critical",
                                evidence={
                                    "sha256": digest,
                                    "malicious": vt_res.malicious,
                                    "total": vt_res.total_engines,
                                },
                                plain_english=(
                                    f"Known-malicious file: SHA-256 fingerprint flagged by "
                                    f"{vt_res.malicious} security vendors."
                                ),
                            )
                        )
                    elif 1 <= vt_res.malicious <= 2:
                        findings.append(
                            Finding(
                                asset_id=asset.id,
                                agent="file_inspector",
                                signal="hash_intel_weak",
                                weight=20,
                                evidence={
                                    "sha256": digest,
                                    "malicious": vt_res.malicious,
                                    "total": vt_res.total_engines,
                                },
                                plain_english=(
                                    f"Suspicious file: SHA-256 fingerprint flagged by "
                                    f"{vt_res.malicious} security vendor(s)."
                                ),
                            )
                        )

    return findings, intel_pending
