from __future__ import annotations

import unicodedata
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import idna

_TRACKING_PARAMS: frozenset[str] = frozenset(
    {
        "fbclid",
        "gclid",
        "dclid",
        "msclkid",
        "mc_cid",
        "mc_eid",
        "igshid",
        "yclid",
        "_hsenc",
        "_hsmi",
    }
)

_HOMOGLYPH_MAP: tuple[tuple[str, str], ...] = (
    ("rn", "m"),
    ("vv", "w"),
    ("0", "o"),
    ("1", "l"),
    ("3", "e"),
    ("5", "s"),
    # Cyrillic / Greek confusable skeleton entries (UTS #39 core)
    ("\u0430", "a"),
    ("\u0435", "e"),
    ("\u043e", "o"),
    ("\u0440", "p"),
    ("\u0441", "c"),
    ("\u0443", "y"),
    ("\u0445", "x"),
    ("\u0456", "i"),
    ("\u0455", "s"),
    ("\u04cf", "l"),
    ("\u03b1", "a"),
    ("\u03bf", "o"),
    ("\u03c1", "p"),
    ("\u03b5", "e"),
    ("\u03b9", "i"),
)

_BIDI_LABELS: dict[str, str] = {
    "\u202a": "⟦LRE⟧",
    "\u202b": "⟦RLE⟧",
    "\u202c": "⟦PDF⟧",
    "\u202d": "⟦LRO⟧",
    "\u202e": "⟦RLO⟧",
    "\u2066": "⟦LRI⟧",
    "\u2067": "⟦RLI⟧",
    "\u2068": "⟦FSI⟧",
    "\u2069": "⟦PDI⟧",
}


def normalize_confusables(text: str) -> str:
    out = unicodedata.normalize("NFKC", text).lower()
    for src, dst in _HOMOGLYPH_MAP:
        out = out.replace(src, dst)
    return out


def normalize_filename(filename: str) -> str:
    return unicodedata.normalize("NFKC", filename).strip().rstrip(". ")


def visible_bidi_filename(filename: str) -> str:
    out = filename
    for ch, token in _BIDI_LABELS.items():
        out = out.replace(ch, token)
    return out


def has_bidi_control(filename: str) -> bool:
    return any(ch in filename for ch in _BIDI_LABELS)


def normalize_url(raw: str) -> str:
    trimmed = raw.strip().rstrip("),.;!?")
    lower = trimmed.lower()
    if lower.startswith(("javascript:", "data:", "vbscript:")):
        return trimmed
    parsed = urlparse(trimmed if "://" in trimmed else f"https://{trimmed}")
    host = (parsed.hostname or "").lower()
    if not host:
        return trimmed
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    filtered_q = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in _TRACKING_PARAMS and not k.lower().startswith("utm_")
    ]
    return urlunparse(
        (
            parsed.scheme.lower(),
            netloc,
            parsed.path or "/",
            parsed.params,
            urlencode(filtered_q),
            parsed.fragment,
        )
    )


def defang_url(raw: str) -> str:
    """Must match src/shared/defang.ts byte-for-byte on tests/defang_vectors.json."""
    trimmed = raw.strip()
    lower = trimmed.lower()
    if lower.startswith(("javascript:", "data:", "vbscript:")):
        scheme, rest = trimmed.split(":", 1)
        return f"{scheme}[:]{rest}"
    parsed = urlparse(trimmed if "://" in trimmed else f"https://{trimmed}")
    host = parsed.hostname or ""
    if not host:
        return trimmed.replace("http", "hxxp", 1).replace(".", "[.]")
    try:
        unicode_host = idna.decode(host) if "xn--" in host.lower() else host
    except idna.IDNAError:
        unicode_host = host
    scheme = parsed.scheme.lower()
    if scheme.startswith("http"):
        scheme = "hxxp" + scheme[4:]
    defanged_host = unicode_host.replace(".", "[.]")
    port = f":{parsed.port}" if parsed.port else ""
    path = parsed.path or ""
    query = f"?{parsed.query}" if parsed.query else ""
    frag = f"#{parsed.fragment}" if parsed.fragment else ""
    return f"{scheme}://{defanged_host}{port}{path}{query}{frag}"
