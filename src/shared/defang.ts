import { domainToUnicode } from 'node:url';

const BIDI_LABELS: Record<string, string> = {
  '\u202a': '⟦LRE⟧',
  '\u202b': '⟦RLE⟧',
  '\u202c': '⟦PDF⟧',
  '\u202d': '⟦LRO⟧',
  '\u202e': '⟦RLO⟧',
  '\u2066': '⟦LRI⟧',
  '\u2067': '⟦RLI⟧',
  '\u2068': '⟦FSI⟧',
  '\u2069': '⟦PDI⟧',
};

/**
 * Must match engine/app/agents/normalize.py::defang_url byte-for-byte
 * across all vectors in tests/defang_vectors.json.
 */
export function defangUrl(raw: string): string {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('javascript:') || lower.startsWith('data:') || lower.startsWith('vbscript:')) {
    const colon = trimmed.indexOf(':');
    return `${trimmed.slice(0, colon)}[:]${trimmed.slice(colon + 1)}`;
  }
  try {
    const hasScheme = trimmed.includes('://');
    const parsed = new URL(hasScheme ? trimmed : `https://${trimmed}`);
    const scheme = parsed.protocol.replace(':', '').toLowerCase().replace(/^http/, 'hxxp');
    const unicodeHost = parsed.hostname.toLowerCase().includes('xn--')
      ? domainToUnicode(parsed.hostname) || parsed.hostname
      : parsed.hostname;
    const defangedHost = unicodeHost.replace(/\./g, '[.]');
    const port = parsed.port ? `:${parsed.port}` : '';
    // Preserve exact path omission when raw URL had no trailing slash after host.
    const rawAfterScheme = (hasScheme ? trimmed.split('://')[1] : trimmed) ?? '';
    const hasExplicitPath = rawAfterScheme.includes('/');
    const pathname = !hasExplicitPath && parsed.pathname === '/' ? '' : parsed.pathname;
    return `${scheme}://${defangedHost}${port}${pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return trimmed.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
  }
}

export function visibleBidiFilename(filename: string): string {
  let out = filename;
  for (const [ch, label] of Object.entries(BIDI_LABELS)) {
    if (out.includes(ch)) {
      out = out.split(ch).join(label);
    }
  }
  return out;
}
