import { createHash } from 'node:crypto';
export { defangUrl, visibleBidiFilename } from '../shared/defang';

export const SKELTOON_MARKER = 'skeltoon:guarded';

const TRACKING_PARAM_PREFIXES = ['utm_'];
const TRACKING_PARAMS = new Set([
  'fbclid',
  'gclid',
  'dclid',
  'msclkid',
  'mc_cid',
  'mc_eid',
  'igshid',
  'yclid',
  '_hsenc',
  '_hsmi',
]);

export function sha256Hex(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

export function normalizeUrl(raw: string): string {
  const trimmed = raw.trim().replace(/[),.;!?]+$/, '');
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('javascript:') || lower.startsWith('data:') || lower.startsWith('vbscript:')) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`);
    parsed.hostname = parsed.hostname.toLowerCase();
    for (const key of [...parsed.searchParams.keys()]) {
      const k = key.toLowerCase();
      if (TRACKING_PARAMS.has(k) || TRACKING_PARAM_PREFIXES.some((p) => k.startsWith(p))) {
        parsed.searchParams.delete(key);
      }
    }
    return parsed.toString();
  } catch {
    return trimmed;
  }
}

export function hasSkeltoonMarker(input: unknown): boolean {
  if (!input) {
    return false;
  }
  const serialized = typeof input === 'string' ? input : JSON.stringify(input);
  return (
    serialized.includes(SKELTOON_MARKER) ||
    serialized.includes('link removed by Skeltoon') ||
    serialized.includes('⟦link removed by Skeltoon') ||
    serialized.includes('file removed by Skeltoon') ||
    serialized.includes('⟦file removed by Skeltoon')
  );
}

const RELEVANT_CHANGELOG_FIELDS = new Set(['description', 'summary', 'attachment', 'environment']);

export function hasRelevantChangelogChange(
  changelog?: { items?: Array<{ field?: string }> } | null,
): boolean {
  if (!changelog || !Array.isArray(changelog.items) || changelog.items.length === 0) {
    // If event omits changelog, allow inspection to avoid dropping genuine edits.
    return true;
  }
  return changelog.items.some((item) =>
    RELEVANT_CHANGELOG_FIELDS.has((item.field ?? '').trim().toLowerCase()),
  );
}
