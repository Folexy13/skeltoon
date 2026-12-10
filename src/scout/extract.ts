import type { Asset } from '../shared/types';
import { normalizeUrl, sha256Hex } from './normalize';

export interface AdfMark {
  type: string;
  attrs?: Record<string, unknown>;
}

export interface AdfNode {
  type: string;
  text?: string;
  attrs?: Record<string, unknown>;
  marks?: AdfMark[];
  content?: AdfNode[];
}

export interface ExtractedLink {
  rawUrl: string;
  normalizedUrl: string;
  assetId: string;
}

const URL_IN_TEXT_RE = /\b(?:https?:\/\/[^\s<>"'`]+|(?:javascript|data|vbscript):[^\s<>"'`]+)/gi;

function addUrl(raw: string, map: Map<string, ExtractedLink>): void {
  const normalizedUrl = normalizeUrl(raw);
  if (!normalizedUrl) {
    return;
  }
  const assetId = sha256Hex(normalizedUrl);
  if (!map.has(assetId)) {
    map.set(assetId, { rawUrl: raw.trim(), normalizedUrl, assetId });
  }
}

export function extractLinksFromText(text: string): ExtractedLink[] {
  const map = new Map<string, ExtractedLink>();
  const matches = text.match(URL_IN_TEXT_RE);
  if (matches) {
    for (const m of matches) {
      addUrl(m, map);
    }
  }
  return [...map.values()];
}

export function extractLinksFromAdf(node: AdfNode | null | undefined): ExtractedLink[] {
  const map = new Map<string, ExtractedLink>();

  function walk(curr: AdfNode | null | undefined): void {
    if (!curr || typeof curr !== 'object') {
      return;
    }
    if ((curr.type === 'inlineCard' || curr.type === 'blockCard') && typeof curr.attrs?.url === 'string') {
      addUrl(curr.attrs.url, map);
    }
    if (Array.isArray(curr.marks)) {
      for (const mark of curr.marks) {
        if (mark.type === 'link' && typeof mark.attrs?.href === 'string') {
          addUrl(mark.attrs.href, map);
        }
      }
    }
    if (typeof curr.text === 'string') {
      const matches = curr.text.match(URL_IN_TEXT_RE);
      if (matches) {
        for (const m of matches) {
          addUrl(m, map);
        }
      }
    }
    if (Array.isArray(curr.content)) {
      for (const child of curr.content) {
        walk(child);
      }
    }
  }

  walk(node);
  return [...map.values()];
}

export function extractLinksFromConfluenceStorage(html: string): ExtractedLink[] {
  const linkMap = new Map<string, ExtractedLink>();

  const hrefRe = /href\s*=\s*["']([^"']+)["']/gi;
  let match: RegExpExecArray | null;
  while ((match = hrefRe.exec(html)) !== null) {
    if (match[1]) {
      addUrl(match[1], linkMap);
    }
  }

  for (const plain of extractLinksFromText(html.replace(/<[^>]+>/g, ' '))) {
    if (!linkMap.has(plain.assetId)) {
      linkMap.set(plain.assetId, plain);
    }
  }

  return [...linkMap.values()];
}

export function linksToAssets(links: ExtractedLink[]): Asset[] {
  return links.map((l) => ({
    id: l.assetId,
    kind: 'link',
    value: l.normalizedUrl,
  }));
}
