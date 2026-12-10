import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';
import { defangUrl, visibleBidiFilename } from '../shared/defang';
import {
  extractLinksFromAdf,
  extractLinksFromConfluenceStorage,
  type AdfNode,
} from './extract';
import {
  hasRelevantChangelogChange,
  hasSkeltoonMarker,
  normalizeUrl,
  SKELTOON_MARKER,
} from './normalize';

test('defangUrl matches shared tests/defang_vectors.json byte-for-byte', () => {
  const vectorsPath = resolve(process.cwd(), 'tests/defang_vectors.json');
  const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8')) as Array<{
    raw: string;
    defanged: string;
  }>;
  assert.ok(vectors.length >= 5);
  for (const v of vectors) {
    assert.equal(defangUrl(v.raw), v.defanged);
  }
});

test('visibleBidiFilename renders RTLO control character explicitly', () => {
  assert.equal(visibleBidiFilename('invoice\u202efdp.exe'), 'invoice⟦RLO⟧fdp.exe');
});

test('normalizeUrl lowercases host and strips tracking params', () => {
  const result = normalizeUrl(
    'https://Micros0ft-Login.SUPPORT/verify?utm_source=email&id=42&fbclid=abc123.',
  );
  assert.equal(result, 'https://micros0ft-login.support/verify?id=42');
});

test('hasRelevantChangelogChange filters out Skeltoon label-only issue updates', () => {
  assert.equal(hasRelevantChangelogChange({ items: [{ field: 'labels' }] }), false);
  assert.equal(hasRelevantChangelogChange({ items: [{ field: 'description' }] }), true);
  assert.equal(hasRelevantChangelogChange({ items: [{ field: 'Attachment' }] }), true);
});

test('extractLinksFromAdf finds link marks, inlineCards, and plain text URLs', () => {
  const adf: AdfNode = {
    type: 'doc',
    content: [
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: 'Verify now',
            marks: [{ type: 'link', attrs: { href: 'https://micros0ft-login.test/verify?utm_medium=mail' } }],
          },
          { type: 'inlineCard', attrs: { url: 'https://bit.ly/demo123' } },
          { type: 'text', text: ' or paste http://198.51.100.10:8080/login' },
        ],
      },
    ],
  };

  const links = extractLinksFromAdf(adf);
  const normalized = links.map((l) => l.normalizedUrl).sort();
  assert.deepEqual(normalized, [
    'http://198.51.100.10:8080/login',
    'https://bit.ly/demo123',
    'https://micros0ft-login.test/verify',
  ]);
});

test('extractLinksFromConfluenceStorage finds href and plain URLs', () => {
  const html = '<p>See <a href="https://acme-hr-portal.test/benefits">portal</a></p>';
  const links = extractLinksFromConfluenceStorage(html);
  assert.equal(links.length, 1);
  assert.equal(links[0]?.normalizedUrl, 'https://acme-hr-portal.test/benefits');
});

test('hasSkeltoonMarker guards against self-trigger loops', () => {
  assert.equal(hasSkeltoonMarker(`Note [${SKELTOON_MARKER}]`), true);
  assert.equal(hasSkeltoonMarker({ text: '⟦link removed by Skeltoon · TH-1042⟧' }), true);
  assert.equal(hasSkeltoonMarker('Regular customer comment'), false);
});
