import assert from 'node:assert/strict';
import test from 'node:test';
import type { AdfNode } from '../scout/extract';
import { defangLinksInAdf, replaceRemovedAttachmentInAdf } from './jira';

test('defangLinksInAdf replaces link mark, inlineCard, and raw URL text cleanly', () => {
  const adf: AdfNode = {
    type: 'doc',
    content: [
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: 'Click here',
            marks: [{ type: 'link', attrs: { href: 'https://micros0ft-login.test/verify?utm_source=x' } }],
          },
          { type: 'inlineCard', attrs: { url: 'https://micros0ft-login.test/verify' } },
          { type: 'text', text: ' Safe link: https://www.atlassian.com' },
        ],
      },
    ],
  };

  const { doc, changed } = defangLinksInAdf(adf, [
    { normalizedUrl: 'https://micros0ft-login.test/verify', threatId: 'TH-1042' },
  ]);

  assert.equal(changed, true);
  const children = doc.content?.[0]?.content ?? [];
  assert.equal(children[0]?.text, '⟦link removed by Skeltoon · TH-1042⟧');
  assert.equal(children[0]?.marks, undefined);
  assert.equal(children[1]?.type, 'text');
  assert.equal(children[1]?.text, '⟦link removed by Skeltoon · TH-1042⟧');
  assert.equal(children[2]?.text, ' Safe link: https://www.atlassian.com');
});

test('replaceRemovedAttachmentInAdf replaces embedded mediaSingle placeholder', () => {
  const adf: AdfNode = {
    type: 'doc',
    content: [
      {
        type: 'mediaSingle',
        content: [
          { type: 'media', attrs: { type: 'file', id: 'uuid-1', alt: 'office_photo_2026.jpg' } },
        ],
      },
    ],
  };

  const { doc, changed } = replaceRemovedAttachmentInAdf(adf, {
    filename: 'office_photo_2026.jpg',
    threatId: 'TH-60001',
    removeAllMedia: false,
  });

  assert.equal(changed, true);
  assert.equal(doc.content?.[0]?.type, 'paragraph');
  assert.equal(
    doc.content?.[0]?.content?.[0]?.text,
    '⟦file removed by Skeltoon · TH-60001 (office_photo_2026.jpg)⟧',
  );
});
