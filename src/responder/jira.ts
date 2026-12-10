import api, { route } from '@forge/api';
import type { AdfNode } from '../scout/extract';
import { normalizeUrl, SKELTOON_MARKER } from '../scout/normalize';
import type { Finding, Settings, ThreatRow } from '../shared/types';

export interface LinkReplacement {
  normalizedUrl: string;
  threatId: string;
}

export function defangLinksInAdf(
  node: AdfNode,
  replacements: LinkReplacement[],
): { doc: AdfNode; changed: boolean } {
  const byNorm = new Map(replacements.map((r) => [r.normalizedUrl, r.threatId]));
  let changed = false;

  function transform(curr: AdfNode): AdfNode {
    if ((curr.type === 'inlineCard' || curr.type === 'blockCard') && typeof curr.attrs?.url === 'string') {
      const threatId = byNorm.get(normalizeUrl(curr.attrs.url));
      if (threatId) {
        changed = true;
        return {
          type: 'text',
          text: `⟦link removed by Skeltoon · ${threatId}⟧`,
        };
      }
    }

    if (curr.type === 'text') {
      const linkMark = curr.marks?.find(
        (m) => m.type === 'link' && typeof m.attrs?.href === 'string',
      );
      if (linkMark && typeof linkMark.attrs?.href === 'string') {
        const threatId = byNorm.get(normalizeUrl(linkMark.attrs.href));
        if (threatId) {
          changed = true;
          const remainingMarks = (curr.marks ?? []).filter((m) => m.type !== 'link');
          return {
            type: 'text',
            text: `⟦link removed by Skeltoon · ${threatId}⟧`,
            ...(remainingMarks.length ? { marks: remainingMarks } : {}),
          };
        }
      }

      if (typeof curr.text === 'string') {
        let nextText = curr.text;
        for (const [normUrl, threatId] of byNorm.entries()) {
          const matches =
            nextText.match(/\b(?:https?:\/\/[^\s<>"'`]+|(?:javascript|data|vbscript):[^\s<>"'`]+)/gi) ??
            [];
          for (const raw of matches) {
            if (normalizeUrl(raw) === normUrl) {
              nextText = nextText.replace(raw, `⟦link removed by Skeltoon · ${threatId}⟧`);
              changed = true;
            }
          }
        }
        if (nextText !== curr.text) {
          return { ...curr, text: nextText };
        }
      }
    }

    if (Array.isArray(curr.content)) {
      return {
        ...curr,
        content: curr.content.map((child) => transform(child)),
      };
    }

    return curr;
  }

  return { doc: transform(node), changed };
}

export async function applyJiraDefang(
  issueKey: string,
  location: string,
  replacements: LinkReplacement[],
  settings: Settings,
): Promise<'redacted' | 'restricted' | 'unchanged'> {
  if (location.startsWith('comment:')) {
    const commentId = location.slice('comment:'.length);
    const getResp = await api
      .asApp()
      .requestJira(route`/rest/api/3/issue/${issueKey}/comment/${commentId}`);
    if (!getResp.ok) {
      return 'unchanged';
    }
    const comment = (await getResp.json()) as { body?: AdfNode };
    if (!comment.body || typeof comment.body !== 'object') {
      return 'unchanged';
    }
    const { doc, changed } = defangLinksInAdf(comment.body, replacements);
    if (!changed) {
      return 'unchanged';
    }
    const putResp = await api
      .asApp()
      .requestJira(route`/rest/api/3/issue/${issueKey}/comment/${commentId}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ body: doc }),
      });

    if (putResp.ok) {
      return 'redacted';
    }

    // V8 fallback: restrict comment visibility to security group if cross-user edit is blocked.
    if (settings.securityGroup) {
      const restrictResp = await api
        .asApp()
        .requestJira(route`/rest/api/3/issue/${issueKey}/comment/${commentId}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            visibility: { type: 'group', value: settings.securityGroup },
          }),
        });
      if (restrictResp.ok) {
        return 'restricted';
      }
    }
    return 'unchanged';
  }

  if (location === 'description') {
    const getResp = await api
      .asApp()
      .requestJira(route`/rest/api/3/issue/${issueKey}?fields=description`);
    if (!getResp.ok) {
      return 'unchanged';
    }
    const issue = (await getResp.json()) as { fields?: { description?: AdfNode } };
    if (!issue.fields?.description || typeof issue.fields.description !== 'object') {
      return 'unchanged';
    }
    const { doc, changed } = defangLinksInAdf(issue.fields.description, replacements);
    if (!changed) {
      return 'unchanged';
    }
    const putResp = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fields: { description: doc } }),
    });
    return putResp.ok ? 'redacted' : 'unchanged';
  }

  return 'unchanged';
}

export async function addQuarantineLabel(issueKey: string): Promise<void> {
  await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      update: {
        labels: [{ add: 'skeltoon-quarantined' }],
      },
    }),
  });
}

export async function removeJiraAttachment(attachmentId: string): Promise<boolean> {
  const resp = await api
    .asApp()
    .requestJira(route`/rest/api/3/attachment/${attachmentId}`, {
      method: 'DELETE',
    });
  return resp.ok || resp.status === 404;
}

export function replaceRemovedAttachmentInAdf(
  node: AdfNode,
  params: { filename: string; threatId: string; removeAllMedia: boolean },
): { doc: AdfNode; changed: boolean } {
  let changed = false;

  function matchesMedia(n: AdfNode): boolean {
    if (n.type === 'media') {
      if (params.removeAllMedia) return true;
      const alt = typeof n.attrs?.alt === 'string' ? n.attrs.alt : '';
      return alt.toLowerCase() === params.filename.toLowerCase();
    }
    if (Array.isArray(n.content)) {
      return n.content.some(matchesMedia);
    }
    return false;
  }

  function transform(curr: AdfNode): AdfNode {
    if ((curr.type === 'mediaSingle' || curr.type === 'mediaGroup') && matchesMedia(curr)) {
      changed = true;
      return {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: `⟦file removed by Skeltoon · ${params.threatId} (${params.filename})⟧`,
          },
        ],
      };
    }
    if (Array.isArray(curr.content)) {
      return {
        ...curr,
        content: curr.content.map(transform),
      };
    }
    return curr;
  }

  return { doc: transform(node), changed };
}

export async function redactRemovedAttachmentInDescription(
  issueKey: string,
  filename: string,
  threatId: string,
): Promise<boolean> {
  const resp = await api
    .asApp()
    .requestJira(route`/rest/api/3/issue/${issueKey}?fields=description,attachment`);
  if (!resp.ok) {
    return false;
  }
  const issue = (await resp.json()) as {
    fields?: { description?: AdfNode; attachment?: unknown[] };
  };
  if (!issue.fields?.description || typeof issue.fields.description !== 'object') {
    return false;
  }
  const remainingCount = Array.isArray(issue.fields.attachment)
    ? issue.fields.attachment.length
    : 0;
  const { doc, changed } = replaceRemovedAttachmentInAdf(issue.fields.description, {
    filename,
    threatId,
    removeAllMedia: remainingCount === 0,
  });
  if (!changed) {
    return false;
  }
  const putResp = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields: { description: doc } }),
  });
  return putResp.ok;
}

export async function postJiraAppComment(
  issueKey: string,
  threat: ThreatRow,
  findings: Finding[],
): Promise<void> {
  const topReasons = findings.slice(0, 3).map((f) => f.plain_english);
  const routeSuffix = threat.kind === 'file' ? `/held/${threat.id}` : `/threats/${threat.id}`;
  const summaryLine =
    threat.kind === 'file'
      ? `Skeltoon held back file "${threat.displayValue}" (${threat.severity.toUpperCase()} · ${threat.score.toFixed(1)}/10).`
      : `Skeltoon blocked link ${threat.displayValue} (${threat.severity.toUpperCase()} · ${threat.score.toFixed(1)}/10).`;

  const body = {
    type: 'doc',
    version: 1,
    content: [
      {
        type: 'paragraph',
        content: [{ type: 'text', text: summaryLine, marks: [{ type: 'strong' }] }],
      },
      {
        type: 'bulletList',
        content: (topReasons.length ? topReasons : ['Flagged by Skeltoon deterministic checks.']).map(
          (reason) => ({
            type: 'listItem',
            content: [{ type: 'paragraph', content: [{ type: 'text', text: reason }] }],
          }),
        ),
      },
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: `Threat ID: ${threat.id} · Open Skeltoon (${routeSuffix}) · [${SKELTOON_MARKER}]`,
          },
        ],
      },
    ],
  };

  await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ body }),
  });
}

export async function createSecTicket(
  sourceIssueKey: string,
  threat: ThreatRow,
  findings: Finding[],
  settings: Settings,
): Promise<string | null> {
  if (!settings.secProjectKey) {
    return null;
  }

  const reasons = findings.map((f) => `- [${f.signal}] ${f.plain_english}`).join('\n');
  const fields: Record<string, unknown> = {
    project: { key: settings.secProjectKey },
    issuetype: { name: 'Task' },
    summary: `[Skeltoon · ${threat.severity.toUpperCase()}] ${threat.id} intercepted on ${sourceIssueKey}`,
    labels: ['skeltoon-alert', `severity-${threat.severity}`],
    description: {
      type: 'doc',
      version: 1,
      content: [
        {
          type: 'paragraph',
          content: [
            {
              type: 'text',
              text: `Skeltoon intercepted a ${threat.severity} ${threat.kind} (${threat.displayValue}) on ${sourceIssueKey}. Attack: ${threat.attackType}. Score: ${threat.score.toFixed(1)}/10.`,
            },
          ],
        },
        {
          type: 'paragraph',
          content: [
            {
              type: 'text',
              text: `${reasons || 'No additional signals recorded.'}\n[${SKELTOON_MARKER}]`,
            },
          ],
        },
      ],
    },
  };

  if (settings.headOfSecurityAccountId) {
    fields.assignee = { id: settings.headOfSecurityAccountId };
  }

  const createResp = await api.asApp().requestJira(route`/rest/api/3/issue`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fields }),
  });
  if (!createResp.ok) {
    return null;
  }
  const created = (await createResp.json()) as { key?: string };
  const secKey = created.key ?? null;

  if (secKey && sourceIssueKey && sourceIssueKey !== secKey) {
    await api.asApp().requestJira(route`/rest/api/3/issueLink`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        type: { name: 'Relates' },
        inwardIssue: { key: secKey },
        outwardIssue: { key: sourceIssueKey },
      }),
    });
  }

  return secKey;
}
