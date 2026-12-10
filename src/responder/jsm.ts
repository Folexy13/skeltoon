import api, { route } from '@forge/api';
import { SKELTOON_MARKER } from '../scout/normalize';
import type { Finding, ThreatRow } from '../shared/types';

/**
 * Post an INTERNAL comment on a JSM service request so external/malicious requesters
 * never see detection details (implementation.md §5.8 & V9).
 */
export async function postJsmInternalComment(
  issueKey: string,
  threat: ThreatRow,
  findings: Finding[],
): Promise<boolean> {
  const topReasons = findings
    .slice(0, 3)
    .map((f) => `- ${f.plain_english}`)
    .join('\n');
  const routeSuffix = threat.kind === 'file' ? `/held/${threat.id}` : `/threats/${threat.id}`;
  const headline =
    threat.kind === 'file'
      ? `Skeltoon held back file "${threat.displayValue}" (${threat.severity.toUpperCase()} · ${threat.score.toFixed(1)}/10).`
      : `Skeltoon blocked link ${threat.displayValue} (${threat.severity.toUpperCase()} · ${threat.score.toFixed(1)}/10).`;

  const plainBody = [
    headline,
    topReasons || '- Flagged by Skeltoon deterministic checks.',
    `Threat ID: ${threat.id} · View report in Skeltoon (${routeSuffix}) · [${SKELTOON_MARKER}]`,
  ].join('\n');

  // Primary V9 path: JSM Service Desk API with public: false
  const sdResp = await api
    .asApp()
    .requestJira(route`/rest/servicedeskapi/request/${issueKey}/comment`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        body: plainBody,
        public: false,
      }),
    });

  if (sdResp.ok) {
    return true;
  }

  // Fallback V9 path: Jira comment with sd.public.comment property set internal: true
  const fallbackResp = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      body: {
        type: 'doc',
        version: 1,
        content: [
          {
            type: 'paragraph',
            content: [{ type: 'text', text: plainBody }],
          },
        ],
      },
      properties: [{ key: 'sd.public.comment', value: { internal: true } }],
    }),
  });

  return fallbackResp.ok;
}
