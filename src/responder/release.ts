import api, { route } from '@forge/api';
import { SKELTOON_MARKER } from '../scout/normalize';
import type { ThreatDetail } from '../shared/types';
import {
  getSettings,
  readOriginalUrlSecret,
  recordActionRun,
  saveSettings,
} from '../store/kvs';
import { updateThreatDecision } from '../store/threats';

function extractDomainFromDisplay(displayValue: string): string | null {
  const refanged = displayValue.replace(/^hxxp/i, 'http').replaceAll('[.]', '.');
  try {
    const u = new URL(refanged);
    return u.hostname.toLowerCase();
  } catch {
    return null;
  }
}

export async function releaseThreatAsSafe(threat: ThreatDetail, actorAccountId: string): Promise<void> {
  const settings = await getSettings();

  if (threat.kind === 'link') {
    const domain = extractDomainFromDisplay(threat.displayValue);
    if (domain && !settings.allowlistedDomains.includes(domain)) {
      settings.allowlistedDomains = [...settings.allowlistedDomains, domain];
      await saveSettings(settings);
    }
  } else if (threat.assetId && !settings.allowlistedHashes.includes(threat.assetId)) {
    settings.allowlistedHashes = [...settings.allowlistedHashes, threat.assetId];
    await saveSettings(settings);
  }

  await updateThreatDecision(threat.seq, 'released', actorAccountId);

  if (threat.product === 'jira' || threat.product === 'jsm') {
    const originalUrl = threat.kind === 'link' ? await readOriginalUrlSecret(threat.seq) : undefined;
    const message =
      threat.kind === 'link' && originalUrl
        ? `Security approved ${threat.id} as safe. Restored link: ${originalUrl}`
        : `Security approved ${threat.id} (${threat.displayValue}) as safe. Deleted attachments cannot be restored; please ask the uploader to re-upload the file.`;

    const isJsm = threat.product === 'jsm';
    if (isJsm) {
      await api.asApp().requestJira(route`/rest/servicedeskapi/request/${threat.containerKey}/comment`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          body: `${message} [${SKELTOON_MARKER}]`,
          public: false,
        }),
      });
    } else {
      await api.asApp().requestJira(route`/rest/api/3/issue/${threat.containerKey}/comment`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          body: {
            type: 'doc',
            version: 1,
            content: [{ type: 'paragraph', content: [{ type: 'text', text: `${message} [${SKELTOON_MARKER}]` }] }],
          },
        }),
      });
    }
  }

  await recordActionRun({
    threatSeq: threat.seq,
    action: 'release',
    actor: actorAccountId,
    at: new Date().toISOString(),
  });
}
