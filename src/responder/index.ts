import api, { route } from '@forge/api';
import { Queue } from '@forge/events';
import { SKELTOON_MARKER } from '../scout/normalize';
import { defangUrl, visibleBidiFilename } from '../shared/defang';
import { logStep } from '../shared/log';
import type {
  Asset,
  AssetVerdict,
  ImpactQueueMessage,
  RuleAction,
  ScanContext,
  Settings,
  Severity,
  ThreatRow,
  ThreatStatus,
} from '../shared/types';
import {
  findExposedStaffInWindow,
  getRecentIssueViews,
  hasActionRun,
  recordActionRun,
  saveThreatExposure,
  storeOriginalUrlSecret,
} from '../store/kvs';
import {
  formatThreatId,
  insertThreatAndFindings,
  updateThreatCheckMs,
  updateThreatSecIssue,
} from '../store/threats';
import { postConfluenceWarningComment } from './confluence';
import {
  addQuarantineLabel,
  applyJiraDefang,
  createSecTicket,
  postJiraAppComment,
  redactRemovedAttachmentInDescription,
  removeJiraAttachment,
} from './jira';
import { postJsmInternalComment } from './jsm';

const impactQueue = new Queue<ImpactQueueMessage>({ key: 'skeltoon-impact' });

export interface HandleVerdictsInput {
  scanId: string;
  verdicts: AssetVerdict[];
  assetsById: Map<string, Asset>;
  rawLinksByAssetId: Map<string, string>;
  context: ScanContext;
  settings: Settings;
  triggerStartedMs: number;
}

function statusForLinkRule(action: RuleAction): ThreatStatus {
  if (action === 'block') return 'blocked';
  return action === 'warn' ? 'warned' : 'logged';
}

function statusForFileRule(action: 'remove' | 'label_only' | 'log'): ThreatStatus {
  if (action === 'remove') return 'quarantined';
  return action === 'label_only' ? 'warned' : 'logged';
}

function shouldExplainImpact(severity: Severity): boolean {
  return severity === 'medium' || severity === 'high' || severity === 'critical';
}

async function runIdempotent(
  threatSeq: number,
  action: string,
  fn: () => Promise<string | void>,
): Promise<void> {
  if (await hasActionRun(threatSeq, action)) {
    return;
  }
  const detail = await fn();
  await recordActionRun({
    threatSeq,
    action,
    actor: 'skeltoon-app',
    at: new Date().toISOString(),
    detail: typeof detail === 'string' ? detail : undefined,
  });
}

export async function handleVerdicts(input: HandleVerdictsInput): Promise<ThreatRow[]> {
  const { scanId, verdicts, assetsById, rawLinksByAssetId, context, settings, triggerStartedMs } =
    input;
  const createdThreats: ThreatRow[] = [];

  for (const verdict of verdicts) {
    if (verdict.severity === 'clean') {
      continue;
    }

    const asset = assetsById.get(verdict.asset_id);
    if (!asset) {
      continue;
    }

    const displayValue =
      asset.kind === 'link' ? defangUrl(asset.value) : visibleBidiFilename(asset.value);

    const linkRule = settings.rules[verdict.severity];
    const fileRule = settings.attachmentRules[verdict.severity];
    const status =
      asset.kind === 'link' ? statusForLinkRule(linkRule) : statusForFileRule(fileRule);

    const inserted = await insertThreatAndFindings(
      {
        createdAt: new Date().toISOString(),
        product: context.product,
        containerKey: context.container_key,
        location: context.location,
        targetId: context.target_account_ids[0] ?? null,
        authorId: context.author_account_id,
        authorExternal: context.author_is_external,
        kind: asset.kind,
        displayValue,
        assetId: asset.id,
        score: verdict.score,
        severity: verdict.severity,
        attackType: verdict.attack_type,
        status,
        checkMs: null,
        secIssueKey: null,
        isDemo: false,
      },
      verdict.findings,
    );

    // Loop guard / idempotency: skip if this exact (container_key, location, asset_id) already exists.
    if (!inserted.created) {
      continue;
    }

    const threatSeq = inserted.seq;
    const threatId = formatThreatId(threatSeq);
    const threatRow: ThreatRow = {
      seq: threatSeq,
      id: threatId,
      createdAt: new Date().toISOString(),
      product: context.product,
      containerKey: context.container_key,
      location: context.location,
      targetId: context.target_account_ids[0] ?? null,
      authorId: context.author_account_id,
      authorExternal: context.author_is_external,
      kind: asset.kind,
      displayValue,
      assetId: asset.id,
      score: verdict.score,
      severity: verdict.severity,
      attackType: verdict.attack_type,
      status,
      checkMs: null,
      secIssueKey: null,
      isDemo: false,
      decidedBy: null,
      decidedAt: null,
    };

    if (asset.kind === 'link') {
      const rawUrl = rawLinksByAssetId.get(asset.id) ?? asset.value;
      await storeOriginalUrlSecret(threatSeq, rawUrl);
    }

    if (context.product === 'jira' || context.product === 'jsm') {
      if (asset.kind === 'link') {
        if (linkRule === 'block') {
          await runIdempotent(threatSeq, 'defang_link', async () =>
            applyJiraDefang(
              context.container_key,
              context.location,
              [{ normalizedUrl: asset.value, threatId }],
              settings,
            ),
          );
          await runIdempotent(threatSeq, 'add_label', async () => {
            await addQuarantineLabel(context.container_key);
          });
        }
        if (linkRule === 'block' || linkRule === 'warn') {
          await runIdempotent(threatSeq, 'app_comment', async () => {
            if (context.product === 'jsm') {
              await postJsmInternalComment(context.container_key, threatRow, verdict.findings);
            } else {
              await postJiraAppComment(context.container_key, threatRow, verdict.findings);
            }
          });
        }
      } else {
        // File masquerading attachment policy (§12: Critical->remove, High->label_only, Medium/Low->log)
        if (fileRule === 'remove' && context.location.startsWith('attachment:')) {
          const attId = context.location.slice('attachment:'.length);
          await runIdempotent(threatSeq, 'remove_attachment', async () => {
            const removed = await removeJiraAttachment(attId);
            if (removed) {
              await redactRemovedAttachmentInDescription(
                context.container_key,
                displayValue,
                threatId,
              );
            }
            return removed ? 'removed' : 'failed';
          });
        }
        if (fileRule === 'remove' || fileRule === 'label_only') {
          await runIdempotent(threatSeq, 'add_label', async () => {
            await addQuarantineLabel(context.container_key);
          });
          await runIdempotent(threatSeq, 'app_comment', async () => {
            if (context.product === 'jsm') {
              await postJsmInternalComment(context.container_key, threatRow, verdict.findings);
            } else {
              await postJiraAppComment(context.container_key, threatRow, verdict.findings);
            }
          });
        }
      }

      if (verdict.severity === 'critical' || verdict.severity === 'high') {
        await runIdempotent(threatSeq, 'sec_ticket', async () => {
          const secKey = await createSecTicket(
            context.container_key,
            threatRow,
            verdict.findings,
            settings,
          );
          if (secKey) {
            threatRow.secIssueKey = secKey;
            await updateThreatSecIssue(threatSeq, secKey);
            return secKey;
          }
          return 'skipped';
        });
      }
    } else if (context.product === 'confluence') {
      if (
        (asset.kind === 'link' && (linkRule === 'block' || linkRule === 'warn')) ||
        (asset.kind === 'file' && (fileRule === 'remove' || fileRule === 'label_only'))
      ) {
        await runIdempotent(threatSeq, 'confluence_comment', async () => {
          await postConfluenceWarningComment(context.container_key, threatRow, verdict.findings);
        });
      }
    }

    // Record true end-to-end check_ms (trigger start -> Responder done) + race-window exposure audit.
    const neutralizedAtMs = Date.now();
    const totalCheckMs = Math.max(1, neutralizedAtMs - triggerStartedMs);
    threatRow.checkMs = totalCheckMs;
    await updateThreatCheckMs(threatSeq, totalCheckMs);

    if (context.product === 'jira' || context.product === 'jsm') {
      const recentViews = await getRecentIssueViews(context.container_key);
      const exposure = findExposedStaffInWindow({
        views: recentViews,
        windowStartMs: triggerStartedMs,
        windowEndMs: neutralizedAtMs,
        authorId: context.author_account_id,
      });
      await saveThreatExposure(threatSeq, exposure);

      if (exposure.exposedStaff.length > 0 && threatRow.secIssueKey) {
        const names = exposure.exposedStaff.map((e) => e.name).join(', ');
        await api.asApp().requestJira(route`/rest/api/3/issue/${threatRow.secIssueKey}/comment`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            body: {
              type: 'doc',
              version: 1,
              content: [
                {
                  type: 'paragraph',
                  content: [
                    {
                      type: 'text',
                      text: `Race-window exposure alert: ${names} viewed ${context.container_key} during the ${(totalCheckMs / 1000).toFixed(2)} s interception window for ${threatId}. Please confirm they did not click or download the item. [${SKELTOON_MARKER}]`,
                    },
                  ],
                },
              ],
            },
          }),
        });
      }
    }

    logStep({
      scanId,
      threatSeq,
      step: 'responder_complete',
      ms: totalCheckMs,
      severity: verdict.severity,
      product: context.product,
      assetKind: asset.kind,
      extra: { attackType: verdict.attack_type, status },
    });

    if (shouldExplainImpact(verdict.severity)) {
      await impactQueue.push({
        body: {
          threatSeq,
          assetId: asset.id,
        },
      });
    }

    createdThreats.push(threatRow);
  }

  return createdThreats;
}
