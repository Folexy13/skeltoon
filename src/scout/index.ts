import { randomUUID } from 'node:crypto';
import api, { assumeTrustedRoute, route } from '@forge/api';
import { handleVerdicts } from '../responder/index';
import { callEngineScan } from '../shared/engine-client';
import { enrichVerdictsWithIntel } from '../shared/intel';
import { logStep } from '../shared/log';
import type { Asset, AssetVerdict, Product, ScanContext, ScanRequest } from '../shared/types';
import { getSettings, recordIssueView } from '../store/kvs';
import { findExistingThreatSeq } from '../store/threats';
import { resolveAuthorExternal, resolveTargetAccountId } from './author';
import { cacheFreshVerdicts, partitionCachedAssets } from './dedupe';
import {
  extractLinksFromAdf,
  extractLinksFromConfluenceStorage,
  extractLinksFromText,
  linksToAssets,
  type AdfNode,
  type ExtractedLink,
} from './extract';
import { hasRelevantChangelogChange, hasSkeltoonMarker, sha256Hex } from './normalize';

interface JiraAttachmentMeta {
  id?: string;
  filename?: string;
  mimeType?: string;
  size?: number;
  author?: { accountId?: string; accountType?: string } | null;
}

interface ForgeTriggerEvent {
  eventType?: string;
  selfGenerated?: boolean;
  timestamp?: string | number;
  user?: { accountId?: string; displayName?: string; accountType?: string };
  changelog?: { items?: Array<{ field?: string; to?: string | null; toString?: string | null }> };
  issue?: {
    key?: string;
    id?: string;
    fields?: {
      summary?: string;
      description?: AdfNode | string | null;
      attachment?: JiraAttachmentMeta[];
      assignee?: { accountId?: string } | null;
      reporter?: { accountId?: string; accountType?: string } | null;
      project?: { projectTypeKey?: string; key?: string } | null;
    };
  };
  comment?: {
    id?: string;
    body?: AdfNode | string | null;
    author?: { accountId?: string; accountType?: string } | null;
  };
  attachment?: JiraAttachmentMeta;
  content?: {
    id?: string;
    title?: string;
    space?: { key?: string };
    body?: { storage?: { value?: string } };
  };
  accountId?: string;
  atlassianId?: string;
}

const HEAD_LIMIT_BYTES = 64 * 1024;
const MAX_HASH_SIZE_BYTES = 25 * 1024 * 1024;

async function fetchJiraAttachmentHeadAndHash(
  attachmentId: string,
  declaredSize?: number,
): Promise<{
  sha256: string | null;
  head_b64: string;
  size: number;
} | null> {
  const skipHash = typeof declaredSize === 'number' && declaredSize > MAX_HASH_SIZE_BYTES;
  const headers: Record<string, string> = skipHash ? { Range: 'bytes=0-65535' } : {};
  const resp = await api
    .asApp()
    .requestJira(route`/rest/api/3/attachment/content/${attachmentId}`, { headers });
  if (!resp.ok) {
    return null;
  }
  const buf = Buffer.from(await resp.arrayBuffer());
  const head = buf.subarray(0, HEAD_LIMIT_BYTES);
  const sha256 = skipHash || buf.length > MAX_HASH_SIZE_BYTES ? null : sha256Hex(buf);
  return {
    sha256,
    head_b64: head.toString('base64'),
    size: declaredSize ?? buf.length,
  };
}

async function fetchConfluenceAttachmentHeadAndHash(
  contentId: string,
  attachmentId: string,
): Promise<{
  sha256: string | null;
  head_b64: string;
  size: number;
} | null> {
  const resp = await api
    .asApp()
    .requestConfluence(
      assumeTrustedRoute(
        `/wiki/rest/api/content/${encodeURIComponent(contentId)}/child/attachment/${encodeURIComponent(attachmentId)}/download`,
      ),
    );
  if (!resp.ok) {
    return null;
  }
  const buf = Buffer.from(await resp.arrayBuffer());
  const head = buf.subarray(0, HEAD_LIMIT_BYTES);
  const sha256 = buf.length > MAX_HASH_SIZE_BYTES ? null : sha256Hex(buf);
  return {
    sha256,
    head_b64: head.toString('base64'),
    size: buf.length,
  };
}

async function scanJiraAttachment(params: {
  attachment: JiraAttachmentMeta;
  issueKey: string;
  product: Product;
  targetId: string | null;
  fallbackAuthorId: string;
  fallbackAuthorType: string | null;
  triggerStartedMs: number;
}): Promise<void> {
  const settings = await getSettings();
  if (!settings.checks.files || !params.attachment.id) {
    return;
  }
  const attId = String(params.attachment.id);
  const filename = params.attachment.filename ?? 'attachment';
  const location = `attachment:${attId}`;

  const authorId = params.attachment.author?.accountId ?? params.fallbackAuthorId;
  const authorType = params.attachment.author?.accountType ?? params.fallbackAuthorType;
  const { isApp, isExternal } = await resolveAuthorExternal(authorId, authorType);
  if (isApp) {
    return;
  }

  const fetched = await fetchJiraAttachmentHeadAndHash(attId, params.attachment.size);
  const assetId = fetched?.sha256 ?? sha256Hex(`${params.issueKey}:${location}:${filename}`);

  const asset: Asset = {
    id: assetId,
    kind: 'file',
    value: filename,
    mime: params.attachment.mimeType ?? null,
    size: fetched?.size ?? params.attachment.size ?? null,
    sha256: fetched?.sha256 ?? null,
    head_b64: fetched?.head_b64 ?? null,
  };

  const context: ScanContext = {
    product: params.product,
    container_key: params.issueKey,
    location,
    author_account_id: authorId,
    author_is_external: isExternal,
    target_account_ids: params.targetId ? [params.targetId] : [],
    protected_brands: settings.protectedBrands,
    allowlisted_domains: settings.allowlistedDomains,
    allowlisted_hashes: settings.allowlistedHashes,
    suspicious_tlds: settings.suspiciousTlds,
  };

  await executeScanAndRespond([asset], new Map(), context, params.triggerStartedMs);
}

async function inspectJiraEvent(event: ForgeTriggerEvent, triggerStartedMs: number): Promise<void> {
  if (event.selfGenerated) {
    return;
  }

  const settings = await getSettings();
  let issueKey = event.issue?.key;

  // avi:jira:created:attachment omits event.issue; attachments added to issues also emit
  // avi:jira:created:issue / avi:jira:updated:issue (handled below with full issue context).
  if (!issueKey && event.issue?.id) {
    const resp = await api
      .asApp()
      .requestJira(route`/rest/api/3/issue/${event.issue.id}?fields=project,assignee,reporter`);
    if (resp.ok) {
      const fetched = (await resp.json()) as { key?: string };
      issueKey = fetched.key;
    }
  }
  if (!issueKey) {
    return;
  }

  // Record staff ticket views for race-window exposure auditing (avi:jira:viewed:issue).
  if (event.eventType === 'avi:jira:viewed:issue') {
    const viewerId = event.user?.accountId ?? event.atlassianId;
    if (!viewerId || event.user?.accountType === 'app') {
      return;
    }
    const { isApp } = await resolveAuthorExternal(viewerId, event.user?.accountType ?? null);
    if (isApp) {
      return;
    }
    const viewedAtMs = Number(event.timestamp) || Date.now();
    await recordIssueView(issueKey, {
      accountId: viewerId,
      name: event.user?.displayName ?? viewerId,
      viewedAtMs,
    });
    return;
  }

  if (
    event.eventType === 'avi:jira:updated:issue' &&
    !hasRelevantChangelogChange(event.changelog)
  ) {
    return;
  }

  const isJsm = event.issue?.fields?.project?.projectTypeKey === 'service_desk';
  const product: Product = isJsm ? 'jsm' : 'jira';
  if ((product === 'jira' && !settings.sources.jira) || (product === 'jsm' && !settings.sources.jsm)) {
    return;
  }

  const authorId =
    event.comment?.author?.accountId ??
    event.attachment?.author?.accountId ??
    event.atlassianId ??
    event.issue?.fields?.reporter?.accountId ??
    event.accountId ??
    'unknown';
  const eventAuthorType =
    event.comment?.author?.accountType ??
    event.attachment?.author?.accountType ??
    event.issue?.fields?.reporter?.accountType ??
    null;

  const { isApp, isExternal } = await resolveAuthorExternal(authorId, eventAuthorType);
  if (isApp) {
    return;
  }

  const targetId = await resolveTargetAccountId({
    assigneeId: event.issue?.fields?.assignee?.accountId,
    projectKey: event.issue?.fields?.project?.key ?? issueKey.split('-')[0],
    authorId,
  });

  if (event.eventType === 'avi:jira:created:attachment' && event.attachment?.id) {
    await scanJiraAttachment({
      attachment: event.attachment,
      issueKey,
      product,
      targetId,
      fallbackAuthorId: authorId,
      fallbackAuthorType: eventAuthorType,
      triggerStartedMs,
    });
    return;
  }

  if (event.eventType === 'avi:jira:commented:issue' && event.comment?.id) {
    if (!settings.checks.links) {
      return;
    }
    const location = `comment:${event.comment.id}`;
    let body = event.comment.body;
    if (!body) {
      const commentResp = await api
        .asApp()
        .requestJira(route`/rest/api/3/issue/${issueKey}/comment/${event.comment.id}`);
      if (commentResp.ok) {
        const fetched = (await commentResp.json()) as { body?: AdfNode | string };
        body = fetched.body;
      }
    }
    if (hasSkeltoonMarker(body)) {
      return;
    }
    const links: ExtractedLink[] =
      typeof body === 'string'
        ? extractLinksFromText(body)
        : extractLinksFromAdf(body as AdfNode);
    if (links.length === 0) {
      return;
    }
    const rawLinksByAssetId = new Map(links.map((l) => [l.assetId, l.rawUrl]));
    const context: ScanContext = {
      product,
      container_key: issueKey,
      location,
      author_account_id: authorId,
      author_is_external: isExternal,
      target_account_ids: targetId ? [targetId] : [],
      protected_brands: settings.protectedBrands,
      allowlisted_domains: settings.allowlistedDomains,
      allowlisted_hashes: settings.allowlistedHashes,
      suspicious_tlds: settings.suspiciousTlds,
    };
    await executeScanAndRespond(linksToAssets(links), rawLinksByAssetId, context, triggerStartedMs);
    return;
  }

  // avi:jira:created:issue or avi:jira:updated:issue: inspect BOTH description/summary links AND attachments.
  let desc = event.issue?.fields?.description;
  let summary = event.issue?.fields?.summary ?? '';
  let attachments = event.issue?.fields?.attachment;

  const issueResp = await api
    .asApp()
    .requestJira(route`/rest/api/3/issue/${issueKey}?fields=description,summary,attachment`);
  if (issueResp.ok) {
    const fetched = (await issueResp.json()) as {
      fields?: {
        description?: AdfNode | string;
        summary?: string;
        attachment?: JiraAttachmentMeta[];
      };
    };
    desc = fetched.fields?.description ?? desc;
    summary = fetched.fields?.summary ?? summary;
    attachments = fetched.fields?.attachment ?? attachments;
  }

  // 1. Scan newly added or existing attachments on this issue (deduped by uq_threat_location).
  if (settings.checks.files && Array.isArray(attachments) && attachments.length > 0) {
    const changedAttIds = new Set(
      (event.changelog?.items ?? [])
        .filter((i) => (i.field ?? '').toLowerCase() === 'attachment' && i.to)
        .map((i) => String(i.to)),
    );
    const toInspect =
      event.eventType === 'avi:jira:updated:issue' && changedAttIds.size > 0
        ? attachments.filter((a) => a.id && changedAttIds.has(String(a.id)))
        : attachments;

    for (const att of toInspect) {
      await scanJiraAttachment({
        attachment: att,
        issueKey,
        product,
        targetId,
        fallbackAuthorId: authorId,
        fallbackAuthorType: eventAuthorType,
        triggerStartedMs,
      });
    }
  }

  // 2. Scan description & summary links.
  if (settings.checks.links && !hasSkeltoonMarker(desc)) {
    const links: ExtractedLink[] = [
      ...(typeof desc === 'string'
        ? extractLinksFromText(desc)
        : extractLinksFromAdf(desc as AdfNode)),
      ...extractLinksFromText(summary),
    ];
    if (links.length > 0) {
      const rawLinksByAssetId = new Map(links.map((l) => [l.assetId, l.rawUrl]));
      const context: ScanContext = {
        product,
        container_key: issueKey,
        location: 'description',
        author_account_id: authorId,
        author_is_external: isExternal,
        target_account_ids: targetId ? [targetId] : [],
        protected_brands: settings.protectedBrands,
        allowlisted_domains: settings.allowlistedDomains,
        allowlisted_hashes: settings.allowlistedHashes,
        suspicious_tlds: settings.suspiciousTlds,
      };
      await executeScanAndRespond(linksToAssets(links), rawLinksByAssetId, context, triggerStartedMs);
    }
  }
}

async function inspectConfluenceEvent(
  event: ForgeTriggerEvent,
  triggerStartedMs: number,
): Promise<void> {
  if (event.selfGenerated) {
    return;
  }

  const settings = await getSettings();
  if (!settings.sources.confluence) {
    return;
  }
  const contentId = event.content?.id;
  if (!contentId) {
    return;
  }

  const { isApp, isExternal } = await resolveAuthorExternal(event.accountId, null);
  if (isApp) {
    return;
  }

  const assets: Asset[] = [];
  const rawLinksByAssetId = new Map<string, string>();
  let location =
    event.eventType === 'avi:confluence:created:comment' ? `comment:${contentId}` : 'page';

  if (event.eventType === 'avi:confluence:created:attachment' && event.attachment?.id) {
    if (!settings.checks.files) {
      return;
    }
    const filename = event.attachment.filename ?? 'attachment';
    location = `attachment:${event.attachment.id}`;
    const fetched = await fetchConfluenceAttachmentHeadAndHash(contentId, event.attachment.id);
    const assetId = fetched?.sha256 ?? sha256Hex(`${contentId}:${location}:${filename}`);
    assets.push({
      id: assetId,
      kind: 'file',
      value: filename,
      mime: event.attachment.mimeType ?? null,
      size: fetched?.size ?? event.attachment.size ?? null,
      sha256: fetched?.sha256 ?? null,
      head_b64: fetched?.head_b64 ?? null,
    });
  } else {
    if (!settings.checks.links) {
      return;
    }
    let storageHtml = event.content?.body?.storage?.value ?? '';
    if (!storageHtml) {
      const resp = await api
        .asApp()
        .requestConfluence(
          assumeTrustedRoute(
            `/wiki/rest/api/content/${encodeURIComponent(contentId)}?expand=body.storage`,
          ),
        );
      if (resp.ok) {
        const data = (await resp.json()) as { body?: { storage?: { value?: string } } };
        storageHtml = data.body?.storage?.value ?? '';
      }
    }
    if (!storageHtml || hasSkeltoonMarker(storageHtml)) {
      return;
    }
    const links = extractLinksFromConfluenceStorage(storageHtml);
    for (const l of links) {
      rawLinksByAssetId.set(l.assetId, l.rawUrl);
    }
    assets.push(...linksToAssets(links));
  }

  if (assets.length === 0) {
    return;
  }

  const context: ScanContext = {
    product: 'confluence',
    container_key: contentId,
    location,
    author_account_id: event.accountId ?? 'unknown',
    author_is_external: isExternal,
    target_account_ids: [],
    protected_brands: settings.protectedBrands,
    allowlisted_domains: settings.allowlistedDomains,
    allowlisted_hashes: settings.allowlistedHashes,
    suspicious_tlds: settings.suspiciousTlds,
  };

  await executeScanAndRespond(assets, rawLinksByAssetId, context, triggerStartedMs);
}

async function executeScanAndRespond(
  assets: Asset[],
  rawLinksByAssetId: Map<string, string>,
  context: ScanContext,
  triggerStartedMs: number,
): Promise<void> {
  const settings = await getSettings();
  const scanId = randomUUID();

  const freshAssets: Asset[] = [];
  for (const a of assets) {
    const existing = await findExistingThreatSeq(context.container_key, context.location, a.id);
    if (existing === null) {
      freshAssets.push(a);
    }
  }
  if (freshAssets.length === 0) {
    return;
  }

  const { cached, toScan } = await partitionCachedAssets(freshAssets);
  const allVerdicts: AssetVerdict[] = [...cached.values()];

  if (toScan.length > 0) {
    for (let i = 0; i < toScan.length; i += 20) {
      const batch = toScan.slice(i, i + 20);
      const req: ScanRequest = {
        scan_id: scanId,
        assets: batch,
        context,
        mode: settings.mode,
      };
      const response = await callEngineScan(req);
      const enriched = await enrichVerdictsWithIntel({
        scanId,
        product: context.product,
        mode: settings.mode,
        authorIsExternal: context.author_is_external,
        assets: batch,
        verdicts: response.verdicts,
      });
      await cacheFreshVerdicts(enriched);
      allVerdicts.push(...enriched);
    }
  }

  logStep({
    scanId,
    step: 'scout_scan_done',
    ms: Date.now() - triggerStartedMs,
    product: context.product,
    assetKind: freshAssets[0]?.kind ?? 'link',
    extra: { assetCount: freshAssets.length, cachedCount: cached.size },
  });

  const assetsById = new Map(freshAssets.map((a) => [a.id, a]));
  await handleVerdicts({
    scanId,
    verdicts: allVerdicts,
    assetsById,
    rawLinksByAssetId,
    context,
    settings,
    triggerStartedMs,
  });
}

export async function handler(event: ForgeTriggerEvent): Promise<void> {
  const triggerStartedMs = Date.now();
  const eventType = event.eventType ?? '';
  if (eventType.startsWith('avi:confluence:')) {
    await inspectConfluenceEvent(event, triggerStartedMs);
    return;
  }
  await inspectJiraEvent(event, triggerStartedMs);
}
