import { createSecTicket } from '../responder/jira';
import { releaseThreatAsSafe } from '../responder/release';
import { isSecurityOperator } from '../shared/authz';
import type { ThreatDetail } from '../shared/types';
import { getSettings, getThreatExposure, recordActionRun } from '../store/kvs';
import {
  getThreatById,
  parseThreatSeq,
  updateThreatDecision,
  updateThreatSecIssue,
} from '../store/threats';

export async function resolveGetThreat(
  payload: { id?: string },
  accountId: string | undefined,
): Promise<ThreatDetail> {
  const id = (payload?.id ?? '').trim().toUpperCase();
  if (!id) {
    throw new Error('Threat ID is required');
  }
  const settings = await getSettings();
  const canDecide = await isSecurityOperator(accountId, settings);
  const threat = await getThreatById(id, canDecide);
  if (!threat) {
    throw new Error(`Threat ${id} not found`);
  }
  const exposure = await getThreatExposure(threat.seq);
  return { ...threat, exposure };
}

export async function resolveDecideThreat(
  payload: { id?: string; action?: 'keep' | 'release' | 'open_sec' },
  accountId: string | undefined,
): Promise<ThreatDetail> {
  const settings = await getSettings();
  const allowed = await isSecurityOperator(accountId, settings);
  if (!allowed || !accountId) {
    throw new Error('Only Jira admins or security group members can decide on threats.');
  }

  const id = (payload?.id ?? '').trim().toUpperCase();
  const action = payload?.action;
  if (!id || !action) {
    throw new Error('Threat ID and decision action are required.');
  }

  const threat = await getThreatById(id, true);
  if (!threat) {
    throw new Error(`Threat ${id} not found`);
  }

  if (action === 'keep') {
    await updateThreatDecision(
      threat.seq,
      threat.kind === 'file' ? 'quarantined' : 'blocked',
      accountId,
    );
    await recordActionRun({
      threatSeq: threat.seq,
      action: 'decision_keep',
      actor: accountId,
      at: new Date().toISOString(),
    });
  } else if (action === 'release') {
    await releaseThreatAsSafe(threat, accountId);
  } else if (action === 'open_sec') {
    if (!threat.secIssueKey) {
      const secKey = await createSecTicket(
        threat.containerKey,
        threat,
        threat.findings,
        settings,
      );
      if (secKey) {
        await updateThreatSecIssue(threat.seq, secKey);
      }
    }
    await recordActionRun({
      threatSeq: threat.seq,
      action: 'decision_open_sec',
      actor: accountId,
      at: new Date().toISOString(),
    });
  }

  const updated = await getThreatById(threat.seq, true);
  if (!updated) {
    throw new Error(`Threat ${id} not found after update`);
  }
  return updated;
}

export async function resolveReportFalsePositive(
  payload: { id?: string; note?: string },
  accountId: string | undefined,
): Promise<void> {
  const seq = parseThreatSeq(payload?.id ?? '');
  if (seq === null) {
    throw new Error('Valid Threat ID is required');
  }
  await recordActionRun({
    threatSeq: seq,
    action: 'false_positive_report',
    actor: accountId ?? 'staff',
    at: new Date().toISOString(),
    detail: payload.note?.slice(0, 400),
  });
}

export async function resolveRequestReview(
  payload: { id?: string },
  accountId: string | undefined,
): Promise<void> {
  const seq = parseThreatSeq(payload?.id ?? '');
  if (seq === null) {
    throw new Error('Valid Threat ID is required');
  }
  const threat = await getThreatById(seq, false);
  const settings = await getSettings();
  if (threat && !threat.secIssueKey) {
    const secKey = await createSecTicket(threat.containerKey, threat, threat.findings, settings);
    if (secKey) {
      await updateThreatSecIssue(seq, secKey);
    }
  }
  await recordActionRun({
    threatSeq: seq,
    action: 'staff_review_requested',
    actor: accountId ?? 'staff',
    at: new Date().toISOString(),
  });
}
