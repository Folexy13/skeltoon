import { isSecurityOperator } from '../shared/authz';
import type { Settings } from '../shared/types';
import { getSettings, saveSettings } from '../store/kvs';

export async function resolveGetSettings(
  accountId: string | undefined,
): Promise<{ settings: Settings; canEdit: boolean; intelConfigured: boolean }> {
  const settings = await getSettings();
  const canEdit = await isSecurityOperator(accountId, settings);
  const intelConfigured = Boolean(
    process.env.VT_API_KEY || process.env.GSB_API_KEY || process.env.URLSCAN_API_KEY,
  );
  return { settings, canEdit, intelConfigured };
}

export async function resolveSaveSettings(
  payload: Settings,
  accountId: string | undefined,
): Promise<Settings> {
  const current = await getSettings();
  const allowed = await isSecurityOperator(accountId, current);
  if (!allowed) {
    throw new Error('Only Jira admins or security group members can change Skeltoon settings.');
  }
  if (!payload || typeof payload !== 'object') {
    throw new Error('Invalid settings payload.');
  }
  return saveSettings(payload);
}
