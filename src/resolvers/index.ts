import Resolver from '@forge/resolver';
import type { ResolverResult, Settings, TimeRange } from '../shared/types';
import { resolveGetDashboard, resolveGetIssueSecurity } from './dashboard';
import { resolveGetSettings, resolveSaveSettings } from './settings';
import {
  resolveDecideThreat,
  resolveGetThreat,
  resolveReportFalsePositive,
  resolveRequestReview,
} from './threats';

async function wrap<T>(fn: () => Promise<T>): Promise<ResolverResult<T>> {
  try {
    const data = await fn();
    return { ok: true, data };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unexpected Skeltoon error';
    const code = message.toLowerCase().includes('only jira admins')
      ? 'FORBIDDEN'
      : message.toLowerCase().includes('not found')
        ? 'NOT_FOUND'
        : 'INTERNAL_ERROR';
    return { ok: false, error: { code, message } };
  }
}

const resolver = new Resolver();

resolver.define<{ range?: TimeRange }>('getDashboard', ({ payload }) =>
  wrap(() => resolveGetDashboard(payload ?? {})),
);

resolver.define<{ id: string }>('getThreat', ({ payload, context }) =>
  wrap(() => resolveGetThreat(payload ?? {}, context.accountId)),
);

resolver.define<{ id: string; action: 'keep' | 'release' | 'open_sec' }>(
  'decideThreat',
  ({ payload, context }) => wrap(() => resolveDecideThreat(payload ?? {}, context.accountId)),
);

resolver.define<{ issueKey?: string }>('getIssueSecurity', ({ payload, context }) => {
  const keyFromContext = (context.extension as { issue?: { key?: string } } | undefined)?.issue?.key;
  return wrap(() => resolveGetIssueSecurity({ issueKey: payload?.issueKey ?? keyFromContext }));
});

resolver.define('getSettings', ({ context }) =>
  wrap(() => resolveGetSettings(context.accountId)),
);

resolver.define<Settings>('saveSettings', ({ payload, context }) =>
  wrap(() => resolveSaveSettings(payload, context.accountId)),
);

resolver.define<{ id: string; note?: string }>('reportFalsePositive', ({ payload, context }) =>
  wrap(() => resolveReportFalsePositive(payload ?? {}, context.accountId)),
);

resolver.define<{ id: string }>('requestReview', ({ payload, context }) =>
  wrap(() => resolveRequestReview(payload ?? {}, context.accountId)),
);

export const handler = resolver.getDefinitions();
