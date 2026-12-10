import { useCallback, useEffect, useState } from 'react';
import { apiClient, navigateToGlobalRoute } from '../api/bridge';
import { IssueBanner, IssueSecurityCard } from '../components/IssueWidgets';
import { ErrorState, Skeleton } from '../components/States';
import type { IssueSecurityPayload } from '../types';

function useIssueSecurity(issueKey?: string) {
  const [data, setData] = useState<IssueSecurityPayload | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await apiClient.getIssueSecurity(issueKey);
      setData(res);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load issue security state');
    }
  }, [issueKey]);

  useEffect(() => {
    void load();
  }, [load]);

  return { data, error, reload: load };
}

export function IssueBannerView({ issueKey }: { issueKey?: string }) {
  const { data, error, reload } = useIssueSecurity(issueKey);

  if (error) {
    return <ErrorState message={error} onRetry={() => void reload()} />;
  }
  if (!data) {
    return <Skeleton size="md" />;
  }
  return (
    <IssueBanner
      data={data}
      onOpenReport={(id, kind) =>
        void navigateToGlobalRoute(kind === 'file' ? `/held/${id}` : `/threats/${id}`)
      }
    />
  );
}

export function IssueContextView({ issueKey }: { issueKey?: string }) {
  const { data, error, reload } = useIssueSecurity(issueKey);

  if (error) {
    return <ErrorState message={error} onRetry={() => void reload()} />;
  }
  if (!data) {
    return <Skeleton size="lg" />;
  }
  return (
    <IssueSecurityCard
      data={data}
      onOpenReport={(id, kind) =>
        void navigateToGlobalRoute(kind === 'file' ? `/held/${id}` : `/threats/${id}`)
      }
    />
  );
}
