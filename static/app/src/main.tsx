import '@fontsource/inter/latin-400.css';
import '@fontsource/inter/latin-500.css';
import '@fontsource/inter/latin-600.css';
import '@fontsource/inter/latin-700.css';
import '@fontsource/jetbrains-mono/latin-400.css';
import '@fontsource/jetbrains-mono/latin-500.css';
import '@fontsource/space-grotesk/latin-600.css';
import '@fontsource/space-grotesk/latin-700.css';
import './styles.css';

import { Component, type ErrorInfo, type ReactNode, useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  createPath,
  MemoryRouter,
  NavigationType,
  Route,
  Router,
  Routes,
  type Navigator,
  type To,
} from 'react-router-dom';
import { view } from '@forge/bridge';
import { SetupPage } from './admin/Setup';
import {
  enableAtlassianTheme,
  getRuntimeContext,
  type AppRuntimeContext,
} from './api/bridge';
import { AppShell } from './components/AppShell';
import { ErrorState, Skeleton } from './components/States';
import { IssueBannerView, IssueContextView } from './panels/IssuePanelViews';
import { ConceptBlockedPage } from './routes/ConceptBlocked';
import { Dashboard } from './routes/Dashboard';
import { HeldPage } from './routes/Held';
import { ThreatDetailPage } from './routes/ThreatDetail';

type ForgeHistory = Awaited<ReturnType<typeof view.createHistory>>;

class AppErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  override state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  override componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('skeltoon_ui_error', error, info.componentStack);
  }

  override render() {
    if (this.state.error) {
      return (
        <div className="page-pad">
          <ErrorState
            message={this.state.error.message}
            onRetry={() => this.setState({ error: null })}
          />
        </div>
      );
    }
    return this.props.children;
  }
}

function toNavType(action: string | undefined): NavigationType {
  if (action === 'REPLACE') return NavigationType.Replace;
  if (action === 'POP') return NavigationType.Pop;
  return NavigationType.Push;
}

function toHrefString(to: To): string {
  return typeof to === 'string' ? to : createPath(to);
}

function normalizeLocation(loc: ForgeHistory['location'] | undefined) {
  const pathname = loc?.pathname && loc.pathname.startsWith('/') ? loc.pathname : '/';
  return {
    pathname,
    search: loc?.search ?? '',
    hash: loc?.hash ?? '',
    state: loc?.state ?? null,
    key: loc?.key ?? 'default',
  };
}

function GlobalPageApp({ timeZone }: { timeZone?: string }) {
  const [forgeHistory, setForgeHistory] = useState<ForgeHistory | null>(null);
  const [navState, setNavState] = useState<{
    action: NavigationType;
    location: ReturnType<typeof normalizeLocation>;
  } | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let cancelled = false;
    let unlisten: (() => void) | undefined;

    const timer = window.setTimeout(() => {
      if (!cancelled) {
        setReady(true);
      }
    }, 3000);

    (async () => {
      try {
        const h = await view.createHistory();
        if (cancelled) return;
        setForgeHistory(h);
        setNavState({
          action: toNavType(h.action),
          location: normalizeLocation(h.location),
        });
        const maybeUnlisten = await Promise.resolve(
          h.listen((location, action) => {
            if (!cancelled) {
              setNavState({
                action: toNavType(action),
                location: normalizeLocation(location),
              });
            }
          }),
        );
        if (typeof maybeUnlisten === 'function') {
          unlisten = maybeUnlisten;
        }
      } catch {
        // Fall back to MemoryRouter if history bridge is unavailable.
      } finally {
        window.clearTimeout(timer);
        if (!cancelled) {
          setReady(true);
        }
      }
    })();

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      if (unlisten) unlisten();
    };
  }, []);

  // Synchronous Navigator adapter so React Router v7 <Link> never receives a Promise from createHref.
  const navigatorAdapter = useMemo<Navigator | null>(() => {
    if (!forgeHistory) return null;
    return {
      createHref: toHrefString,
      push: (to, state) => {
        const path = toHrefString(to);
        void forgeHistory.push(path, state);
      },
      replace: (to, state) => {
        const path = toHrefString(to);
        void forgeHistory.replace(path, state);
      },
      go: (delta) => {
        void forgeHistory.go(delta);
      },
    };
  }, [forgeHistory]);

  if (!ready) {
    return (
      <div className="page-pad">
        <Skeleton size="2xl" />
      </div>
    );
  }

  const routes = (
    <AppShell>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/threats/:id" element={<ThreatDetailPage timeZone={timeZone} />} />
        <Route path="/held/:id" element={<HeldPage />} />
        <Route path="/concept/blocked/:id" element={<ConceptBlockedPage />} />
        <Route path="/settings" element={<SetupPage />} />
        <Route path="*" element={<Dashboard />} />
      </Routes>
    </AppShell>
  );

  if (navigatorAdapter && navState) {
    return (
      <Router
        navigator={navigatorAdapter}
        navigationType={navState.action}
        location={navState.location}
      >
        {routes}
      </Router>
    );
  }

  return <MemoryRouter>{routes}</MemoryRouter>;
}

function Root() {
  const [ctx, setCtx] = useState<AppRuntimeContext | null>(null);

  useEffect(() => {
    void enableAtlassianTheme();
    getRuntimeContext()
      .then(setCtx)
      .catch(() => {
        setCtx({ moduleKey: 'skeltoon-home' });
      });
  }, []);

  if (!ctx) {
    return (
      <div className="page-pad">
        <Skeleton size="md" />
      </div>
    );
  }

  switch (ctx.moduleKey) {
    case 'skeltoon-admin':
      return (
        <main className="main-area">
          <SetupPage />
        </main>
      );
    case 'skeltoon-issue-banner':
      return <IssueBannerView issueKey={ctx.issueKey} />;
    case 'skeltoon-issue-context':
      return <IssueContextView issueKey={ctx.issueKey} />;
    default:
      return <GlobalPageApp timeZone={ctx.timeZone} />;
  }
}

createRoot(document.getElementById('root')!).render(
  <AppErrorBoundary>
    <Root />
  </AppErrorBoundary>,
);
