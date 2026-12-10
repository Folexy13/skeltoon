import type { ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { LayoutDashboard, Shield, SlidersHorizontal, Sparkles } from 'lucide-react';
import { notify, openSkeltoonRovo } from '../api/bridge';

export function AppShell({
  children,
  activeSourcesCount = 3,
}: {
  children: ReactNode;
  activeSourcesCount?: number;
}) {
  const location = useLocation();

  async function handleAskRovo() {
    try {
      await openSkeltoonRovo();
    } catch (err) {
      notify(
        'Open Rovo and ask Skeltoon',
        err instanceof Error ? err.message : 'Open Rovo Chat from the top bar and select Skeltoon.',
        'info',
      );
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Skeltoon navigation">
        <div className="sidebar-brand">
          <div className="sidebar-logo">
            <Shield size={18} color="#7C8CFF" />
          </div>
          <div>
            <div className="sidebar-brand-title">Skeltoon</div>
            <div className="sidebar-status">
              <span className="sidebar-live-dot" />
              Watching {activeSourcesCount} sources
            </div>
          </div>
        </div>

        <nav className="sidebar-nav">
          <Link
            to="/"
            className={`sidebar-link ${location.pathname === '/' || location.pathname.startsWith('/threats/') ? 'active' : ''}`}
          >
            <LayoutDashboard size={16} />
            Command dashboard
          </Link>
          <Link
            to="/settings"
            className={`sidebar-link ${location.pathname === '/settings' ? 'active' : ''}`}
          >
            <SlidersHorizontal size={16} />
            Sources &amp; rules
          </Link>
        </nav>

        <button type="button" className="sidebar-rovo-btn" onClick={() => void handleAskRovo()}>
          <Sparkles size={16} />
          Ask Skeltoon
        </button>
      </aside>

      <main className="main-area">{children}</main>
    </div>
  );
}
