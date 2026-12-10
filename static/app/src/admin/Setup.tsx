import { useCallback, useEffect, useState } from 'react';
import { Save } from 'lucide-react';
import { apiClient, notify } from '../api/bridge';
import { AttachmentRuleRow, RuleRow, SourceCard } from '../components/AdminControls';
import { ErrorState, Skeleton } from '../components/States';
import type { Settings } from '../types';

export function SetupPage() {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [initialJson, setInitialJson] = useState('');
  const [canEdit, setCanEdit] = useState(false);
  const [intelConfigured, setIntelConfigured] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [companyDomainText, setCompanyDomainText] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiClient.getSettings();
      setSettings(res.settings);
      setInitialJson(JSON.stringify(res.settings));
      setCanEdit(res.canEdit);
      setIntelConfigured(res.intelConfigured);
      const firstBrand = res.settings.protectedBrands[0];
      setCompanyDomainText(firstBrand ? firstBrand.domains.join(', ') : '');
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load settings');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const dirty = settings ? JSON.stringify(settings) !== initialJson : false;

  function updateField<K extends keyof Settings>(key: K, value: Settings[K]) {
    setSettings((prev) => (prev ? { ...prev, [key]: value } : prev));
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!settings) return;
    if (!settings.secProjectKey.trim()) {
      notify('Validation error', 'Security project key is required (e.g. SEC).', 'warning');
      return;
    }
    setSaving(true);
    try {
      const saved = await apiClient.saveSettings(settings);
      setSettings(saved);
      setInitialJson(JSON.stringify(saved));
      notify('Settings saved', 'Skeltoon rules and sources have been updated.', 'success');
    } catch (err) {
      notify('Save failed', err instanceof Error ? err.message : 'Could not save settings.', 'error');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="setup-wrap stack-lg">
      <header className="row-between">
        <div>
          <h1 className="h1-lg">Sources &amp; protection rules</h1>
          <p className="subtitle">
            Choose what Skeltoon monitors, how links and masqueraded attachments are handled, and who receives alerts.
          </p>
        </div>
        {!intelConfigured && (
          <span className="status-pill status-pill-off">Threat intel: off (heuristics only)</span>
        )}
      </header>

      {error && <ErrorState message={error} onRetry={() => void load()} />}

      {loading && !settings ? (
        <div className="stack-md">
          <Skeleton size="xl" />
          <Skeleton size="2xl" />
        </div>
      ) : (
        settings && (
          <form onSubmit={(e) => void handleSave(e)} className="stack-lg">
            {!canEdit && (
              <div className="card card-subtle muted-sm">
                Read-only view: only Jira admins or members of <strong>{settings.securityGroup}</strong> can save changes.
              </div>
            )}

            <section className="card stack-sm">
              <h2 className="h2-md">Entry point sources</h2>
              <SourceCard
                name="Jira issues & comments"
                description="Inspect links and all attachments added to Jira issues."
                status={settings.sources.jira ? 'live' : 'off'}
                checked={settings.sources.jira}
                disabled={!canEdit}
                onChange={(v) => updateField('sources', { ...settings.sources, jira: v })}
              />
              <SourceCard
                name="Jira Service Management"
                description="Inspect customer portal requests and post internal warnings only."
                status={settings.sources.jsm ? 'live' : 'off'}
                checked={settings.sources.jsm}
                disabled={!canEdit}
                onChange={(v) => updateField('sources', { ...settings.sources, jsm: v })}
              />
              <SourceCard
                name="Confluence pages & comments"
                description="Inspect links and attachments added to Confluence content."
                status={settings.sources.confluence ? 'live' : 'off'}
                checked={settings.sources.confluence}
                disabled={!canEdit}
                onChange={(v) => updateField('sources', { ...settings.sources, confluence: v })}
              />
              <SourceCard
                name="Email (Microsoft 365 & Google Workspace)"
                description="Pre-inbox phishing and attachment interception."
                status="soon"
              />
              <SourceCard
                name="Browser extension (pre-click shield)"
                description="Stop lookalike links before the page loads."
                status="soon"
              />
              <SourceCard
                name="Device app (downloads, USB, Wi-Fi)"
                description="Endpoint file and network interception."
                status="soon"
              />
            </section>

            <section className="card stack-sm">
              <h2 className="h2-md">Link response rules</h2>
              <RuleRow
                severityLevel="critical"
                value={settings.rules.critical}
                disabled={!canEdit}
                onChange={(v) => updateField('rules', { ...settings.rules, critical: v })}
              />
              <RuleRow
                severityLevel="high"
                value={settings.rules.high}
                disabled={!canEdit}
                onChange={(v) => updateField('rules', { ...settings.rules, high: v })}
              />
              <RuleRow
                severityLevel="medium"
                value={settings.rules.medium}
                disabled={!canEdit}
                onChange={(v) => updateField('rules', { ...settings.rules, medium: v })}
              />
              <RuleRow
                severityLevel="low"
                value={settings.rules.low}
                disabled={!canEdit}
                onChange={(v) => updateField('rules', { ...settings.rules, low: v })}
              />
            </section>

            <section className="card stack-sm">
              <h2 className="h2-md">Attachment masquerading rules</h2>
              <AttachmentRuleRow
                severityLevel="critical"
                value={settings.attachmentRules.critical}
                disabled={!canEdit}
                onChange={(v) =>
                  updateField('attachmentRules', { ...settings.attachmentRules, critical: v })
                }
              />
              <AttachmentRuleRow
                severityLevel="high"
                value={settings.attachmentRules.high}
                disabled={!canEdit}
                onChange={(v) =>
                  updateField('attachmentRules', { ...settings.attachmentRules, high: v })
                }
              />
              <AttachmentRuleRow
                severityLevel="medium"
                value={settings.attachmentRules.medium}
                disabled={!canEdit}
                onChange={(v) =>
                  updateField('attachmentRules', { ...settings.attachmentRules, medium: v })
                }
              />
              <AttachmentRuleRow
                severityLevel="low"
                value={settings.attachmentRules.low}
                disabled={!canEdit}
                onChange={(v) =>
                  updateField('attachmentRules', { ...settings.attachmentRules, low: v })
                }
              />
            </section>

            <section className="card stack-md">
              <h2 className="h2-md">Detection, brand domains &amp; alerts</h2>

              <label className="form-label">
                <span className="text-strong">Scanning mode</span>
                <select
                  className="form-select"
                  value={settings.mode}
                  disabled={!canEdit}
                  onChange={(e) => updateField('mode', e.target.value as Settings['mode'])}
                >
                  <option value="full">
                    Full (heuristics + VirusTotal, Safe Browsing, URLScan, RDAP, DoH)
                  </option>
                  <option value="heuristics_only">Heuristics only (zero external egress)</option>
                </select>
              </label>

              <label className="form-label">
                <span className="text-strong">
                  Company protected brand domains (comma-separated, allowlisted + lookalike-guarded)
                </span>
                <input
                  type="text"
                  className="form-input"
                  value={companyDomainText}
                  disabled={!canEdit}
                  placeholder="acmelogistics.test"
                  onChange={(e) => {
                    setCompanyDomainText(e.target.value);
                    const domains = e.target.value
                      .split(',')
                      .map((d) => d.trim().toLowerCase())
                      .filter(Boolean);
                    const updatedBrands = settings.protectedBrands.map((b, idx) =>
                      idx === 0 ? { ...b, domains } : b,
                    );
                    updateField('protectedBrands', updatedBrands);
                  }}
                />
              </label>

              <div className="field-grid">
                <label className="form-label">
                  <span className="text-strong">Security alert project key</span>
                  <input
                    type="text"
                    className="form-input"
                    value={settings.secProjectKey}
                    disabled={!canEdit}
                    onChange={(e) => updateField('secProjectKey', e.target.value.toUpperCase())}
                  />
                </label>

                <label className="form-label">
                  <span className="text-strong">Security operator Jira group</span>
                  <input
                    type="text"
                    className="form-input"
                    value={settings.securityGroup}
                    disabled={!canEdit}
                    onChange={(e) => updateField('securityGroup', e.target.value)}
                  />
                </label>

                <label className="form-label">
                  <span className="text-strong">Confluence report space key</span>
                  <input
                    type="text"
                    className="form-input"
                    value={settings.confluenceReportSpaceKey}
                    disabled={!canEdit}
                    onChange={(e) =>
                      updateField('confluenceReportSpaceKey', e.target.value.toUpperCase())
                    }
                  />
                </label>
              </div>

              <label className="row-inline">
                <input
                  type="checkbox"
                  className="form-checkbox"
                  checked={settings.demoMode}
                  disabled={!canEdit}
                  onChange={(e) => updateField('demoMode', e.target.checked)}
                />
                <span className="text-strong">Include seeded demo history on dashboard &amp; Rovo</span>
              </label>
            </section>

            {canEdit && (
              <div className="actions-end">
                <button type="submit" className="btn btn-primary" disabled={!dirty || saving}>
                  <Save size={15} />
                  {saving ? 'Saving…' : dirty ? 'Save changes' : 'All changes saved'}
                </button>
              </div>
            )}
          </form>
        )
      )}
    </div>
  );
}
