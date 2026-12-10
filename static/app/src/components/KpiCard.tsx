export function KpiCard({
  label,
  value,
  subtext,
  tone = 'default',
}: {
  label: string;
  value: string | number;
  subtext: string;
  tone?: 'default' | 'critical' | 'live';
}) {
  const toneClass =
    tone === 'critical'
      ? 'kpi-value kpi-value-critical'
      : tone === 'live'
        ? 'kpi-value kpi-value-live'
        : 'kpi-value';

  return (
    <div className="card kpi-card">
      <span className="kpi-label">{label}</span>
      <span className={toneClass}>{value}</span>
      <span className="muted-xs">{subtext}</span>
    </div>
  );
}
