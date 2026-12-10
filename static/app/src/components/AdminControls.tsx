import type { AttachmentRuleAction, RuleAction, Severity } from '../types';
import { SeverityPill } from './SeverityPill';

export function SourceCard({
  name,
  description,
  status,
  checked,
  disabled,
  onChange,
}: {
  name: string;
  description?: string;
  status: 'live' | 'soon' | 'off';
  checked?: boolean;
  disabled?: boolean;
  onChange?: (next: boolean) => void;
}) {
  const pillText = status === 'live' ? 'Live' : status === 'soon' ? 'Coming soon' : 'Off';

  return (
    <div className={status === 'soon' ? 'source-card source-card-soon' : 'source-card'}>
      <div>
        <div className="text-strong">{name}</div>
        {description && <div className="muted-xs">{description}</div>}
      </div>
      <div className="row-inline">
        <span className={`status-pill status-pill-${status}`}>{pillText}</span>
        {onChange && (
          <input
            type="checkbox"
            className="form-checkbox"
            aria-label={`Enable ${name}`}
            checked={Boolean(checked)}
            disabled={disabled || status === 'soon'}
            onChange={(e) => onChange(e.target.checked)}
          />
        )}
      </div>
    </div>
  );
}

export function RuleRow({
  severityLevel,
  value,
  disabled,
  onChange,
}: {
  severityLevel: Exclude<Severity, 'clean'>;
  value: RuleAction;
  disabled?: boolean;
  onChange: (next: RuleAction) => void;
}) {
  return (
    <div className="rule-row">
      <SeverityPill level={severityLevel} />
      <select
        className="form-select form-select-rule"
        aria-label={`Link action for ${severityLevel} threats`}
        value={value}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value as RuleAction)}
      >
        <option value="block">Block &amp; quarantine</option>
        <option value="warn">Warn with comment</option>
        <option value="log">Log silently</option>
      </select>
    </div>
  );
}

export function AttachmentRuleRow({
  severityLevel,
  value,
  disabled,
  onChange,
}: {
  severityLevel: Exclude<Severity, 'clean'>;
  value: AttachmentRuleAction;
  disabled?: boolean;
  onChange: (next: AttachmentRuleAction) => void;
}) {
  return (
    <div className="rule-row">
      <SeverityPill level={severityLevel} />
      <select
        className="form-select form-select-rule"
        aria-label={`Attachment action for ${severityLevel} threats`}
        value={value}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value as AttachmentRuleAction)}
      >
        <option value="remove">Remove attachment + alert</option>
        <option value="label_only">Label &amp; warn (keep file)</option>
        <option value="log">Log silently</option>
      </select>
    </div>
  );
}
