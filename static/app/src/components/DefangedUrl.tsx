import { useState } from 'react';
import { Check, Copy } from 'lucide-react';

export function DefangedUrl({ value, compact = false }: { value: string; compact?: boolean }) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard may be restricted in iframe; text remains selectable.
    }
  }

  return (
    <span className={compact ? 'defang-box defang-box-compact' : 'defang-box'}>
      <code className={compact ? 'defang-code defang-code-compact' : 'defang-code'}>{value}</code>
      {!compact && (
        <button
          type="button"
          className="btn btn-xs"
          onClick={(e) => {
            e.stopPropagation();
            void handleCopy();
          }}
          aria-label="Copy defanged value"
        >
          {copied ? <Check size={14} /> : <Copy size={14} />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      )}
    </span>
  );
}
