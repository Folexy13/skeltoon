export interface LogEvent {
  scanId: string;
  threatSeq?: number;
  step: string;
  ms: number;
  severity?: string;
  product: string;
  assetKind: string;
  extra?: Record<string, string | number | boolean | null>;
}

/**
 * Emit one structured JSON log line per pipeline step.
 * Never pass raw URLs, file bytes, secrets, or comment text.
 */
export function logStep(event: LogEvent): void {
  const line: Record<string, unknown> = {
    scanId: event.scanId,
    ...(event.threatSeq !== undefined ? { threatSeq: event.threatSeq } : {}),
    step: event.step,
    ms: event.ms,
    ...(event.severity !== undefined ? { severity: event.severity } : {}),
    product: event.product,
    assetKind: event.assetKind,
    ...(event.extra ?? {}),
  };
  console.log(JSON.stringify(line));
}
