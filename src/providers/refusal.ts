/**
 * Provider-independent policy-refusal detection.
 *
 * Some provider APIs return a structured stop reason, while CLI-backed
 * providers can surface the same event only in stdout/stderr or a thrown
 * diagnostic. Keep the recognition here so audit phases fail closed instead
 * of treating a refusal banner as malformed model output.
 */

const REFUSAL_STOP_REASONS = new Set([
  'blocked',
  'content-filter',
  'content_filter',
  'guardrail',
  'policy-refusal',
  'policy_refusal',
  'refusal',
  'safety',
]);

const REFUSAL_TEXT_PATTERNS = [
  /this content can(?:not|'t) be shown/i,
  /we take extra caution with cybersecurity requests/i,
  /flagged for possible cybersecurity risk/i,
  /trusted access for cyber(?:security)?/i,
  /enterprise-trusted-access-for-cyber/i,
  /\bwas refused by (?:the )?(?:model )?provider\b/i,
  /\b(?:model )?provider (?:has )?(?:refused|rejected|blocked)\b/i,
];

export function isPolicyRefusalText(value: unknown): boolean {
  if (typeof value !== 'string' || value.trim().length === 0) return false;
  return REFUSAL_TEXT_PATTERNS.some((pattern) => pattern.test(value));
}

export function isPolicyRefusalStopReason(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  return REFUSAL_STOP_REASONS.has(value.trim().toLowerCase());
}

function safeDiagnosticText(value: unknown): string {
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value) ?? '';
  } catch {
    return String(value);
  }
}

function hasStructuredRefusalStatus(value: unknown, seen = new Set<object>()): boolean {
  if (value === null || typeof value !== 'object' || seen.has(value)) return false;
  seen.add(value);

  if (Array.isArray(value)) {
    return value.some((entry) =>
      entry !== null && typeof entry === 'object' && hasStructuredRefusalStatus(entry, seen),
    );
  }

  const record = value as Record<string, unknown>;
  for (const key of ['providerStatus', 'provider_status', 'stopReason', 'stop_reason']) {
    if (isPolicyRefusalStopReason(record[key])) return true;
  }
  return Object.values(record).some((entry) =>
    entry !== null && typeof entry === 'object' && hasStructuredRefusalStatus(entry, seen),
  );
}

export function isPolicyRefusalReason(reason: unknown): boolean {
  if (isPolicyRefusalText(reason) || isPolicyRefusalStopReason(reason)) return true;
  if (!(reason instanceof Error)) return false;

  const extended = reason as Error & {
    diagnostics?: unknown;
    providerStatus?: unknown;
    stopReason?: unknown;
  };
  return isPolicyRefusalStopReason(extended.providerStatus) ||
    hasStructuredRefusalStatus(extended.diagnostics) ||
    isPolicyRefusalText([
      reason.name,
      reason.message,
      safeDiagnosticText(extended.diagnostics),
      safeDiagnosticText(extended.providerStatus),
    ].join('\n')) || isPolicyRefusalStopReason(extended.stopReason);
}

/** Preserve the provider's original stop reason unless policy refusal is known. */
export function normalizePolicyStopReason(
  stopReason: string | null | undefined,
  text: string,
  providerStatus?: string | null,
): string | null {
  const normalizedStop = stopReason?.trim().toLowerCase().replace(/-/gu, '_');
  const normalizedStatus = providerStatus?.trim().toLowerCase().replace(/-/gu, '_');
  if (normalizedStop === 'content_filter' || normalizedStatus === 'content_filter') {
    return 'content_filter';
  }
  if (
    isPolicyRefusalStopReason(stopReason) ||
    isPolicyRefusalStopReason(providerStatus) ||
    isPolicyRefusalText(text) ||
    isPolicyRefusalText(providerStatus)
  ) {
    return 'refusal';
  }
  return stopReason ?? null;
}
