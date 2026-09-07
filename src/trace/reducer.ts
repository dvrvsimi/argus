import { projectProviderDiagnostics } from '../providers/outcomes.js';

interface TraceSpanLike {
  id?: unknown;
  type?: unknown;
  name?: unknown;
  duration_ms?: unknown;
  attributes?: unknown;
}

const SAFE_ATTRIBUTE_KEYS = new Set([
  'model', 'provider', 'hunter', 'round', 'batch', 'task_id', 'effort',
  'output_status', 'findings_count', 'candidates_count', 'invalid_candidates',
  'failure_kind', 'provider_status', 'stop_reason', 'termination_stage',
  'prompt_manifest_id', 'call_id', 'attempt_id', 'raw_output_chars',
  'raw_output_ref', 'progressEvents', 'hadPartialOutput', 'stdoutDigest',
  'stderrDigest', 'rawOutputDigest', 'timeout_occurred', 'cost_usd',
]);

function safeAttributes(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>)
      .filter(([key]) => SAFE_ATTRIBUTE_KEYS.has(key) || key === 'providerDiagnostics')
      .map(([key, entry]) => [key, key === 'providerDiagnostics' ? projectProviderDiagnostics(entry) : entry]),
  );
}

/** Reduce a trace to diagnostic identities/counts without exposing prose. */
export function reduceTraceForDiagnostics(trace: unknown): { version: '1.0'; spans: Array<Record<string, unknown>> } {
  const root = trace && typeof trace === 'object' ? trace as Record<string, unknown> : {};
  const spans = Array.isArray(root.spans_flat) ? root.spans_flat : [];
  return {
    version: '1.0',
    spans: spans.map((entry) => {
      const span = entry as TraceSpanLike;
      return {
        id: typeof span.id === 'string' ? span.id : null,
        type: typeof span.type === 'string' ? span.type : null,
        name: typeof span.name === 'string' ? span.name : null,
        duration_ms: typeof span.duration_ms === 'number' ? span.duration_ms : null,
        attributes: safeAttributes(span.attributes),
      };
    }),
  };
}
