/**
 * Typed Provider Outcomes (roadmap §2.1–§2.3)
 *
 * Normalized envelope for provider calls: every thrown adapter error and every
 * in-band refusal is classified into a `ProviderFailure`, and every logical
 * call executed through the ProviderCallRunner ends in exactly one
 * `ProviderCallOutcome` while retaining every physical `ProviderAttempt`.
 *
 * The text-matching helpers in `refusal.ts` remain the compatibility fallback
 * for consumers of the legacy `ModelCallResult` shape; callers that consume
 * `ProviderCallOutcome` should treat these typed outcomes as primary.
 */

import type {
  EffortLevel,
  ModelCallResult,
  ProviderName,
  ProviderRole,
} from './types.js';
import {
  isPolicyRefusalReason,
  isPolicyRefusalStopReason,
  isPolicyRefusalText,
} from './refusal.js';
import type { PromptManifest } from './prompt-manifest.js';

// ─── Failure Kinds (roadmap §2.1) ───────────────────────────────────────────

export type ProviderFailureKind =
  | 'policy_refusal'
  | 'content_filter'
  | 'authentication'
  | 'provider_unavailable'
  | 'rate_limit'
  | 'quota_exhausted'
  | 'overloaded'
  | 'transport'
  | 'startup_timeout'
  | 'deadline_exceeded'
  | 'cancelled'
  | 'invalid_request'
  | 'context_length'
  | 'capability_mismatch'
  | 'schema_contract'
  | 'output_parse'
  | 'tool_execution'
  | 'nonzero_exit'
  | 'provider_internal';

/**
 * Provider diagnostics after redaction: sensitive keys are masked and long
 * strings truncated before the diagnostics are attached to a failure record.
 */
export type RedactedProviderDiagnostics = Record<string, unknown>;

/** Strict, content-free projection for report/trace diagnostics (not provider prose). */
export function projectProviderDiagnostics(value: unknown): RedactedProviderDiagnostics | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const source = value as Record<string, unknown>;
  const out: RedactedProviderDiagnostics = {};
  const integer = (entry: unknown): entry is number => Number.isSafeInteger(entry) && (entry as number) >= 0;
  const hash = (entry: unknown): entry is string => typeof entry === 'string' && /^[a-f0-9]{64}$/.test(entry);
  const copyEnum = (key: string, allowed: readonly string[]) => {
    if (typeof source[key] === 'string' && allowed.includes(source[key])) out[key] = source[key];
  };
  copyEnum('codexReason', [
    'callback-call-id-unknown', 'callback-state', 'callback-tool-name', 'callback-arguments',
    'callback-tool-unregistered', 'response-item-conflict', 'response-item-type',
  ]);
  copyEnum('kimi_error_kind', ['content_filter', 'config', 'protocol', 'invalid_request', 'context_length',
    'rate_limit', 'quota_exhausted', 'auth', 'server', 'timeout', 'network', 'unknown']);
  copyEnum('retry_schedule', ['elapsed-cap']);
  copyEnum('codex_stage', ['worker-start', 'qualification', 'upstream', 'tool-callback', 'cleanup']);
  if (hash(source.itemTypeSha256)) out.itemTypeSha256 = source.itemTypeSha256;
  for (const key of ['evidenceCaptureFailed', 'blocked_by_circuit', 'usageKnown', 'costKnown', 'history_size_warning']) {
    if (typeof source[key] === 'boolean') out[key] = source[key];
  }
  for (const key of ['status', 'inferenceRequests', 'catalogRequests', 'requests_dispatched',
    'partial_content_chars', 'partial_reasoning_chars', 'partial_tool_fragments', 'partial_tool_argument_chars',
    'max_history_bytes_estimate', 'max_request_bytes_estimate', 'tool_results_truncated',
    'elapsed_at_failure_ms', 'tool_callback_count', 'tool_callback_ms', 'continuation_count']) {
    if (integer(source[key])) out[key] = source[key];
  }
  const dispatch = source.dispatchAdmission;
  if (dispatch && typeof dispatch === 'object' && !Array.isArray(dispatch)) {
    const input = dispatch as Record<string, unknown>;
    const projected: Record<string, unknown> = {};
    if (input.reason === 'input-budget-exceeded') projected.reason = input.reason;
    if (hash(input.payloadSha256)) projected.payloadSha256 = input.payloadSha256;
    for (const key of ['requestNumber', 'payloadBytes', 'estimatedInputTokens', 'admissionTargetTokens',
      'logicalCeilingTokens', 'outputReserveTokens', 'safetyMarginTokens']) {
      if (integer(input[key])) projected[key] = input[key];
    }
    if (Object.keys(projected).length) out.dispatchAdmission = projected;
  }
  if (Array.isArray(source.transportEvidence)) {
    const handles: Array<Record<string, unknown>> = [];
    for (const entry of source.transportEvidence.slice(0, 256)) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const handle = entry as Record<string, unknown>;
      if (typeof handle.id !== 'string' || !/^[A-Za-z0-9._-]{1,256}$/.test(handle.id) ||
        sanitizeProviderMessage(handle.id) !== handle.id || !hash(handle.sha256) || !integer(handle.bytes) ||
        !['stdout', 'stderr', 'file'].includes(handle.media as string) || handle.representation !== 'redacted-utf8') continue;
      handles.push({ id: handle.id, sha256: handle.sha256, bytes: handle.bytes,
        media: handle.media, representation: handle.representation,
        ...(integer(handle.totalBytes) ? { totalBytes: handle.totalBytes } : {}),
        ...(typeof handle.truncated === 'boolean' ? { truncated: handle.truncated } : {}),
      });
    }
    out.transportEvidence = handles;
    const omitted = source.transportEvidence.length - handles.length +
      (integer(source.transportEvidenceOmitted) ? source.transportEvidenceOmitted : 0);
    if (omitted > 0) out.transportEvidenceOmitted = omitted;
  }
  const transportReceipt = source.transportReceipt;
  if (transportReceipt && typeof transportReceipt === 'object' && !Array.isArray(transportReceipt)) {
    const input = transportReceipt as Record<string, unknown>;
    const projected: Record<string, unknown> = {};
    if (typeof input.stage === 'string' && [
      'gateway-admission', 'upstream-dispatch', 'upstream-response', 'response-validation', 'terminal',
    ].includes(input.stage)) projected.stage = input.stage;
    if (typeof input.failureKind === 'string' && input.failureKind in PROVIDER_FAILURE_KIND_DEFAULTS) {
      projected.failureKind = input.failureKind;
    }
    for (const key of ['inferenceRequest', 'requestBytes', 'responseBytes', 'httpStatus']) {
      if (integer(input[key])) projected[key] = input[key];
    }
    for (const key of ['requestDispatched', 'responseStarted', 'terminalObserved']) {
      if (typeof input[key] === 'boolean') projected[key] = input[key];
    }
    if (Object.keys(projected).length) out.transportReceipt = projected;
  }
  const rawOutputRef = source.raw_output_ref;
  if (rawOutputRef && typeof rawOutputRef === 'object' && !Array.isArray(rawOutputRef)) {
    const reference = rawOutputRef as Record<string, unknown>;
    if (typeof reference.artifactId === 'string' && /^sha256:[a-f0-9]{64}$/.test(reference.artifactId) &&
      hash(reference.sha256) && reference.artifactId === `sha256:${reference.sha256}` &&
      integer(reference.bytes) && typeof reference.mediaType === 'string' &&
      /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(reference.mediaType)) {
      out.raw_output_ref = {
        artifactId: reference.artifactId,
        sha256: reference.sha256,
        bytes: reference.bytes,
        mediaType: reference.mediaType,
      };
    }
  }
  return Object.keys(out).length ? out : undefined;
}

export interface ProviderFailure {
  kind: ProviderFailureKind;
  /**
   * The provider whose attempt/selection failed. May be 'auto' for
   * pre-flight route failures where no concrete provider was ever selected
   * (explicit unknown marker — never a guessed concrete name).
   */
  provider: ProviderName;
  model: string;
  message: string;
  /** Same-provider retry may succeed (transient provider-side condition). */
  retryableSameProvider: boolean;
  /** A different provider may be able to serve the same logical call. */
  fallbackEligible: boolean;
  /** Provider-requested retry delay, normalized to milliseconds when available. */
  retryAfterMs?: number;
  rawStopReason?: string | null;
  rawProviderStatus?: string | null;
  /** Where the provider call terminated, without retaining response prose. */
  terminationStage?: 'before_output' | 'after_partial_output' | 'terminal_validation' | 'cleanup' | 'unknown';
  diagnostics?: RedactedProviderDiagnostics;
}

// ─── Attempts and Outcomes (roadmap §2.2) ───────────────────────────────────

export interface ProviderAttempt {
  attemptId: string;
  provider: Exclude<ProviderName, 'auto'>;
  model: string;
  /** ISO-8601 start time of this physical attempt. */
  startedAt: string;
  durationMs: number;
  outcome: 'completed' | 'refused' | 'failed' | 'cancelled';
  /** Why this provider/attempt was chosen (route-selected, retry, fallback). */
  routeReason: string;
  /** Hash-only identity of the prompt material used by this attempt. */
  promptManifest?: PromptManifest;
  /** Requested and provider-effective reasoning effort for this attempt. */
  requestedEffort?: EffortLevel;
  effectiveEffort?: EffortLevel | null;
  failure?: ProviderFailure;
  /** Bounded diagnostic projection; never raw response text or tool arguments. */
  providerDiagnostics?: RedactedProviderDiagnostics;
  usage?: ModelCallResult['usage'];
  /** Cost of this attempt in USD, when the provider returned in-band. */
  costUsd?: number;
  /** Every request boundary observable inside this adapter invocation. */
  /** Present on all runner-produced attempts; optional for legacy records. */
  readonly requests?: readonly import('./types.js').ProviderRequestRecord[];
  /**
   * Whether this attempt executed any tool call. Conservative fallback gate:
   * once a `non-idempotent` logical call has committed tool effects, the
   * runner must NOT fall back to another provider (roadmap §2.3).
   */
  toolEffectsCommitted: boolean;
}

export type ProviderCallOutcome =
  | { kind: 'completed'; result: ModelCallResult; attempts: ProviderAttempt[] }
  | {
      kind: 'refused';
      failure: ProviderFailure & { kind: 'policy_refusal' };
      attempts: ProviderAttempt[];
    }
  | { kind: 'failed'; failure: ProviderFailure; attempts: ProviderAttempt[] };

// ─── Call Intent (roadmap §2.3) ─────────────────────────────────────────────

export interface CallIntent {
  role: ProviderRole;
  /** 'strict' = explicit provider selection; 'auto' = router-selected. */
  providerMode: 'strict' | 'auto';
  requestedProvider?: Exclude<ProviderName, 'auto'>;
  requestedModel?: string;
  modelSource: 'explicit' | 'role-default';
  /** Provider-native alternatives for the same fine-grained role on fallback. */
  fallbackModels?: Partial<Record<Exclude<ProviderName, 'auto'>, string>>;
  requirements: {
    structuredOutput?: boolean;
    customTools?: boolean;
    mcpServers?: boolean;
    nativeFileInspection?: boolean;
    inspectionAuthority?: boolean;
    effort?: EffortLevel;
  };
  sideEffectClass: 'none' | 'idempotent' | 'non-idempotent';
}

// ─── Retry / Fallback Defaults per Kind ─────────────────────────────────────

const PROVIDER_FAILURE_KIND_DEFAULTS: Record<
  ProviderFailureKind,
  { retryableSameProvider: boolean; fallbackEligible: boolean }
> = {
  policy_refusal: { retryableSameProvider: false, fallbackEligible: false },
  content_filter: { retryableSameProvider: false, fallbackEligible: true },
  authentication: { retryableSameProvider: false, fallbackEligible: true },
  provider_unavailable: { retryableSameProvider: true, fallbackEligible: true },
  rate_limit: { retryableSameProvider: true, fallbackEligible: true },
  quota_exhausted: { retryableSameProvider: false, fallbackEligible: true },
  overloaded: { retryableSameProvider: true, fallbackEligible: true },
  transport: { retryableSameProvider: true, fallbackEligible: true },
  startup_timeout: { retryableSameProvider: true, fallbackEligible: true },
  deadline_exceeded: { retryableSameProvider: false, fallbackEligible: true },
  cancelled: { retryableSameProvider: false, fallbackEligible: false },
  invalid_request: { retryableSameProvider: false, fallbackEligible: false },
  context_length: { retryableSameProvider: false, fallbackEligible: false },
  capability_mismatch: { retryableSameProvider: false, fallbackEligible: false },
  schema_contract: { retryableSameProvider: false, fallbackEligible: false },
  // A terminal structured-output mismatch has no accepted result. It is safe
  // to route elsewhere for replay-safe calls; the runner still blocks replay
  // after non-idempotent effects.
  output_parse: { retryableSameProvider: false, fallbackEligible: true },
  tool_execution: { retryableSameProvider: false, fallbackEligible: false },
  nonzero_exit: { retryableSameProvider: false, fallbackEligible: true },
  provider_internal: { retryableSameProvider: false, fallbackEligible: true },
};

export function providerFailureKindDefaults(kind: ProviderFailureKind): {
  retryableSameProvider: boolean;
  fallbackEligible: boolean;
} {
  return PROVIDER_FAILURE_KIND_DEFAULTS[kind];
}

// ─── Diagnostics Redaction ──────────────────────────────────────────────────

const SENSITIVE_DIAGNOSTIC_KEY =
  /(token|secret|password|credential|authorization|cookie|api[-_]?key|access[-_]?key)/i;
const DIAGNOSTIC_STRING_LIMIT = 500;
const DIAGNOSTIC_MAX_DEPTH = 2;
const PROVIDER_MESSAGE_LIMIT = 500;

const SECRET_TEXT_PATTERNS: RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+/=-]+/giu,
  /\b(?:sk|key|token|secret|password)[-_][A-Za-z0-9._~+/=-]{8,}/giu,
  /\b(?:api[-_]?key|access[-_]?token|authorization|password|secret)\s*[:=]\s*[^\s,;]+/giu,
];

/** Redact common credential forms and place a hard bound on provider prose. */
export function sanitizeProviderMessage(value: unknown, limit = PROVIDER_MESSAGE_LIMIT): string {
  let text: string;
  try {
    text = value instanceof Error ? value.message : String(value);
  } catch {
    text = 'unknown provider error';
  }
  for (const pattern of SECRET_TEXT_PATTERNS) text = text.replace(pattern, '[redacted]');
  return text.length > limit ? `${text.slice(0, limit)}…` : text;
}

/** Normalize messages/diagnostics even when a provider supplied a typed failure. */
export function sanitizeProviderFailure(failure: ProviderFailure): ProviderFailure {
  return {
    ...failure,
    message: sanitizeProviderMessage(failure.message),
    ...(failure.diagnostics ? { diagnostics: redactDiagnostics(failure.diagnostics) } : {}),
  };
}

/**
 * Redact one diagnostics entry: strings truncated, arrays recursed into
 * element-by-element (sensitive keys inside array items are masked and long
 * strings truncated — previously arrays collapsed to String(entry), leaking
 * unmasked and untruncated contents), objects recursed, depth capped.
 */
function redactDiagnosticEntry(entry: unknown, depth: number): unknown {
  if (typeof entry === 'string') {
    return entry.length > DIAGNOSTIC_STRING_LIMIT
      ? `${entry.slice(0, DIAGNOSTIC_STRING_LIMIT)}…`
      : entry;
  }
  if (Array.isArray(entry)) {
    if (depth >= DIAGNOSTIC_MAX_DEPTH) return '[truncated]';
    return entry.map((item) => redactDiagnosticEntry(item, depth + 1));
  }
  if (entry !== null && typeof entry === 'object') {
    if (depth >= DIAGNOSTIC_MAX_DEPTH) return '[truncated]';
    return redactDiagnostics(entry, depth + 1) ?? '[truncated]';
  }
  if (typeof entry === 'number' || typeof entry === 'boolean' || entry === null) {
    return entry;
  }
  return String(entry);
}

/**
 * Redact a provider diagnostics object for inclusion in a ProviderFailure:
 * sensitive keys masked, strings truncated, nesting capped. Returns undefined
 * for non-object input.
 */
export function redactDiagnostics(
  value: unknown,
  depth = 0,
): RedactedProviderDiagnostics | undefined {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return undefined;
  }
  const out: RedactedProviderDiagnostics = {};
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    // These structured diagnostic contracts contain numeric token counts and
    // hash-bound handles; generic key/depth redaction otherwise destroys them.
    const projected = key === 'dispatchAdmission' || key === 'transportEvidence' || key === 'raw_output_ref'
      ? projectProviderDiagnostics({ [key]: entry }) : undefined;
    out[key] = projected?.[key] ?? (SENSITIVE_DIAGNOSTIC_KEY.test(key)
      ? '[redacted]'
      : redactDiagnosticEntry(entry, depth));
    if (projected?.transportEvidenceOmitted) out.transportEvidenceOmitted = projected.transportEvidenceOmitted;
  }
  return out;
}

// ─── Error <-> Failure Bridging ─────────────────────────────────────────────

/**
 * Attach a ProviderFailure to a thrown error. Thrown provider errors carry
 * `.providerFailure` so consumers of the legacy throw-based contract (and the
 * refusal.ts compatibility fallback, which reads providerStatus/diagnostics)
 * keep working while typed consumers read the classification directly.
 */
export function attachProviderFailure<T>(err: T, failure: ProviderFailure): T {
  // Preserve the failure object's identity for legacy consumers while making
  // the object safe before it can escape through a thrown error.
  failure.message = sanitizeProviderMessage(failure.message);
  if (failure.diagnostics) failure.diagnostics = redactDiagnostics(failure.diagnostics);
  if (err !== null && (typeof err === 'object' || typeof err === 'function')) {
    (err as { providerFailure?: ProviderFailure }).providerFailure = failure;
  }
  return err;
}

/** Read back a ProviderFailure previously attached to a thrown error. */
export function extractProviderFailure(err: unknown): ProviderFailure | undefined {
  if (err === null || typeof err !== 'object') return undefined;
  const failure = (err as { providerFailure?: unknown }).providerFailure;
  if (failure === null || typeof failure !== 'object') return undefined;
  const kind = (failure as { kind?: unknown }).kind;
  if (typeof kind !== 'string' || !(kind in PROVIDER_FAILURE_KIND_DEFAULTS)) {
    return undefined;
  }
  return failure as ProviderFailure;
}

/** Build a thrown Error from a terminal failure, preserving refusal.ts compat. */
export function errorFromFailure(failure: ProviderFailure): Error {
  const safeFailure = sanitizeProviderFailure(failure);
  const err = new Error(safeFailure.message);
  err.name = 'ProviderCallError';
  attachProviderFailure(err, safeFailure);
  if (safeFailure.rawProviderStatus !== undefined) {
    (err as { providerStatus?: string | null }).providerStatus = safeFailure.rawProviderStatus;
  }
  if (safeFailure.diagnostics !== undefined) {
    (err as { diagnostics?: RedactedProviderDiagnostics }).diagnostics =
      safeFailure.diagnostics;
  }
  return err;
}

// ─── Generic Classification ─────────────────────────────────────────────────

function errorMessage(err: unknown): string {
  return sanitizeProviderMessage(err);
}

function extractHttpStatus(err: unknown): number | undefined {
  if (err === null || typeof err !== 'object') return undefined;
  const status = (err as { status?: unknown }).status;
  return typeof status === 'number' ? status : undefined;
}

function extractStringField(err: unknown, field: string): string | null | undefined {
  if (err === null || typeof err !== 'object') return undefined;
  const value = (err as Record<string, unknown>)[field];
  if (typeof value === 'string' || value === null) return value;
  return undefined;
}

function parseRetryAfter(value: unknown, nowMs = Date.now()): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
    // SDK numeric Retry-After values are conventionally seconds.
    return Math.round(value * 1_000);
  }
  if (typeof value !== 'string' || value.trim() === '') return undefined;
  const trimmed = value.trim();
  const seconds = Number(trimmed);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.round(seconds * 1_000);
  const dateMs = Date.parse(trimmed);
  return Number.isFinite(dateMs) ? Math.max(0, dateMs - nowMs) : undefined;
}

/** Extract a standard Retry-After hint from common SDK error/header shapes. */
export function retryAfterMsFromError(err: unknown): number | undefined {
  if (err === null || typeof err !== 'object') return undefined;
  const record = err as Record<string, unknown>;
  for (const field of ['retryAfter', 'retry_after', 'retryAfterSeconds']) {
    const parsed = parseRetryAfter(record[field]);
    if (parsed !== undefined) return parsed;
  }
  const headers = record.headers;
  if (headers !== null && typeof headers === 'object') {
    const get = (headers as { get?: unknown }).get;
    if (typeof get === 'function') {
      const parsed = parseRetryAfter(
        (get as (name: string) => unknown).call(headers, 'retry-after'),
      );
      if (parsed !== undefined) return parsed;
    }
    const headerRecord = headers as Record<string, unknown>;
    return parseRetryAfter(headerRecord['retry-after'] ?? headerRecord['Retry-After']);
  }
  return undefined;
}

/**
 * Classify an arbitrary thrown error into a ProviderFailureKind using HTTP
 * status (when present) and message content. Provider adapters with richer
 * typed errors should classify those first and defer to this for the rest.
 */
export function classifyErrorKind(err: unknown): ProviderFailureKind {
  // Policy refusal is authoritative — check before any string heuristic.
  if (isPolicyRefusalReason(err)) return 'policy_refusal';

  if (err !== null && typeof err === 'object' &&
    ((err as { name?: unknown }).name === 'AbortError' ||
      (err as { code?: unknown }).code === 'ABORT_ERR')) {
    return 'cancelled';
  }

  const message = errorMessage(err);
  const status = extractHttpStatus(err);
  const machineCode = [extractStringField(err, 'code'), extractStringField(err, 'type')]
    .filter((value): value is string => typeof value === 'string')
    .join(' ');
  const diagnostic = `${machineCode} ${message}`;

  // Quota exhaustion is sometimes transported as HTTP 429 but is not a
  // retryable rate limit. Its machine code/message therefore precedes status.
  if (/\b(quota_exhausted|insufficient_quota|billing_hard_limit_reached)\b|\b(?:usage|spend|credit) limit (?:reached|exceeded)\b|\bcredit balance (?:is )?(?:empty|exhausted)\b/i.test(diagnostic)) {
    return 'quota_exhausted';
  }

  // Structured HTTP status is authoritative. Check it before cancellation
  // prose: SDK errors sometimes include "request aborted" while reporting a
  // retryable 429/5xx response.
  if (status === 401 || status === 403) return 'authentication';
  if (status === 429) return 'rate_limit';
  if (status === 529) return 'overloaded';
  if (status !== undefined && [500, 502, 503, 504].includes(status)) {
    return 'provider_unavailable';
  }
  if (status === 400) {
    return /schema|response_format|json_schema/i.test(`${machineCode} ${message}`)
      ? 'schema_contract'
      : 'invalid_request';
  }

  if (
    message.includes('AbortError') ||
    message.includes('AbortSignal') ||
    /\baborted\b/i.test(message)
  ) {
    return 'cancelled';
  }

  if (/\b(?:unauthorized|forbidden|invalid api key|authentication failed)\b|\bhttp\s*(?:401|403)\b|\bstatus(?:\s+code)?\s*[:=]?\s*(?:401|403)\b/i.test(diagnostic)) {
    return 'authentication';
  }
  if (/\brate[-_ ]limit(?:ed|ing|_exceeded)?\b|\b429\s+too many requests\b|\bhttp\s*429\b|\bstatus(?:\s+code)?\s*[:=]?\s*429\b/i.test(diagnostic)) return 'rate_limit';
  if (/\boverloaded(?:_error)?\b|\bhttp\s*529\b|\bstatus(?:\s+code)?\s*[:=]?\s*529\b/i.test(diagnostic)) return 'overloaded';
  if (/\bhttp\s*(?:502|503|504)\b|\bstatus(?:\s+code)?\s*[:=]?\s*(?:502|503|504)\b|\bservice unavailable\b/i.test(diagnostic)) {
    return 'provider_unavailable';
  }
  if (
    message.includes('ECONNRESET') ||
    message.includes('ETIMEDOUT') ||
    message.includes('ENOTFOUND') ||
    message.includes('EAI_AGAIN') ||
    message.includes('socket hang up') ||
    message.includes('fetch failed')
  ) {
    return 'transport';
  }
  if (/invalid_json_schema|response_format/i.test(message)) return 'schema_contract';
  if (/invalid_request/i.test(message)) return 'invalid_request';
  if (/\b400\b/.test(message)) return 'invalid_request';
  if (/timeout|timed out/i.test(message)) return 'deadline_exceeded';
  return 'provider_internal';
}

/**
 * Generic classifier used when a provider adapter has not supplied a more
 * specific classification (and the error carries no attached ProviderFailure).
 */
export function classifyProviderError(
  err: unknown,
  provider: Exclude<ProviderName, 'auto'>,
  model: string,
): ProviderFailure {
  const attached = extractProviderFailure(err);
  if (attached) return attached;
  const kind = classifyErrorKind(err);
  const defaults = providerFailureKindDefaults(kind);
  return {
    kind,
    provider,
    model,
    message: errorMessage(err),
    retryableSameProvider: defaults.retryableSameProvider,
    fallbackEligible: defaults.fallbackEligible,
    retryAfterMs: retryAfterMsFromError(err),
    rawStopReason: extractStringField(err, 'stopReason'),
    rawProviderStatus: extractStringField(err, 'providerStatus'),
    diagnostics: redactDiagnostics(
      err !== null && typeof err === 'object'
        ? (err as { diagnostics?: unknown }).diagnostics
        : undefined,
    ),
  };
}

/**
 * Detect an in-band policy refusal on a completed ModelCallResult and build
 * the corresponding ProviderFailure. Stop reason and provider status are the
 * primary signals; refusal-banner text matching is the compatibility fallback
 * (same precedence — INCLUDING isPolicyRefusalText(providerStatus) — as
 * normalizePolicyStopReason in refusal.ts, so callers and the runner ledger
 * never disagree on whether a call was refused).
 */
export function refusalFailureFromResult(
  provider: Exclude<ProviderName, 'auto'>,
  model: string,
  result: ModelCallResult,
): (ProviderFailure & { kind: 'policy_refusal' }) | null {
  const refused =
    isPolicyRefusalStopReason(result.stopReason) ||
    isPolicyRefusalStopReason(result.providerStatus) ||
    isPolicyRefusalText(result.text) ||
    isPolicyRefusalText(result.providerStatus);
  if (!refused) return null;
  return {
    kind: 'policy_refusal',
    provider,
    model,
    message:
      `Provider '${provider}' refused the call ` +
      `(stopReason=${result.stopReason ?? 'null'}, providerStatus=${result.providerStatus ?? 'null'})`,
    retryableSameProvider: false,
    fallbackEligible: false,
    rawStopReason: result.stopReason,
    rawProviderStatus: result.providerStatus ?? null,
    diagnostics: redactDiagnostics(result.diagnostics),
  };
}

/**
 * A platform filter is a provider coverage failure, distinct from a model
 * refusal. Kimi can return a useful partial result after completed tool turns;
 * the runner records the failed lane while legacy callers retain that partial
 * result for triage.
 */
export function contentFilterFailureFromResult(
  provider: Exclude<ProviderName, 'auto'>,
  model: string,
  result: ModelCallResult,
): (ProviderFailure & { kind: 'content_filter' }) | null {
  const values = [result.stopReason, result.providerStatus]
    .filter((value): value is string => typeof value === 'string')
    .map((value) => value.trim().toLowerCase().replace(/-/gu, '_'));
  if (!values.includes('content_filter')) return null;
  return {
    kind: 'content_filter',
    provider,
    model,
    message: `Provider '${provider}' filtered the call at the platform boundary`,
    retryableSameProvider: false,
    fallbackEligible: true,
    rawStopReason: result.stopReason,
    rawProviderStatus: result.providerStatus ?? null,
    diagnostics: redactDiagnostics(result.diagnostics),
  };
}

/**
 * Turn exhaustion preserves current work for triage but cannot complete a
 * logical call or authorize replay of its tool effects.
 */
export function turnLimitFailureFromResult(
  provider: Exclude<ProviderName, 'auto'>,
  model: string,
  result: ModelCallResult,
): ProviderFailure | null {
  const stop = result.stopReason?.trim().toLowerCase().replace(/-/gu, '_');
  if (stop !== 'max_turns' && stop !== 'error_max_turns') return null;
  return {
    kind: 'output_parse',
    provider,
    model,
    message: `Provider '${provider}' exhausted its turn limit before terminal completion`,
    retryableSameProvider: false,
    fallbackEligible: false,
    rawStopReason: result.stopReason,
    rawProviderStatus: result.providerStatus ?? null,
    diagnostics: redactDiagnostics(result.diagnostics),
  };
}

/** Preserve completed Kimi turns when a subsequent request is interrupted. */
export function interruptedFailureFromResult(
  provider: Exclude<ProviderName, 'auto'>,
  model: string,
  result: ModelCallResult,
): ProviderFailure | null {
  const normalizedStop = result.stopReason?.trim().toLowerCase().replace(/-/gu, '_');
  if (normalizedStop !== 'transport_interrupted') return null;
  const rawKind = result.diagnostics?.interruption_kind;
  const kind: ProviderFailureKind = rawKind === 'rate_limit'
    ? 'rate_limit'
    : rawKind === 'server'
      ? 'provider_unavailable'
      : 'transport';
  return {
    kind,
    provider,
    model,
    message: `Provider '${provider}' was interrupted after one or more completed turns`,
    // Resuming requires a provider-aware continuation contract. Replaying the
    // whole logical call here would repeat completed turns and tool effects.
    retryableSameProvider: false,
    fallbackEligible: false,
    rawStopReason: result.stopReason,
    rawProviderStatus: result.providerStatus ?? null,
    diagnostics: redactDiagnostics(result.diagnostics),
  };
}

/**
 * A provider can return non-empty partial text while explicitly reporting that
 * its output budget was exhausted. The partial payload remains available for
 * diagnostics, but it is not a completed logical call: structured output may
 * be truncated even when the adapter itself returned normally.
 */
export function outputLimitFailureFromResult(
  provider: Exclude<ProviderName, 'auto'>,
  model: string,
  result: ModelCallResult,
): (ProviderFailure & { kind: 'output_parse' }) | null {
  const normalizedStop = result.stopReason?.trim().toLowerCase().replace(/-/gu, '_');
  if (normalizedStop !== 'max_tokens' &&
      normalizedStop !== 'max_output_tokens' &&
      normalizedStop !== 'length') return null;
  return {
    kind: 'output_parse',
    provider,
    model,
    message: `Provider '${provider}' exhausted its output budget before terminal completion`,
    retryableSameProvider: false,
    fallbackEligible: true,
    rawStopReason: result.stopReason,
    rawProviderStatus: result.providerStatus ?? null,
    terminationStage: result.text.trim() ? 'after_partial_output' : 'before_output',
    diagnostics: redactDiagnostics(result.diagnostics),
  };
}
