import { createHash, randomUUID } from 'node:crypto';
import { PromptBudgetEstimator } from '../context/prompt-budget.js';
import { resolveModelContextBudget } from './model-context-limits.js';
import { errorFromFailure, sanitizeProviderMessage } from './outcomes.js';
import type { ProviderRequestSummary } from './transport-helpers.js';
import type { ConcreteProviderName, ProviderRequestContext } from './types.js';

export interface ProviderDispatchPermit { readonly requestId: string }
export interface ProviderDispatchSummary extends ProviderRequestSummary {
  /** Only gateway-validated tool calls from a complete upstream response. */
  toolCallIds?: readonly string[];
}
export interface ProviderDispatchRequest {
  model: string;
  /** Exact serialized body AFTER trusted transport normalization. */
  payload: string;
  operation: string;
  /** Bound enforced by the trusted transport, when absent from the body. */
  outputReserveTokens?: number;
  /** Native catalog/runtime bound. It may tighten, never enlarge, the registry policy. */
  contextWindowTokens?: number;
}

const failureSummaries = new WeakMap<object, ProviderRequestSummary>();

/** Trusted gateway-only attachment; never copied onto serializable error diagnostics. */
export function attachDispatchFailureSummary(error: unknown, summary: ProviderRequestSummary): Error {
  const failure = error instanceof Error ? error : new Error('Provider gateway request failed');
  failureSummaries.set(failure, { ...summary, ...(summary.usage ? { usage: { ...summary.usage } } : {}) });
  return failure;
}

interface PermitState {
  status: 'issued' | 'in-flight' | 'completed' | 'failed';
  toolCallIds: string[];
  continued: boolean;
}

/** One runner attempt. Permits never enter the model worker or wire protocol. */
export class ProviderDispatchAdmission {
  readonly initialPermit: ProviderDispatchPermit;
  private readonly permits = new WeakMap<ProviderDispatchPermit, PermitState>();
  private readonly controller = new AbortController();
  private readonly active = new Set<Promise<unknown>>();
  private readonly estimator = new PromptBudgetEstimator();
  private closed = false;
  private issued = 0;
  private touched = false;
  private readonly unlinkAbort: () => void;

  constructor(private readonly config: {
    provider: ConcreteProviderName;
    model: string;
    callName: string;
    context: ProviderRequestContext;
    signal?: AbortSignal;
    maxRequests: number;
    contextCapacityTrusted: boolean;
  }) {
    this.initialPermit = this.issue();
    const abort = () => this.controller.abort();
    if (config.signal?.aborted) abort();
    else config.signal?.addEventListener('abort', abort, { once: true });
    this.unlinkAbort = () => config.signal?.removeEventListener('abort', abort);
  }

  get used(): boolean { return this.touched; }

  private fail(kind: 'capability_mismatch' | 'context_length' | 'cancelled' | 'schema_contract' | 'provider_internal', message: string, diagnostics?: Record<string, unknown>): never {
    throw errorFromFailure({
      kind, provider: this.config.provider, model: this.config.model,
      message, retryableSameProvider: false, fallbackEligible: false,
      ...(diagnostics ? { diagnostics } : {}),
    });
  }

  private assertOpen(): void {
    if (this.controller.signal.aborted || this.config.signal?.aborted) this.fail('cancelled', 'Provider dispatch cancelled');
    if (this.closed) this.fail('capability_mismatch', 'Provider dispatch attempt is closed');
  }

  private issue(): ProviderDispatchPermit {
    const permit = Object.freeze({ requestId: `request_${randomUUID()}` });
    this.permits.set(permit, { status: 'issued', toolCallIds: [], continued: false });
    this.issued++;
    return permit;
  }

  private toolIds(ids: readonly string[]): string[] {
    if (!Array.isArray(ids) || ids.length > 256 || ids.some((id) => typeof id !== 'string' || !/^[A-Za-z0-9_.:-]{1,256}$/.test(id))) {
      this.fail('schema_contract', 'Provider continuation tool identity is invalid');
    }
    if (new Set(ids).size !== ids.length) this.fail('schema_contract', 'Provider continuation tool identities are duplicated');
    return [...ids].sort();
  }

  continuationPermit(parent: ProviderDispatchPermit, completedToolCallIds: readonly string[]): ProviderDispatchPermit {
    this.touched = true;
    this.assertOpen();
    const state = this.permits.get(parent);
    if (!state || state.status !== 'completed' || state.continued || state.toolCallIds.length === 0 || this.active.size > 0) {
      this.fail('capability_mismatch', 'Provider continuation is not authorized');
    }
    const ids = this.toolIds(completedToolCallIds);
    if (JSON.stringify(ids) !== JSON.stringify(state.toolCallIds)) this.fail('capability_mismatch', 'Provider continuation outputs are incomplete');
    if (this.issued >= this.config.maxRequests) this.fail('capability_mismatch', 'Provider dispatch turn limit reached');
    state.continued = true;
    return this.issue();
  }

  async dispatch<T>(
    permit: ProviderDispatchPermit,
    request: ProviderDispatchRequest,
    start: (signal: AbortSignal) => Promise<T>,
    summarize: (value: T) => ProviderDispatchSummary = () => ({}),
  ): Promise<T> {
    this.touched = true;
    this.assertOpen();
    const state = this.permits.get(permit);
    if (!state || state.status !== 'issued' || this.active.size > 0) this.fail('capability_mismatch', 'Provider dispatch permit is unavailable');
    // Consume even rejected requests: a changed payload requires a new runner attempt.
    state.status = 'failed';
    if (request.model !== this.config.model || !/^[a-zA-Z0-9._-]{1,96}$/.test(request.operation)) {
      this.fail('capability_mismatch', 'Provider dispatch route does not match its permit');
    }
    if (typeof request.payload !== 'string') this.fail('schema_contract', 'Provider dispatch payload must be serialized JSON');
    const bytes = Buffer.byteLength(request.payload, 'utf8');
    if (bytes > 4 * 1024 * 1024) this.fail('context_length', 'Provider dispatch payload exceeds the byte limit');
    let body: Record<string, unknown>;
    try { body = JSON.parse(request.payload) as Record<string, unknown>; }
    catch { this.fail('schema_contract', 'Provider dispatch payload is malformed'); }
    if (!body || typeof body !== 'object' || Array.isArray(body) || body.model !== this.config.model) {
      this.fail('capability_mismatch', 'Provider dispatch payload model does not match its permit');
    }
    const reserves = [request.outputReserveTokens, body.max_output_tokens].filter((value) => value !== undefined);
    if (reserves.some((value) => typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0)) {
      this.fail('schema_contract', 'Provider dispatch output bound is invalid');
    }
    const resolved = resolveModelContextBudget({
      provider: this.config.contextCapacityTrusted ? this.config.provider : 'unverified-runtime',
      model: this.config.model,
      purpose: 'physical-request',
      ...(reserves.length ? { outputReserveTokens: Math.max(...reserves as number[]) } : {}),
    });
    if (request.contextWindowTokens !== undefined && (!Number.isSafeInteger(request.contextWindowTokens) || request.contextWindowTokens <= 0)) {
      this.fail('schema_contract', 'Provider dispatch context bound is invalid');
    }
    const logicalCeilingTokens = Math.min(resolved.logicalCeilingTokens, request.contextWindowTokens ?? resolved.logicalCeilingTokens);
    const policy = Object.freeze({ ...resolved, provider: this.config.provider, logicalCeilingTokens,
      admissionTargetTokens: Math.max(0, Math.min(resolved.admissionTargetTokens, logicalCeilingTokens - resolved.outputReserveTokens - resolved.safetyMarginTokens)),
    });
    const budget = this.estimator.decision([{ name: 'serialized-upstream-request', contentClass: 'unknown', bytes }], policy);
    const admission = { payloadSha256: createHash('sha256').update(request.payload).digest('hex'), payloadBytes: bytes, budget };
    if (!budget.admitted) this.fail('context_length', 'Provider dispatch prompt exceeds the model admission budget', {
      dispatchAdmission: {
        reason: 'input-budget-exceeded', requestNumber: this.issued,
        payloadSha256: admission.payloadSha256, payloadBytes: bytes,
        estimatedInputTokens: budget.estimatedTokens, admissionTargetTokens: budget.admissionTargetTokens,
        logicalCeilingTokens: policy.logicalCeilingTokens, outputReserveTokens: policy.outputReserveTokens,
        safetyMarginTokens: policy.safetyMarginTokens,
      },
    });
    state.status = 'in-flight';
    let summary: ProviderDispatchSummary = {};
    const startedAt = new Date().toISOString();
    const startMs = Date.now();
    let recordAttempted = false;
    const record = (outcome: 'completed' | 'failed' | 'cancelled', error?: unknown): void => {
      recordAttempted = true;
      // Unlike legacy adapters, the new gateway has a mandatory accounting contract.
      try {
        this.config.context.record({
          requestId: permit.requestId, callId: this.config.context.callId,
          attemptId: this.config.context.attemptId, routeReason: this.config.context.routeReason,
          operation: request.operation, visibility: 'direct', startedAt,
          durationMs: Date.now() - startMs, outcome, admission,
          ...(summary.providerRequestId ? { providerRequestId: sanitizeProviderMessage(summary.providerRequestId, 200) } : {}),
          ...(summary.usage ? { usage: { ...summary.usage } } : {}),
          ...(summary.costUsd === undefined ? {} : { costUsd: summary.costUsd }),
          ...(error === undefined ? {} : { error: sanitizeProviderMessage(error) }),
        });
      } catch {
        this.fail('provider_internal', 'Provider physical request accounting failed');
      }
    };
    const work = (async () => {
      try {
        this.assertOpen();
        const value = await start(this.controller.signal);
        summary = summarize(value);
        state.toolCallIds = this.toolIds(summary.toolCallIds ?? []);
        record('completed');
        return value;
      } catch (error) {
        if (!recordAttempted) {
          const partial = error !== null && typeof error === 'object' ? failureSummaries.get(error) : undefined;
          if (partial) summary = partial;
          record(this.controller.signal.aborted ? 'cancelled' : 'failed', error);
        }
        throw error;
      }
    })();
    this.active.add(work);
    try {
      const value = await work;
      this.assertOpen();
      state.status = 'completed';
      if (summary.usage && Number.isSafeInteger(summary.usage.input_tokens) && summary.usage.input_tokens >= 0) {
        this.estimator.calibrate({
          callName: this.config.callName, provider: this.config.provider, model: this.config.model,
          lane: 'physical-dispatch', requestNumber: this.issued, components: budget.components,
          estimatedTokens: budget.estimatedTokens, actualInputTokens: summary.usage.input_tokens,
          cachedTokens: summary.usage.cache_read_input_tokens ?? 0, basisCharsPerToken: budget.effectiveCharsPerToken,
        });
      }
      return value;
    } catch (error) { state.status = 'failed'; throw error; }
    finally { this.active.delete(work); }
  }

  /** Closing revokes permits before awaiting in-flight, cancellation-aware transports. */
  async close(): Promise<void> {
    this.closed = true;
    this.controller.abort();
    this.unlinkAbort();
    await Promise.allSettled([...this.active]);
  }
}
