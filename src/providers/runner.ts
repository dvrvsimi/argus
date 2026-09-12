/**
 * Provider Call Runner (roadmap §2.2–§2.3)
 *
 * Executes one LOGICAL model call against the provider router and produces a
 * typed ProviderCallOutcome. The logical state machine is:
 *
 *   created
 *     -> route-selected
 *     -> attempting
 *          -> completed
 *          -> refused
 *          -> retry-scheduled -> attempting
 *          -> fallback-selected -> attempting
 *          -> failed-terminal
 *          -> cancelled
 *
 * Every logical call retains every physical attempt and ends with exactly one
 * terminal outcome. Rules enforced here (roadmap §2.3):
 *   - Explicit provider/model selection is strict: no model rerouting and no
 *     failure fallback unless RouterConfig.providerFallback is enabled.
 *   - The provider is selected before any role-default model; an explicitly
 *     requested model is preserved or the call fails clearly with
 *     capability_mismatch.
 *   - Fallback is NEVER allowed after a non-idempotent logical call has
 *     committed tool effects (conservative: any executed tool call on a
 *     'non-idempotent' call blocks fallback — and any error thrown AFTER the
 *     provider call was attempted counts as effects-committed, since the
 *     model may have executed tools before erroring).
 *   - Policy refusal is terminal by default; with RouterConfig.refusalFallback
 *     the same bounded task is forwarded to a fallback provider exactly once
 *     and the original refusal is preserved in the attempt log.
 *
 * Records each logical call into the audit-scoped attempt ledger (see
 * attempt-ledger.ts) when one is installed.
 */

import { randomUUID } from 'node:crypto';
import type {
  CallIntent,
  EffortLevel,
  ModelCallOptions,
  ModelCallResult,
  ModelProvider,
  ProviderAttempt,
  ProviderCallOutcome,
  ProviderFailure,
  ConcreteProviderName,
  ProviderName,
} from './types.js';
import {
  attachProviderFailure,
  classifyProviderError,
  contentFilterFailureFromResult,
  errorFromFailure,
  extractProviderFailure,
  interruptedFailureFromResult,
  outputLimitFailureFromResult,
  providerFailureKindDefaults,
  projectProviderDiagnostics,
  refusalFailureFromResult,
  sanitizeProviderFailure,
  sanitizeProviderMessage,
  turnLimitFailureFromResult,
} from './outcomes.js';
import { getAttemptLedger } from './attempt-ledger.js';
import { buildPromptManifest } from './prompt-manifest.js';
import type { ModelRouter } from './router.js';
import type { Tracer } from '../trace/tracer.js';
import { ProviderDispatchAdmission } from './dispatch-admission.js';
import { DEFAULT_PROVIDER_ATTEMPT_POLICY } from './attempt-policy.js';
import { registerLogicalCall, touchLogicalCall, unregisterLogicalCall, updateLogicalCallPhase } from './liveness.js';

/**
 * Return of runForResult(): the typed outcome plus the terminal attempt's raw
 * provider payloads, so legacy (ModelCallResult-shaped) callers can preserve
 * their exact pre-runner behavior — in-band refusals returned normally,
 * thrown provider errors re-thrown.
 */
export interface ProviderRunResult {
  outcome: ProviderCallOutcome;
  /** Raw result when the terminal attempt returned in-band (completed or refused). */
  result?: ModelCallResult;
  /** Original thrown error for failed / refused-without-result outcomes. */
  error?: Error;
}

interface RouteSelection {
  provider: ModelProvider;
  model: string;
  routeReason: string;
  recoveryRoute: boolean;
}

function safeErrorMessage(value: unknown): string {
  return sanitizeProviderMessage(value);
}

function errorFromUnknown(value: unknown, fallbackMessage: string): Error {
  try {
    if (value instanceof Error) return value;
  } catch {
    // Hostile proxies can throw during instanceof; wrap them below.
  }
  const wrapper = new Error(fallbackMessage);
  try {
    (wrapper as Error & { cause?: unknown }).cause = value;
  } catch {
    // Diagnostic-only: the typed provider failure remains on the wrapper.
  }
  return wrapper;
}

function ensureTypedError(error: Error, failure: ProviderFailure): Error {
  try {
    return attachProviderFailure(error, failure);
  } catch {
    const wrapper = errorFromFailure(failure);
    (wrapper as Error & { cause?: unknown }).cause = error;
    return wrapper;
  }
}

export class ProviderCallRunner {
  private readonly extraProviders = new Map<string, ModelProvider>();
  private readonly now: () => number;
  private readonly random: () => number;
  private readonly sleep: (delayMs: number, signal?: AbortSignal) => Promise<void>;

  /** Content-free route inventory for pre-dispatch capacity planning. No requests. */
  previewRoutes(intent: CallIntent, options: ModelCallOptions): Array<{ provider: ConcreteProviderName; model: string }> {
    const initial = this.resolveRoute(intent, options);
    if ('failure' in initial) return [];
    const routes = [initial];
    const seen = new Set([initial.provider.name]);
    const config = this.router.getConfig();
    const fallbackSelectors: Array<ConcreteProviderName | undefined> = [];
    if (intent.providerMode === 'auto' || config.providerFallback === true) {
      fallbackSelectors.push(config.providerFallbackProvider);
    }
    if (config.refusalFallback === true) fallbackSelectors.push(config.refusalFallbackProvider);
    for (const selector of fallbackSelectors) {
      for (;;) {
        const fallback = this.selectFallback(intent, options, seen, selector);
        if (!fallback) break;
        seen.add(fallback.provider.name);
        routes.push(fallback);
      }
    }
    return routes.map(({ provider, model }) => ({ provider: provider.name as ConcreteProviderName, model }));
  }

  constructor(
    private readonly router: ModelRouter,
    options: {
      extraProviders?: ModelProvider[];
      now?: () => number;
      random?: () => number;
      sleep?: (delayMs: number, signal?: AbortSignal) => Promise<void>;
    } = {},
  ) {
    this.now = options.now ?? Date.now;
    this.random = options.random ?? Math.random;
    this.sleep = options.sleep ?? ((delayMs, signal) => new Promise<void>((resolve, reject) => {
      if (signal?.aborted) {
        reject(Object.assign(new Error('provider retry wait aborted'), { name: 'AbortError' }));
        return;
      }
      const onAbort = () => {
        clearTimeout(timer);
        reject(Object.assign(new Error('provider retry wait aborted'), { name: 'AbortError' }));
      };
      const timer = setTimeout(() => {
        signal?.removeEventListener('abort', onAbort);
        resolve();
      }, delayMs);
      signal?.addEventListener('abort', onAbort, { once: true });
    }));
    // Extra providers shadow router registrations. Used by agentCall to pin
    // the Anthropic SDK singleton while still flowing through the runner.
    for (const provider of options.extraProviders ?? []) {
      this.extraProviders.set(provider.name, provider);
    }
  }

  /** Read-only routing policy snapshot for bounded higher-level lane preflight. */
  getConfigSnapshot(): Readonly<ReturnType<ModelRouter['getConfig']>> {
    return Object.freeze(this.router.getConfig());
  }

  /**
   * Execute the logical call and return its typed outcome. Never throws for
   * provider failures — the outcome discriminant IS the result. Callers that
   * need the legacy contract should use runForResult() instead.
   */
  async run(
    intent: CallIntent,
    options: ModelCallOptions,
    tracer?: Tracer,
    parentSpanId?: string,
  ): Promise<ProviderCallOutcome> {
    return (await this.runForResult(intent, options, tracer, parentSpanId)).outcome;
  }

  async runForResult(
    intent: CallIntent,
    options: ModelCallOptions,
    tracer?: Tracer,
    parentSpanId?: string,
  ): Promise<ProviderRunResult> {
    const callId = `call_${randomUUID()}`;
    registerLogicalCall(callId, options.callName, intent.role);
    try {
      return await this.runForResultRegistered(callId, intent, options, tracer, parentSpanId);
    } finally {
      // Single guaranteed cleanup point: neither typed terminal paths nor an
      // unexpected internal throw may leak a stale in-flight registry entry.
      unregisterLogicalCall(callId);
    }
  }

  private async runForResultRegistered(
    callId: string,
    intent: CallIntent,
    options: ModelCallOptions,
    tracer?: Tracer,
    parentSpanId?: string,
  ): Promise<ProviderRunResult> {
    const callStartedAt = new Date().toISOString();
    const callStartMs = this.now();
    const promptManifest = buildPromptManifest(options);
    const attempts: ProviderAttempt[] = [];
    const triedProviders = new Set<string>();
    const config = this.router.getConfig();
    const maxAttemptsPerProvider = Math.max(1, config.maxAttemptsPerProvider ?? DEFAULT_PROVIDER_ATTEMPT_POLICY.maxAttemptsPerProvider);
    const maxFallbackAttempts = Math.max(1, config.maxFallbackAttempts ?? DEFAULT_PROVIDER_ATTEMPT_POLICY.maxFallbackAttempts);
    // Conservative fallback gate: once a non-idempotent logical call commits
    // ANY tool effect, replaying the task against another provider could
    // double-apply side effects (roadmap §2.3).
    let nonIdempotentEffectsCommitted = false;
    let policyDenialForwarded = false;

    const finish = (outcome: ProviderCallOutcome, result?: ModelCallResult, error?: Error): ProviderRunResult => {
      const ledger = getAttemptLedger();
      if (ledger) {
        // Ledger recording is diagnostic-only: it must never break the
        // logical call's exactly-one-terminal-outcome guarantee (§2.2).
        try {
          ledger.record({
            callId,
            callName: options.callName,
            intent,
            startedAt: callStartedAt,
            durationMs: this.now() - callStartMs,
            promptManifest,
            outcome,
          });
        } catch (ledgerErr) {
          console.error(
            `[Runner] attempt ledger record failed for ${options.callName}: ` +
              (ledgerErr instanceof Error ? ledgerErr.message : String(ledgerErr)),
          );
        }
      }
      return { outcome, result, error };
    };

    const failTerminal = (rawFailure: ProviderFailure, error?: Error): ProviderRunResult => {
      const failure = sanitizeProviderFailure(rawFailure);
      const terminalError = error
        ? ensureTypedError(error, failure)
        : errorFromFailure(failure);
      // Legacy throw-based consumers must receive the same typed terminal
      // classification as the ledger, including post-processing failures.
      return finish({ kind: 'failed', failure, attempts }, undefined, terminalError);
    };

    if (options.signal?.aborted) {
      return failTerminal({
        kind: 'cancelled',
        provider: intent.requestedProvider ?? 'auto',
        model: intent.requestedModel ?? options.model,
        message: 'Provider call cancelled before route selection',
        retryableSameProvider: false,
        fallbackEligible: false,
      });
    }

    // ── route-selected ──
    const initialRoute = this.resolveRoute(intent, options);
    if ('failure' in initialRoute) {
      return failTerminal(initialRoute.failure);
    }
    let selection: RouteSelection = initialRoute;
    let attemptCounter = 0;
    let attemptsOnCurrentProvider = 0;
    let fallbackAttempts = 0;
    let onFallbackRoute = initialRoute.recoveryRoute;

    // ── attempting ──
    for (;;) {
      const provider = selection.provider;
      const providerName = provider.name as ConcreteProviderName;
      const attemptModel = selection.model;
      const requestedEffort = intent.requirements.effort ?? options.effort;
      const effectiveEffort = this.resolveEffectiveEffort(
        provider,
        attemptModel,
        requestedEffort,
      );
      try {
        await provider.prepareConfiguration?.(attemptModel, intent.role);
      } catch (caught) {
        const failure: ProviderFailure = options.signal?.aborted
          ? { kind: 'cancelled', provider: providerName, model: attemptModel,
              message: 'Provider call cancelled during transport preflight',
              retryableSameProvider: false, fallbackEligible: false }
          : this.classify(provider, caught, attemptModel);
        const error = ensureTypedError(
          caught instanceof Error ? caught : new Error(failure.message), failure,
        );
        triedProviders.add(providerName);
        if (
          failure.fallbackEligible &&
          (intent.providerMode === 'auto' || config.providerFallback === true) &&
          fallbackAttempts < maxFallbackAttempts
        ) {
          const next = this.selectFallback(
            intent,
            options,
            triedProviders,
            config.providerFallbackProvider,
          );
          if (next) {
            attemptsOnCurrentProvider = 0;
            onFallbackRoute = true;
            selection = {
              ...next,
              routeReason: `fallback-after-preparation-${failure.kind}:${next.routeReason}`,
            };
            continue;
          }
        }
        return failTerminal(failure, error);
      }
      if (options.signal?.aborted) return failTerminal({
        kind: 'cancelled', provider: providerName, model: attemptModel,
        message: 'Provider call cancelled during transport preflight',
        retryableSameProvider: false, fallbackEligible: false,
      });
      updateLogicalCallPhase(callId, `attempt:${providerName}/${attemptModel}`, providerName, attemptModel);
      triedProviders.add(providerName);
      attemptsOnCurrentProvider++;
      if (onFallbackRoute) fallbackAttempts++;
      const attemptStartedAt = new Date().toISOString();
      const attemptStartMs = this.now();
      const attemptId = `${callId}_attempt_${++attemptCounter}`;
      const requests: import('./types.js').ProviderRequestRecord[] = [];
      const requestContext: import('./types.js').ProviderRequestContext = {
        callId, attemptId, routeReason: selection.routeReason, promptManifestId: promptManifest.id,
        record: (request) => requests.push(request),
      };
      let dispatchAdmission: ProviderDispatchAdmission | undefined;
      let invocationStarted = false;
      const finalizedRequests = (
        outcome: import('./types.js').ProviderRequestRecord['outcome'],
        error?: unknown,
      ): ProviderAttempt['requests'] => {
        if (invocationStarted && requests.length === 0 && !dispatchAdmission?.used && provider.usesDispatchAdmission?.() !== true) {
          requests.push({
            requestId: `request_${randomUUID()}`,
            callId,
            attemptId,
            routeReason: selection.routeReason,
            operation: `${providerName}.adapter.call`,
            visibility: 'unobserved-adapter-session',
            startedAt: attemptStartedAt,
            durationMs: this.now() - attemptStartMs,
            outcome,
            ...(error === undefined ? {} : { error: sanitizeProviderMessage(error) }),
            opacityReason:
              'Adapter did not expose a request boundary; internal request cardinality is unavailable',
          });
        }
        return Object.freeze(requests.map((request) => Object.freeze({
          ...request,
          ...(request.usage ? { usage: Object.freeze({ ...request.usage }) } : {}),
        })));
      };

      // The try wraps ONLY the provider invocation. Post-processing below
      // runs outside it: an error there is internal (the provider already
      // returned), must not be recorded as a phantom second failed attempt,
      // and must never re-execute an already-terminal logical call.
      let result: ModelCallResult;
      try {
        try {
          let contextCapacityTrusted = false;
          try { contextCapacityTrusted = provider.contextCapacityTrusted?.(attemptModel, intent.role) === true; } catch { /* conservative */ }
          dispatchAdmission = new ProviderDispatchAdmission({
            provider: providerName, model: attemptModel, callName: options.callName, context: requestContext,
            signal: options.signal, contextCapacityTrusted,
            maxRequests: Number.isSafeInteger(options.maxTurns) && options.maxTurns! > 0 ? options.maxTurns! : 1,
          });
          requestContext.dispatchAdmission = dispatchAdmission;
          invocationStarted = true;
          result = await provider.call({ ...options,
            onActivity: () => { options.onActivity?.(); touchLogicalCall(callId); },
            model: attemptModel, providerRequestContext: requestContext }, tracer, parentSpanId);
        } finally {
          await dispatchAdmission?.close();
        }
      } catch (caught) {
        const classified = this.classify(provider, caught, attemptModel);
        // Only the audit caller's signal may terminate the logical call as
        // cancelled. SDKs also use AbortError internally for transport and
        // lifecycle failures; treating those as caller cancellation would
        // suppress an otherwise eligible fallback.
        const failure: ProviderFailure = options.signal?.aborted === true
          ? {
              kind: 'cancelled',
              provider: providerName,
              model: attemptModel,
              message: 'Provider call cancelled by caller',
              retryableSameProvider: false,
              fallbackEligible: false,
              diagnostics: classified.diagnostics,
              terminationStage: classified.terminationStage,
            }
          : classified.kind === 'cancelled'
            ? {
                ...classified,
                kind: 'provider_internal',
                provider: providerName,
                model: attemptModel,
                message: classified.message,
                retryableSameProvider: false,
                fallbackEligible: true,
              }
            : classified;
        const error = ensureTypedError(
          caught instanceof Error ? caught : new Error(failure.message),
          failure,
        );
        // Ensure the thrown error carries the typed classification even when
        // the adapter didn't attach it itself.
        // Conservative fallback gate (roadmap §2.3): reaching this catch
        // means the provider call WAS attempted, so a non-idempotent logical
        // call may already have committed tool effects (the model can execute
        // tools mid-call before erroring). Every post-invocation error counts
        // as effects-committed — no fallback replay. Only pre-flight failures
        // (route/capability errors before any provider invocation) may fall
        // back; those never enter this loop.
        const reportedToolEffects =
          caught !== null && typeof caught === 'object' &&
          (caught as { toolEffectsCommitted?: unknown }).toolEffectsCommitted === true;
        const toolEffectsCommitted =
          reportedToolEffects || (invocationStarted && intent.sideEffectClass === 'non-idempotent');
        if (toolEffectsCommitted && intent.sideEffectClass === 'non-idempotent') {
          nonIdempotentEffectsCommitted = true;
        }
        attempts.push({
          attemptId,
          provider: providerName,
          model: attemptModel,
          startedAt: attemptStartedAt,
          durationMs: this.now() - attemptStartMs,
          outcome: failure.kind === 'cancelled' ? 'cancelled' : 'failed',
          routeReason: selection.routeReason,
          promptManifest,
          ...(requestedEffort ? { requestedEffort, effectiveEffort } : {}),
          failure,
          requests: finalizedRequests(
            failure.kind === 'cancelled' ? 'cancelled' : 'failed',
            caught,
          ),
          toolEffectsCommitted,
        });

        // A thrown refusal is the same terminal semantic event as an in-band
        // refusal. It must never be counted as a provider failure.
        if (failure.kind === 'policy_refusal') {
          attempts[attempts.length - 1] = {
            ...attempts[attempts.length - 1],
            outcome: 'refused',
          };
          const refusalFallbackAllowed =
            config.refusalFallback === true &&
            !policyDenialForwarded &&
            fallbackAttempts < maxFallbackAttempts &&
            !nonIdempotentEffectsCommitted;
          if (refusalFallbackAllowed) {
            const next = this.selectFallback(
              intent,
              options,
              triedProviders,
              config.refusalFallbackProvider,
            );
            if (next) {
              policyDenialForwarded = true;
              attemptsOnCurrentProvider = 0;
              onFallbackRoute = true;
              selection = { ...next, routeReason: `refusal-fallback:${next.routeReason}` };
              continue;
            }
          }
          return finish(
            { kind: 'refused', failure: failure as ProviderFailure & { kind: 'policy_refusal' }, attempts },
            undefined,
            error,
          );
        }

        // ── cancelled: never retried, never replayed elsewhere ──
        if (failure.kind === 'cancelled') {
          return failTerminal(failure, error);
        }

        // ── retry-scheduled: physical retries are centralized here so every
        // billed request is ledgered; transient attempts wait according to
        // Retry-After or the configured exponential backoff. ──
        if (
          failure.retryableSameProvider &&
          !toolEffectsCommitted &&
          failure.terminationStage === 'before_output' &&
          !['partial_content_chars', 'partial_reasoning_chars', 'partial_tool_fragments', 'partial_tool_argument_chars']
            .some(key => typeof failure.diagnostics?.[key] === 'number' && (failure.diagnostics[key] as number) > 0) &&
          !nonIdempotentEffectsCommitted &&
          (!onFallbackRoute || fallbackAttempts < maxFallbackAttempts) &&
          attemptsOnCurrentProvider < maxAttemptsPerProvider
        ) {
          updateLogicalCallPhase(callId, `retry-wait:${providerName}`, providerName, attemptModel);
          const retryWait = await this.waitBeforeRetry(
            failure,
            attemptsOnCurrentProvider,
            config,
            this.now() - callStartMs,
            options.signal,
          );
          if (retryWait === 'scheduled') {
            selection = { provider, model: attemptModel, routeReason: `retry-same-provider:${failure.kind}`, recoveryRoute: onFallbackRoute };
            continue;
          }
          if (retryWait === 'cancelled') {
            return failTerminal({
              kind: 'cancelled',
              provider: providerName,
              model: attemptModel,
              message: 'Provider retry wait cancelled by caller',
              retryableSameProvider: false,
              fallbackEligible: false,
            });
          }
          failure.diagnostics = {
            ...(failure.diagnostics ?? {}),
            retry_schedule: 'elapsed-cap',
          };
        }

        // ── fallback-selected ──
        const pinnedFilterFallback =
          failure.kind === 'content_filter' && config.refusalFallbackProvider
            ? config.refusalFallbackProvider
            : config.providerFallbackProvider;
        const policyFilterFallback =
          failure.kind === 'content_filter' && config.refusalFallbackProvider !== undefined;
        const failureFallbackAllowed = policyFilterFallback
          ? config.refusalFallback === true && !policyDenialForwarded
          : intent.providerMode === 'auto' || config.providerFallback === true;
        if (
          failure.fallbackEligible &&
          failureFallbackAllowed &&
          fallbackAttempts < maxFallbackAttempts &&
          !nonIdempotentEffectsCommitted
        ) {
          const next = this.selectFallback(
            intent,
            options,
            triedProviders,
            pinnedFilterFallback,
          );
          if (next) {
            if (policyFilterFallback) policyDenialForwarded = true;
            attemptsOnCurrentProvider = 0;
            onFallbackRoute = true;
            selection = {
              ...next,
              routeReason: policyFilterFallback
                ? `content-filter-fallback:${next.routeReason}`
                : `fallback-after-${failure.kind}:${next.routeReason}`,
            };
            continue;
          }
        }

        // ── failed-terminal ──
        return failTerminal(failure, error);
      }

      // ── post-processing (provider returned in-band) ──
      try {
        const toolEffectsCommitted = result.toolCalls.length > 0;
        if (toolEffectsCommitted && intent.sideEffectClass === 'non-idempotent') {
          nonIdempotentEffectsCommitted = true;
        }
        const attemptBase = {
          attemptId,
          provider: providerName,
          model: attemptModel,
          startedAt: attemptStartedAt,
          durationMs: this.now() - attemptStartMs,
          routeReason: selection.routeReason,
          promptManifest,
          ...(requestedEffort ? { requestedEffort, effectiveEffort } : {}),
          ...(result.diagnostics?.usageKnown === false ? {} : { usage: result.usage }),
          ...(result.diagnostics?.costKnown === false ? {} : { costUsd: result.costUsd }),
          providerDiagnostics: projectProviderDiagnostics(result.diagnostics),
          requests: finalizedRequests('completed'),
          toolEffectsCommitted,
        };

        // A salvaged partial result can still carry completed tool-assisted
        // work. Record the lane as a typed failure while returning the partial
        // payload to legacy callers for triage. Do not replay the whole call;
        // turn-level continuation is not safely portable across providers.
        const interruption = turnLimitFailureFromResult(providerName, attemptModel, result) ??
          interruptedFailureFromResult(providerName, attemptModel, result);
        if (interruption) {
          attempts.push({ ...attemptBase, outcome: 'failed', failure: interruption });
          return finish({ kind: 'failed', failure: interruption, attempts }, result);
        }

        const contentFilter = contentFilterFailureFromResult(providerName, attemptModel, result);
        if (contentFilter) {
          attempts.push({ ...attemptBase, outcome: 'failed', failure: contentFilter });
          const salvagedMultiTurnWork = result.numTurns > 1 || result.toolCalls.length > 0;
          const pinnedFilterFallback =
            config.refusalFallbackProvider ?? config.providerFallbackProvider;
          const policyFilterFallback = config.refusalFallbackProvider !== undefined;
          const filterFallbackAllowed = policyFilterFallback
            ? config.refusalFallback === true && !policyDenialForwarded
            : intent.providerMode === 'auto' || config.providerFallback === true;
          if (
            !salvagedMultiTurnWork &&
            filterFallbackAllowed &&
            fallbackAttempts < maxFallbackAttempts &&
            !nonIdempotentEffectsCommitted
          ) {
            const next = this.selectFallback(
              intent,
              options,
              triedProviders,
              pinnedFilterFallback,
            );
            if (next) {
              if (policyFilterFallback) policyDenialForwarded = true;
              attemptsOnCurrentProvider = 0;
              onFallbackRoute = true;
              selection = {
                ...next,
                routeReason: policyFilterFallback
                  ? `content-filter-fallback:${next.routeReason}`
                  : `fallback-after-content_filter:${next.routeReason}`,
              };
              continue;
            }
          }
          return finish({ kind: 'failed', failure: contentFilter, attempts }, result);
        }

        // In-band policy refusal → 'refused' terminal (unless explicitly
        // configured fallback forwards the bounded task once).
        const refusal = refusalFailureFromResult(providerName, attemptModel, result);
        if (refusal) {
          attempts.push({ ...attemptBase, outcome: 'refused', failure: refusal });
          const refusalFallbackAllowed =
            config.refusalFallback === true &&
            !policyDenialForwarded &&
            fallbackAttempts < maxFallbackAttempts &&
            !nonIdempotentEffectsCommitted;
          if (refusalFallbackAllowed) {
            const next = this.selectFallback(
              intent,
              options,
              triedProviders,
              config.refusalFallbackProvider,
            );
            if (next) {
              policyDenialForwarded = true;
              attemptsOnCurrentProvider = 0;
              onFallbackRoute = true;
              selection = { ...next, routeReason: `refusal-fallback:${next.routeReason}` };
              continue;
            }
          }
          return finish({ kind: 'refused', failure: refusal, attempts }, result);
        }

        // A normal transport return with stopReason=max_tokens is still an
        // incomplete logical call. Preserve the partial result for triage and
        // use the general provider fallback only when replay is explicitly
        // enabled and no non-idempotent tool effects were committed.
        const outputLimit = outputLimitFailureFromResult(providerName, attemptModel, result);
        if (outputLimit) {
          attempts.push({ ...attemptBase, outcome: 'failed', failure: outputLimit });
          const fallbackAllowed =
            (intent.providerMode === 'auto' || config.providerFallback === true) &&
            fallbackAttempts < maxFallbackAttempts &&
            !nonIdempotentEffectsCommitted;
          if (fallbackAllowed) {
            const next = this.selectFallback(
              intent,
              options,
              triedProviders,
              config.providerFallbackProvider,
            );
            if (next) {
              attemptsOnCurrentProvider = 0;
              onFallbackRoute = true;
              selection = {
                ...next,
                routeReason: `fallback-after-output_parse:${next.routeReason}`,
              };
              continue;
            }
          }
          return finish({ kind: 'failed', failure: outputLimit, attempts }, result);
        }

        // ── completed ──
        attempts.push({ ...attemptBase, outcome: 'completed' });
        return finish({ kind: 'completed', result, attempts }, result);
      } catch (postErr) {
        // Internal post-processing failure AFTER the provider returned: the
        // physical attempt completed, so record it as such and end
        // failed-terminal with NO retry/fallback — re-executing would replay
        // a call that already produced a result (and may have committed tool
        // effects). Exactly one terminal outcome per logical call (§2.2).
        const message = safeErrorMessage(postErr);
        attempts.push({
          attemptId,
          provider: providerName,
          model: attemptModel,
          startedAt: attemptStartedAt,
          durationMs: this.now() - attemptStartMs,
          outcome: 'completed',
          routeReason: selection.routeReason,
          promptManifest,
          ...(requestedEffort ? { requestedEffort, effectiveEffort } : {}),
          requests: finalizedRequests('completed'),
          // Do not touch the provider result again in the recovery path: the
          // accessor that threw may itself be result.toolCalls. Missing tool
          // metadata is already classified non-idempotent by sdk-client.
          toolEffectsCommitted: intent.sideEffectClass === 'non-idempotent',
        });
        return failTerminal(
          {
            kind: 'provider_internal',
            provider: providerName,
            model: attemptModel,
            message: `post-processing failed after provider '${providerName}' returned: ${message}`,
            retryableSameProvider: false,
            fallbackEligible: false,
          },
          errorFromUnknown(postErr, message),
        );
      }
    }
  }

  // ─── Routing ────────────────────────────────────────────────────────────

  private getProvider(name: string): ModelProvider | undefined {
    return this.extraProviders.get(name) ?? this.router.getProvider(name);
  }

  /**
   * Initial route selection. Provider is chosen before the role-default model;
   * the already-resolved initial model is preserved. An eligible preflight
   * fallback may choose a provider-native role default, while an explicit
   * model remains pinned across providers.
   */
  private resolveRoute(
    intent: CallIntent,
    options: ModelCallOptions,
  ): RouteSelection | { failure: ProviderFailure } {
    const config = this.router.getConfig();
    // Attribute the failure to the ACTUAL failed selection: the explicitly
    // requested provider, the configured role provider ('auto' when the
    // router's own auto-selection failed — an explicit unknown marker), or
    // the selected provider that couldn't serve the requested model. Never
    // guess a concrete provider we didn't try.
    const fail = (message: string, failedProvider: ProviderName, model = options.model): { failure: ProviderFailure } => ({
      failure: {
        kind: 'capability_mismatch',
        provider: failedProvider,
        model,
        message,
        retryableSameProvider: false,
        fallbackEligible: false,
      },
    });

    let provider: ModelProvider | undefined;
    let routeReason: string;

    if (intent.requestedProvider) {
      provider = this.getProvider(intent.requestedProvider);
      if (!provider) {
        if (intent.providerMode === 'auto' || config.providerFallback === true) {
          const alternate = this.selectFallback(
            intent,
            options,
            new Set([intent.requestedProvider]),
            config.providerFallbackProvider,
          );
          if (alternate) {
            return {
              ...alternate,
              routeReason: `preflight-provider-fallback:${alternate.routeReason}`,
            };
          }
        }
        return fail(
          `Requested provider '${intent.requestedProvider}' is not registered`,
          intent.requestedProvider,
        );
      }
      routeReason = 'explicit-provider';
    } else {
      const configured =
        config.providerOverrides?.[intent.role] ?? config.defaultProvider;
      try {
        provider = this.router.getProviderForRole(intent.role);
      } catch (err) {
        if (intent.providerMode === 'auto' || config.providerFallback === true) {
          const alternate = this.selectFallback(
            intent,
            options,
            new Set([configured]),
            config.providerFallbackProvider,
          );
          if (alternate) {
            return {
              ...alternate,
              routeReason: `preflight-provider-fallback:${alternate.routeReason}`,
            };
          }
        }
        return fail(err instanceof Error ? err.message : String(err), configured);
      }
      routeReason =
        configured === 'auto'
          ? 'auto-selection'
          : config.providerOverrides?.[intent.role]
            ? 'role-override'
            : 'role-default';
    }

    // options.model has already been resolved for the initially selected
    // provider (including sub-role choices such as adversarial hunters and
    // Codex's locally available-model selection). Never replace it before the
    // first physical attempt. Provider-native defaults are used only when a
    // role-default call actually crosses providers below.
    const model = intent.requestedModel ?? options.model;

    if (!provider.supportsModel(model)) {
      const fallbackAllowed =
        intent.providerMode === 'auto' || config.providerFallback === true;
      if (fallbackAllowed) {
        const alternate = this.selectFallback(
          intent,
          options,
          new Set([provider.name]),
          config.providerFallbackProvider,
        );
        if (alternate) {
          return {
            ...alternate,
            routeReason: `preflight-model-fallback:${alternate.routeReason}`,
          };
        }
      }
      return fail(
        `Provider '${provider.name}' does not support requested model '${model}'`,
        provider.name as ConcreteProviderName,
        model,
      );
    }

    const requirementFailure = this.requirementFailure(provider, intent, model);
    if (requirementFailure) {
      if (intent.providerMode === 'auto' || config.providerFallback === true) {
        const alternate = this.selectFallback(
          intent,
          options,
          new Set([provider.name]),
          config.providerFallbackProvider,
        );
        if (alternate) {
          return {
            ...alternate,
            routeReason:
              (intent.providerMode === 'auto'
                ? 'auto-capability-selection'
                : 'preflight-capability-fallback') + `:${alternate.routeReason}`,
          };
        }
      }
      return { failure: requirementFailure };
    }

    return { provider, model, routeReason, recoveryRoute: false };
  }

  /**
   * Pick a fallback provider for the same logical call: not yet tried, and —
   * to preserve an explicitly requested model — able to serve options.model.
   * Role-default calls use the fine-grained fallback model map when supplied.
   * Candidates satisfying declared effort / native-file requirements sort
   * first; registration order breaks ties.
   */
  private selectFallback(
    intent: CallIntent,
    options: ModelCallOptions,
    triedProviders: Set<string>,
    exactProvider?: ConcreteProviderName,
  ): RouteSelection | null {
    const names = exactProvider
      ? [exactProvider]
      : [...this.extraProviders.keys(), ...this.router.listProviders()];
    const candidates: ModelProvider[] = [];
    const config = this.router.getConfig();
    for (const name of names) {
      if (triedProviders.has(name)) continue;
      // Kimi is an explicit per-audit choice. Ambient credentials or a
      // generic fallback flag do not opt this call into another surface.
      if (name === 'kimi' && exactProvider !== 'kimi' &&
          intent.requestedProvider !== 'kimi' &&
          config.defaultProvider !== 'kimi' &&
          config.providerOverrides?.[intent.role] !== 'kimi') continue;
      const provider = this.getProvider(name);
      if (!provider) continue;
      if (provider.isAvailable?.() === false) continue;
      const model = intent.modelSource === 'explicit'
        ? (intent.requestedModel ?? options.model)
        : (intent.fallbackModels?.[name as ConcreteProviderName] ??
          provider.defaultModelForRole?.(intent.role) ?? options.model);
      if (!provider.supportsModel(model)) continue;
      if (this.requirementFailure(provider, intent, model)) continue;
      candidates.push(provider);
    }
    if (candidates.length === 0) return null;

    const requirementScore = (provider: ModelProvider): number =>
      (intent.requirements.effort &&
      this.resolveEffectiveEffort(
        provider,
        intent.modelSource === 'explicit'
          ? (intent.requestedModel ?? options.model)
          : (intent.fallbackModels?.[provider.name as ConcreteProviderName] ??
            provider.defaultModelForRole?.(intent.role) ?? options.model),
        intent.requirements.effort,
      ) !== null ? 1 : 0) +
      (intent.requirements.nativeFileInspection && provider.supportsNativeFileInspection?.() === true ? 1 : 0);
    candidates.sort((a, b) => requirementScore(b) - requirementScore(a));
    const provider = candidates[0];
    const model = intent.modelSource === 'explicit'
      ? (intent.requestedModel ?? options.model)
      : (intent.fallbackModels?.[provider.name as ConcreteProviderName] ??
        provider.defaultModelForRole?.(intent.role) ?? options.model);
    return {
      provider,
      model,
      routeReason: exactProvider ? `pinned-fallback:${exactProvider}` : 'fallback-candidate',
      recoveryRoute: true,
    };
  }

  private requirementFailure(
    provider: ModelProvider,
    intent: CallIntent,
    model: string,
  ): ProviderFailure | null {
    try {
      provider.validateConfiguration?.(model, intent.role);
    } catch (error) {
      try {
        const attached = extractProviderFailure(error);
        if (attached) return sanitizeProviderFailure(attached);
      } catch {
        // Broken diagnostic accessors do not escape configuration preflight.
      }
      return {
        kind: 'capability_mismatch',
        provider: provider.name as ConcreteProviderName,
        model,
        message: sanitizeProviderMessage(error),
        retryableSameProvider: false,
        fallbackEligible: false,
      };
    }
    const missing: string[] = [];
    if (
      intent.requirements.effort &&
      this.resolveEffectiveEffort(provider, model, intent.requirements.effort) === null
    ) {
      missing.push('effort');
    }
    if (intent.requirements.nativeFileInspection && provider.supportsNativeFileInspection?.() !== true) {
      missing.push('native file inspection');
    }
    if (intent.requirements.inspectionAuthority && provider.supportsInspectionAuthority?.() !== true) {
      missing.push('explicit inspection authority');
    }
    if (intent.requirements.structuredOutput && provider.supportsStructuredOutput?.() !== true) {
      missing.push('structured output');
    }
    if (intent.requirements.customTools && provider.supportsCustomTools?.() !== true) {
      missing.push('custom tools');
    }
    if (intent.requirements.mcpServers && provider.supportsMcpServers?.() !== true) {
      missing.push('MCP servers');
    }
    if (missing.length === 0) return null;
    return {
      kind: 'capability_mismatch',
      provider: provider.name as ConcreteProviderName,
      model,
      message: `Provider '${provider.name}' cannot satisfy required capabilities: ${missing.join(', ')}`,
      retryableSameProvider: false,
      fallbackEligible: false,
    };
  }

  private classify(
    provider: ModelProvider,
    err: unknown,
    model: string,
  ): ProviderFailure {
    try {
      if (typeof provider.classifyError === 'function') {
        return sanitizeProviderFailure(provider.classifyError(err, model));
      }
      return sanitizeProviderFailure(
        classifyProviderError(err, provider.name as ConcreteProviderName, model),
      );
    } catch {
      // A throwing adapter classifier must never escape the runner — that
      // would leave the logical call with zero recorded outcomes. Degrade to
      // a terminal 'provider_internal' classification of the ORIGINAL error.
      const defaults = providerFailureKindDefaults('provider_internal');
      return {
        kind: 'provider_internal',
        provider: provider.name as ConcreteProviderName,
        model,
        message: sanitizeProviderMessage(err),
        retryableSameProvider: defaults.retryableSameProvider,
        fallbackEligible: defaults.fallbackEligible,
      };
    }
  }

  private resolveEffectiveEffort(
    provider: ModelProvider,
    model: string,
    requested: EffortLevel | undefined,
  ): EffortLevel | null | undefined {
    if (!requested) return undefined;
    try {
      if (provider.effectiveEffort) return provider.effectiveEffort(model, requested);
      return provider.supportsEffort() ? requested : null;
    } catch {
      // A capability reporter must not escape routing or leave the call
      // unledgered. Treat a broken reporter as unsupported.
      return null;
    }
  }

  private async waitBeforeRetry(
    failure: ProviderFailure,
    attemptsOnCurrentProvider: number,
    config: ReturnType<ModelRouter['getConfig']>,
    elapsedMs: number,
    signal?: AbortSignal,
  ): Promise<'scheduled' | 'elapsed-cap' | 'cancelled'> {
    const base = Number.isSafeInteger(config.retryBaseDelayMs) && config.retryBaseDelayMs! >= 0
      ? config.retryBaseDelayMs!
      : 5_000;
    const maximum = Number.isSafeInteger(config.retryMaxDelayMs) && config.retryMaxDelayMs! >= 0
      ? config.retryMaxDelayMs!
      : 60_000;
    const elapsedCap = Number.isSafeInteger(config.retryMaxElapsedMs) && config.retryMaxElapsedMs! >= 0
      ? config.retryMaxElapsedMs!
      : 180_000;
    const jitterRatio = typeof config.retryJitterRatio === 'number' &&
      Number.isFinite(config.retryJitterRatio)
      ? Math.max(0, Math.min(1, config.retryJitterRatio))
      : 0.2;
    const exponential = base * 2 ** Math.max(0, attemptsOnCurrentProvider - 1);
    const jittered = exponential * (1 + ((this.random() * 2) - 1) * jitterRatio);
    // Retry-After is an explicit provider floor and is not jittered downward.
    const requested = failure.retryAfterMs ?? jittered;
    const delayMs = Math.max(0, Math.min(maximum, requested));
    if (elapsedMs + delayMs > elapsedCap) return 'elapsed-cap';
    if (delayMs === 0) return 'scheduled';
    try {
      await this.sleep(delayMs, signal);
      return 'scheduled';
    } catch {
      return signal?.aborted ? 'cancelled' : 'elapsed-cap';
    }
  }
}
