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
 *   - Explicit provider selection is strict: no failure fallback unless
 *     RouterConfig.providerFallback is explicitly enabled. (Model-based
 *     rerouting — the configured provider can't serve the requested model —
 *     is preserved from router.call; it is intentional.)
 *   - The provider is selected before any role-default model; an explicitly
 *     requested model is preserved or the call fails clearly with
 *     capability_mismatch.
 *   - Fallback is NEVER allowed after a non-idempotent logical call has
 *     committed tool effects (conservative: any executed tool call on a
 *     'non-idempotent' call blocks fallback).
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
  ModelCallOptions,
  ModelCallResult,
  ModelProvider,
  ProviderAttempt,
  ProviderCallOutcome,
  ProviderFailure,
  ProviderName,
} from './types.js';
import {
  attachProviderFailure,
  classifyProviderError,
  errorFromFailure,
  refusalFailureFromResult,
} from './outcomes.js';
import { getAttemptLedger } from './attempt-ledger.js';
import type { ModelRouter } from './router.js';
import type { Tracer } from '../trace/tracer.js';

type ConcreteProviderName = Exclude<ProviderName, 'auto'>;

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
  routeReason: string;
}

const warnedRunnerCapabilities = new Set<string>();

export class ProviderCallRunner {
  private readonly extraProviders = new Map<string, ModelProvider>();

  constructor(
    private readonly router: ModelRouter,
    options: { extraProviders?: ModelProvider[] } = {},
  ) {
    // Extra providers shadow router registrations. Used by agentCall to pin
    // the Anthropic SDK singleton while still flowing through the runner.
    for (const provider of options.extraProviders ?? []) {
      this.extraProviders.set(provider.name, provider);
    }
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
    const callStartedAt = new Date().toISOString();
    const callStartMs = Date.now();
    const attempts: ProviderAttempt[] = [];
    const triedProviders = new Set<string>();
    const config = this.router.getConfig();
    const maxAttemptsPerProvider = Math.max(1, config.maxAttemptsPerProvider ?? 1);
    // Conservative fallback gate: once a non-idempotent logical call commits
    // ANY tool effect, replaying the task against another provider could
    // double-apply side effects (roadmap §2.3).
    let nonIdempotentEffectsCommitted = false;
    let refusalForwarded = false;

    const finish = (outcome: ProviderCallOutcome, result?: ModelCallResult, error?: Error): ProviderRunResult => {
      const ledger = getAttemptLedger();
      if (ledger) {
        ledger.record({
          callId,
          callName: options.callName,
          intent,
          startedAt: callStartedAt,
          durationMs: Date.now() - callStartMs,
          outcome,
        });
      }
      return { outcome, result, error };
    };

    const failTerminal = (failure: ProviderFailure, error?: Error): ProviderRunResult => {
      const terminalError = error ?? errorFromFailure(failure);
      return finish({ kind: 'failed', failure, attempts }, undefined, terminalError);
    };

    // ── route-selected ──
    const initialRoute = this.resolveRoute(intent, options);
    if ('failure' in initialRoute) {
      return failTerminal(initialRoute.failure);
    }
    let selection: RouteSelection = initialRoute;
    let attemptCounter = 0;
    let attemptsOnCurrentProvider = 0;

    // ── attempting ──
    for (;;) {
      const provider = selection.provider;
      const providerName = provider.name as ConcreteProviderName;
      triedProviders.add(providerName);
      attemptsOnCurrentProvider++;

      const attemptStartedAt = new Date().toISOString();
      const attemptStartMs = Date.now();
      const attemptId = `${callId}_attempt_${++attemptCounter}`;

      try {
        const result = await provider.call(options, tracer, parentSpanId);
        const toolEffectsCommitted = result.toolCalls.length > 0;
        if (toolEffectsCommitted && intent.sideEffectClass === 'non-idempotent') {
          nonIdempotentEffectsCommitted = true;
        }
        const attemptBase = {
          attemptId,
          provider: providerName,
          model: options.model,
          startedAt: attemptStartedAt,
          durationMs: Date.now() - attemptStartMs,
          routeReason: selection.routeReason,
          usage: result.usage,
          toolEffectsCommitted,
        };

        // In-band policy refusal → 'refused' terminal (unless explicitly
        // configured fallback forwards the bounded task once).
        const refusal = refusalFailureFromResult(providerName, options.model, result);
        if (refusal) {
          attempts.push({ ...attemptBase, outcome: 'refused', failure: refusal });
          const refusalFallbackAllowed =
            config.refusalFallback === true &&
            !refusalForwarded &&
            !nonIdempotentEffectsCommitted;
          if (refusalFallbackAllowed) {
            const next = this.selectFallback(intent, options, triedProviders);
            if (next) {
              refusalForwarded = true;
              attemptsOnCurrentProvider = 0;
              selection = { ...next, routeReason: `refusal-fallback:${next.routeReason}` };
              continue;
            }
          }
          return finish({ kind: 'refused', failure: refusal, attempts }, result);
        }

        // ── completed ──
        attempts.push({ ...attemptBase, outcome: 'completed' });
        return finish({ kind: 'completed', result, attempts }, result);
      } catch (caught) {
        const failure = this.classify(provider, caught, options.model);
        const error =
          caught instanceof Error ? caught : new Error(failure.message);
        // Ensure the thrown error carries the typed classification even when
        // the adapter didn't attach it itself.
        attachProviderFailure(error, failure);
        attempts.push({
          attemptId,
          provider: providerName,
          model: options.model,
          startedAt: attemptStartedAt,
          durationMs: Date.now() - attemptStartMs,
          outcome: failure.kind === 'cancelled' ? 'cancelled' : 'failed',
          routeReason: selection.routeReason,
          failure,
          toolEffectsCommitted: false,
        });

        // ── cancelled: never retried, never replayed elsewhere ──
        if (failure.kind === 'cancelled') {
          return failTerminal(failure, error);
        }

        // ── retry-scheduled: providers own their internal retry loops, so
        // this only fires when maxAttemptsPerProvider was explicitly raised ──
        if (
          failure.retryableSameProvider &&
          attemptsOnCurrentProvider < maxAttemptsPerProvider
        ) {
          selection = { provider, routeReason: `retry-same-provider:${failure.kind}` };
          continue;
        }

        // ── fallback-selected ──
        const failureFallbackAllowed =
          intent.providerMode === 'auto' || config.providerFallback === true;
        if (
          failure.fallbackEligible &&
          failureFallbackAllowed &&
          !nonIdempotentEffectsCommitted
        ) {
          const next = this.selectFallback(intent, options, triedProviders);
          if (next) {
            attemptsOnCurrentProvider = 0;
            selection = { ...next, routeReason: `fallback-after-${failure.kind}:${next.routeReason}` };
            continue;
          }
        }

        // ── failed-terminal ──
        return failTerminal(failure, error);
      }
    }
  }

  // ─── Routing ────────────────────────────────────────────────────────────

  private getProvider(name: string): ModelProvider | undefined {
    return this.extraProviders.get(name) ?? this.router.getProvider(name);
  }

  /**
   * Initial route selection. Provider is chosen before the role-default model;
   * an explicitly requested model is preserved (via the router's intentional
   * model-based rerouting) or the call fails clearly with capability_mismatch.
   */
  private resolveRoute(
    intent: CallIntent,
    options: ModelCallOptions,
  ): RouteSelection | { failure: ProviderFailure } {
    const config = this.router.getConfig();
    const fail = (message: string): { failure: ProviderFailure } => ({
      failure: {
        kind: 'capability_mismatch',
        provider: intent.requestedProvider ?? 'anthropic',
        model: options.model,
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
        return fail(
          `Requested provider '${intent.requestedProvider}' is not registered`,
        );
      }
      routeReason = 'explicit-provider';
    } else {
      const configured =
        config.providerOverrides?.[intent.role] ?? config.defaultProvider;
      try {
        provider = this.router.getProviderForRole(intent.role);
      } catch (err) {
        return fail(err instanceof Error ? err.message : String(err));
      }
      routeReason =
        configured === 'auto'
          ? 'auto-selection'
          : config.providerOverrides?.[intent.role]
            ? 'role-override'
            : 'role-default';
    }

    // Model capability. Preserves router.call's intentional behavior: when the
    // selected provider can't serve the requested model, reroute to the
    // provider that can — the requested model itself is never rewritten. With
    // no supporting provider, fail clearly.
    if (!provider.supportsModel(options.model)) {
      try {
        const alt = this.router.getProviderForModel(options.model);
        console.warn(
          `[Router] Configured provider '${provider.name}' doesn't support model '${options.model}', ` +
            `using '${alt.name}' instead`,
        );
        provider = alt;
        routeReason = 'model-reroute';
      } catch {
        return fail(
          `No registered provider supports the requested model '${options.model}' ` +
            `(modelSource: ${intent.modelSource})`,
        );
      }
    }

    // Capability warnings — same once-per-process behavior as router.call.
    if (options.effort && !provider.supportsEffort()) {
      const key = `${provider.name}:effort`;
      if (!warnedRunnerCapabilities.has(key) && provider.name !== 'codex') {
        warnedRunnerCapabilities.add(key);
        console.warn(
          `[Router] Provider '${provider.name}' doesn't support effort levels, ignoring`,
        );
      }
    }
    if (options.cwd && !provider.supportsBuiltInTools()) {
      const key = `${provider.name}:builtin-tools`;
      if (!warnedRunnerCapabilities.has(key)) {
        warnedRunnerCapabilities.add(key);
        const detail =
          provider.name === 'codex'
            ? "doesn't expose Anthropic-style Read/Grep/Glob tools through this provider; using Argus-provided source context (Codex native repo inspection is opt-in)"
            : "doesn't have built-in file tools, using custom implementations";
        console.warn(`[Router] Provider '${provider.name}' ${detail}`);
      }
    }

    return { provider, routeReason };
  }

  /**
   * Pick a fallback provider for the same logical call: not yet tried, and —
   * to preserve an explicitly requested model — able to serve options.model.
   * Candidates satisfying declared effort / native-file requirements sort
   * first; registration order breaks ties.
   */
  private selectFallback(
    intent: CallIntent,
    options: ModelCallOptions,
    triedProviders: Set<string>,
  ): RouteSelection | null {
    const names = [...this.extraProviders.keys(), ...this.router.listProviders()];
    const candidates: ModelProvider[] = [];
    for (const name of names) {
      if (triedProviders.has(name)) continue;
      const provider = this.getProvider(name);
      if (!provider) continue;
      if (!provider.supportsModel(options.model)) continue;
      candidates.push(provider);
    }
    if (candidates.length === 0) return null;

    const requirementScore = (provider: ModelProvider): number =>
      (intent.requirements.effort && provider.supportsEffort() ? 1 : 0) +
      (intent.requirements.nativeFileInspection && provider.supportsBuiltInTools() ? 1 : 0);
    candidates.sort((a, b) => requirementScore(b) - requirementScore(a));
    return { provider: candidates[0], routeReason: 'fallback-candidate' };
  }

  private classify(
    provider: ModelProvider,
    err: unknown,
    model: string,
  ): ProviderFailure {
    if (typeof provider.classifyError === 'function') {
      return provider.classifyError(err, model);
    }
    return classifyProviderError(err, provider.name as ConcreteProviderName, model);
  }
}
