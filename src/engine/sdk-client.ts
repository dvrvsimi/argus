/**
 * Model-call entry points used by the audit pipeline.
 *
 * Provider behavior:
 *   - `agentCall()`: force the Claude Agent SDK / OAuth path
 *   - `agentCallRouted()`: force the provider router
 *   - `agentCallAuto()`: use the audit-scoped router when an audit is active
 *
 * Common features passed through when supported by the active provider:
 *   - effort: varies by role (low for recon, high for hunters, max for falsifier)
 *   - cwd: repo path for built-in or custom file tool access (Read/Grep/Glob)
 *   - maxTurns: 1 for single-shot phases, 5+ for investigative phases
 *   - resume: provider-specific reuse token where supported
 *   - maxBudgetUsd: provider-specific spend cap where supported
 */

import type { Tracer } from '../trace/tracer.js';
import type { McpSdkServerConfig } from './tools.js';
import { existsSync, readFileSync } from 'fs';
import { readFile } from 'fs/promises';
import { homedir } from 'os';
import { join, resolve } from 'path';
import {
  getRouter,
  getGlobalRouterSnapshot,
  defaultKimiModelForRole,
  AnthropicProvider,
  ProviderCallRunner,
  errorFromFailure,
  type CallIntent,
  type ModelCallOptions,
  type ModelCallResult,
  type ProviderRole,
  type ConcreteProviderName,
  type ProviderName,
  type ProviderRunResult,
  type EffortLevel,
  type ToolCallRecord,
  type ToolDefinition,
} from '../providers/index.js';
import { normalizePolicyStopReason } from '../providers/refusal.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import { getAuditRuntimeState } from '../runtime/audit-runtime-state.js';
import { combineAbortSignals } from '../runtime/cancellation.js';
import type { CallInspectionAuthority } from '../providers/types.js';
import { getInspectionSession, validateInspectionSession } from '../inspection/inspection-session.js';

function inspectionAuthorityForCall(options: AgentCallOptions, policy: RepositoryAccessPolicy | undefined): CallInspectionAuthority {
  if (options.inspection) {
    if (options.inspection.mode === 'brokered') validateInspectionSession(options.inspection.session, options.inspection.session.root, policy);
    return options.inspection;
  }
  return options.cwd
    ? Object.freeze({ mode: 'brokered', session: getInspectionSession(policy?.root ?? options.cwd, policy) })
    : Object.freeze({ mode: 'supplied-source-only' });
}

// ─── Audit-Scoped Repository Access Policy (roadmap §1.3) ────────────────────
//
// The orchestrator stores this binding in AuditRuntimeState. The module-level
// slot below remains only for standalone calls/tests outside an audit context.
// Every embedded audit model call inherits the async-local policy so providers
// can enforce scope without sharing it with concurrent audits.
//
// LIFETIME: audit-local bindings live for one async audit context and are
// cleared in its `finally`. The root check below remains a fail-closed tripwire
// for stale standalone bindings and incorrect call cwd values.

let currentAccessPolicy: RepositoryAccessPolicy | null = null;

/**
 * Set (or clear, with null) the repository access policy applied to model
 * filesystem tools for all subsequent audit calls in this process.
 */
export function setRepositoryAccessPolicy(policy: RepositoryAccessPolicy | null): void {
  const auditState = getAuditRuntimeState();
  if (auditState) {
    auditState.accessPolicy = policy;
    return;
  }
  currentAccessPolicy = policy;
}

/**
 * Clear the audit-scoped repository access policy. Called by the
 * orchestrator's `finally` path so standalone calls after an audit (or a
 * crashed audit) never inherit stale scope state.
 */
export function clearRepositoryAccessPolicy(): void {
  const auditState = getAuditRuntimeState();
  if (auditState) {
    auditState.accessPolicy = null;
    return;
  }
  currentAccessPolicy = null;
}

/** Visible for tests/diagnostics: the currently attached policy, if any. */
export function getRepositoryAccessPolicy(): RepositoryAccessPolicy | null {
  const auditState = getAuditRuntimeState();
  if (auditState) return auditState.accessPolicy ?? null;
  return currentAccessPolicy;
}

/**
 * Resolve the policy for one call, rejecting cross-root staleness. A policy
 * whose root neither contains nor is contained by the call's cwd belongs to
 * a DIFFERENT audit target — attaching it would classify paths against the
 * wrong repository (failing closed in the wrong places and open in others).
 * That only happens when cleanup was skipped or two audits share a process;
 * both are bugs, so we fail loudly instead of silently mis-scoping.
 *
 * Exported for tests.
 */
export function resolveAccessPolicyForCall(
  options: Pick<AgentCallOptions, 'cwd' | 'callName'>,
): RepositoryAccessPolicy | undefined {
  const policy = getRepositoryAccessPolicy();
  if (!policy) return undefined;
  if (options.cwd) {
    const callRoot = resolve(options.cwd);
    const policyRoot = resolve(policy.root);
    const contained =
      callRoot === policyRoot ||
      callRoot.startsWith(`${policyRoot}/`) ||
      policyRoot.startsWith(`${callRoot}/`);
    if (!contained) {
      const message =
        `[SCOPE] Stale repository access policy detected: attached policy is rooted at ` +
        `${policyRoot} but call '${options.callName}' runs with cwd ${callRoot}. ` +
        `This means a stale standalone binding or incorrect audit cwd was used. ` +
        `Refusing to run the call under the ` +
        `wrong scope.`;
      console.error(message);
      throw new Error(message);
    }
  }
  return policy;
}

// Re-export for consumers that import from sdk-client
export type { EffortLevel, ToolCallRecord };

// ─── Model Role Type ────────────────────────────────────────────────────────
//
// IMPORTANT: Do NOT import model names directly. Use resolveModelForRole(),
// which respects audit-scoped provider and model configuration.

/** Internal — defines the set of valid roles. Not exported. */
const MODEL_ROLES = {
  recon: 'claude-haiku-4-5-20251001',
  hunter: 'claude-sonnet-4-6',
  // Opus 4.7 is the optimal target for `xhigh` effort (see DEFAULT_EFFORT
  // below). Per platform docs, xhigh is the best setting for agentic and
  // coding-heavy work and is what Claude Code uses internally.
  hunter_adversarial: 'claude-opus-4-7',
  meta_hunter: 'claude-opus-4-7',
  validator: 'claude-sonnet-4-6',
  falsifier: 'claude-sonnet-4-6',
} as const;

export type ModelRole = keyof typeof MODEL_ROLES;

const PROVIDER_DEFAULT_MODELS: Record<Exclude<ProviderName, 'auto'>, Record<ModelRole, string>> = {
  anthropic: {
    recon: 'claude-haiku-4-5-20251001',
    hunter: 'claude-sonnet-4-6',
    hunter_adversarial: 'claude-opus-4-7',
    meta_hunter: 'claude-opus-4-7',
    validator: 'claude-sonnet-4-6',
    falsifier: 'claude-sonnet-4-6',
  },
  openai: {
    recon: 'gpt-5-mini',
    hunter: 'gpt-5',
    hunter_adversarial: 'gpt-5',
    meta_hunter: 'gpt-5',
    validator: 'gpt-5',
    falsifier: 'gpt-5',
  },
  kimi: {
    recon: 'kimi-k3',
    hunter: 'kimi-k3',
    hunter_adversarial: 'kimi-k3',
    meta_hunter: 'kimi-k3',
    validator: 'kimi-k3',
    falsifier: 'kimi-k3',
  },
  codex: {
    recon: 'gpt-5.4-mini',
    hunter: 'gpt-5.5',
    hunter_adversarial: 'gpt-5.6-sol',
    meta_hunter: 'gpt-5.6-sol',
    validator: 'gpt-5.5',
    falsifier: 'gpt-5.6-sol',
  },
  'claude-direct': {
    recon: 'claude-haiku-4-5-20251001',
    hunter: 'claude-sonnet-4-6',
    hunter_adversarial: 'claude-opus-4-7',
    meta_hunter: 'claude-opus-4-7',
    validator: 'claude-sonnet-4-6',
    falsifier: 'claude-sonnet-4-6',
  },
};

/**
 * Default effort per role. Overridable per-call via AgentCallOptions.effort.
 * SDK default is 'high' (same as omitting effort entirely).
 * Only set effort when you want something OTHER than high.
 * Source: https://platform.claude.com/docs/en/build-with-claude/effort
 */
export const DEFAULT_EFFORT: Record<ModelRole, EffortLevel> = {
  recon: 'low',            // fast structural analysis, no deep reasoning needed
  hunter: 'high',          // SDK default — balanced
  hunter_adversarial: 'high',  // 'xhigh' truncated outputs on Opus 4.7 (Polygon run 0faba77d burned $4.20 producing 0 candidates from this hunter); 'high' is the SDK default and produces usable output. Restore xhigh only after confirming the response-token ceiling has been raised.
  meta_hunter: 'high',     // composition starts at high; selected graph-heavy calls may raise this to max
  validator: 'high',       // SDK default
  falsifier: 'max',        // thoroughness is critical — must exhaust all checks
} as const;

const CODEX_MODELS_CACHE_PATH = join(homedir(), '.codex', 'models_cache.json');

interface CodexModelsCache {
  models?: Array<{
    slug?: string;
  }>;
}

let cachedCodexAvailableModels: Set<string> | null = null;

function getAvailableCodexModels(): Set<string> {
  if (cachedCodexAvailableModels) return cachedCodexAvailableModels;

  const models = new Set<string>();
  try {
    if (existsSync(CODEX_MODELS_CACHE_PATH)) {
      const raw = readFileSync(CODEX_MODELS_CACHE_PATH, 'utf-8');
      const parsed = JSON.parse(raw) as CodexModelsCache;
      for (const model of parsed.models ?? []) {
        if (typeof model.slug === 'string' && model.slug.length > 0) {
          models.add(model.slug);
        }
      }
    }
  } catch {
    // Fall back to static defaults below.
  }

  cachedCodexAvailableModels = models;
  return models;
}

function pickSupportedCodexModel(role: ModelRole): string {
  const available = getAvailableCodexModels();
  const preferredByRole: Record<ModelRole, string[]> = {
    recon: ['gpt-5.4-mini', 'gpt-5.5', 'gpt-5.4', 'gpt-5.3-codex-spark'],
    hunter: ['gpt-5.5', 'gpt-5.4', 'gpt-5.3-codex-spark'],
    hunter_adversarial: ['gpt-5.6-sol'],
    meta_hunter: ['gpt-5.6-sol'],
    validator: ['gpt-5.5', 'gpt-5.4', 'gpt-5.3-codex-spark'],
    falsifier: ['gpt-5.6-sol'],
  };

  for (const candidate of preferredByRole[role]) {
    if (available.has(candidate)) return candidate;
  }

  return PROVIDER_DEFAULT_MODELS.codex[role];
}

function modelRoleToProviderRole(role: ModelRole): ProviderRole {
  switch (role) {
    case 'recon':
      return 'recon';
    case 'falsifier':
      return 'falsifier';
    case 'validator':
      return 'validator';
    case 'hunter':
      return 'hunter';
    case 'hunter_adversarial':
    case 'meta_hunter':
      return 'meta_hunter';
  }
}

function getModelOverride(role: ModelRole): string | undefined {
  return getAuditRuntimeState()?.modelOverrides?.[role]?.trim() || undefined;
}

function kimiDefaultModelForRole(role: ModelRole): string {
  return defaultKimiModelForRole(role);
}

/**
 * Resolve the concrete model name for a role.
 *
 * Precedence:
 * 1. Audit-scoped role override supplied by CLI/MCP/API
 * 2. Provider-aware default based on the active router configuration
 * 3. Anthropic default when routing is disabled
 */
export function resolveModelForRole(role: ModelRole): string {
  const override = getModelOverride(role);
  if (override) return override;

  if (!isRouterEnabled()) {
    return PROVIDER_DEFAULT_MODELS.anthropic[role];
  }

  const router = getRouter();
  const provider = router.getProviderForRole(modelRoleToProviderRole(role)).name as ConcreteProviderName;
  return resolveModelForProvider(role, provider);
}

/** Resolve the model that a specific provider would receive for this role. */
export function resolveModelForProvider(
  role: ModelRole,
  provider: ConcreteProviderName,
): string {
  const override = getModelOverride(role);
  if (override) return override;

  if (provider === 'codex') {
    return pickSupportedCodexModel(role);
  }
  if (provider === 'kimi') {
    return kimiDefaultModelForRole(role);
  }
  if (provider === 'openai' || provider === 'claude-direct') {
    return PROVIDER_DEFAULT_MODELS[provider][role];
  }

  return PROVIDER_DEFAULT_MODELS.anthropic[role];
}

// ─── Query Options ───────────────────────────────────────────────────────────

export interface AgentCallOptions {
  /** The prompt to send (usually contains code + instructions). */
  prompt: string;
  /**
   * Optional stable user-prompt prefix that the provider should mark
   * cacheable with Anthropic prompt-caching. Logically the audit-wide
   * stable portion of the hunter payload (audit_context, protocol_context,
   * hunter_surface_intent, evidence corpus, source code). When the same
   * prefix recurs across calls (e.g., 8 hunters × 3 rounds in one audit
   * all see identical source under explicit scope), the cache is hit and
   * only the variable tail at `prompt` is billed at full rate.
   *
   * Provider support:
   *   - claude-direct: applied as a cache_control ephemeral marker on the
   *     first user-message text block (the prefix), with the variable
   *     tail in a separate uncached text block.
   *   - anthropic (Claude Agent SDK): NOT applied. The SDK runs Claude
   *     Code as a subprocess and constructs the user message internally;
   *     cache_control is managed by the SDK, not callable from outside.
   *     The two text blocks are joined back into a single string before
   *     forwarding so this provider sees the same total prompt content
   *     it would have received without the split.
   */
  cacheableUserPrefix?: string;
  /** Which model to use. */
  model: string;
  /**
   * Whether `model` is pinned across providers or is the already-resolved
   * default for this call's role. Environment overrides are inferred as
   * explicit; programmatic callers can set this when pinning a model.
   */
  modelSource?: 'explicit' | 'role-default';
  /** System prompt for this call. */
  systemPrompt: string;
  /** Identifier for this call (used in span names, NOT the system prompt). */
  callName: string;
  /** Explicit routing/accounting role. Prefer this over call-name inference. */
  providerRole?: ProviderRole;
  /** MCP servers to attach (e.g., the finding reporter tool). */
  mcpServers?: Record<string, McpSdkServerConfig>;
  /** Provider-agnostic custom tools. */
  customTools?: ToolDefinition[];
  /** Tools to auto-approve (e.g., 'mcp__argus__report_finding'). */
  allowedTools?: string[];
  /** Max turns for the agent loop. Default: 1 (single response). */
  maxTurns?: number;
  /** Working directory — enables built-in file tools when set. */
  cwd?: string;
  inspection?: CallInspectionAuthority;
  /** Built-in tools to enable (e.g., ['Read', 'Grep', 'Glob']). Empty = none. */
  tools?: string[];
  /** Effort level for this call. Overrides role-based default. */
  effort?: EffortLevel;
  /** Provider-specific reuse token, if supported by the active provider. */
  resume?: string;
  /** Per-call spend cap in USD. */
  maxBudgetUsd?: number;
  /** Strict structured output contract for providers that support JSON schemas. */
  outputSchema?: Record<string, unknown>;
  /** Named prompt sections used to produce hash-only provenance telemetry. */
  promptComponents?: Readonly<Record<string, string>>;
  /** Progress callback for long-running provider calls. */
  onProgress?: (phase: string, progress: number, message?: string) => void;
  /** Cancel the logical call, active transport, or pending runner retry. */
  signal?: AbortSignal;
}

function hasInteractiveTooling(options: AgentCallOptions): boolean {
  if (options.inspection?.mode === 'brokered' || (options.cwd && options.inspection?.mode !== 'supplied-source-only')) return true;
  if ((options.customTools?.length ?? 0) > 0) return true;
  if ((options.tools?.length ?? 0) > 0) return true;
  if (options.mcpServers && Object.keys(options.mcpServers).length > 0) return true;
  return false;
}

function normalizeMaxTurns(options: AgentCallOptions): number | undefined {
  const envOverride = Number(process.env.ARGUS_MAX_TURNS);
  const hasEnvOverride = Number.isFinite(envOverride) && envOverride > 0;
  const requested = options.maxTurns;

  // Honour the env override even when the call site didn't ask for a turn count.
  if (requested === undefined && !hasEnvOverride) return undefined;

  // Tool-using calls routinely need a few loops: inspect, refine, emit the
  // final structured answer. Floor of 10 gives enough headroom for typical
  // hunters (3-6 turns normally, 7-9 on bigger files) without letting them
  // spin into deep-reasoning loops at high effort and burn the 600s timeout.
  // The env var is a ceiling-raise — callers requesting smaller budgets
  // explicitly still keep them up to whatever ARGUS_MAX_TURNS sets.
  const floor = hasInteractiveTooling(options) ? 10 : 1;
  const base = requested ?? floor;
  return Math.max(floor, hasEnvOverride ? Math.max(envOverride, base) : base);
}

// ─── Response ────────────────────────────────────────────────────────────────

export interface AgentCallResult {
  /** The text response from the agent. */
  text: string;
  /** Tool calls made during the response (finding reports, etc.). */
  toolCalls: ToolCallRecord[];
  /** Cost of this call in USD (from ResultMessage). */
  costUsd: number;
  /** Token usage. */
  usage: {
    input_tokens: number;
    output_tokens: number;
    cache_creation_input_tokens?: number;
    cache_read_input_tokens?: number;
  };
  /** Duration in milliseconds. */
  durationMs: number;
  /** Provider-specific session/container identifier, when returned. */
  sessionId: string | null;
  /** How the call ended. */
  stopReason: string | null;
  /** Number of turns used. */
  numTurns: number;
  /** Provider diagnostic status when available. */
  providerStatus?: string | null;
  /** Provider-specific execution diagnostics. */
  diagnostics?: Record<string, unknown> | null;
}

// ─── Singleton Provider Instance ─────────────────────────────────────────────

let anthropicProvider: AnthropicProvider | null = null;
let researchContextPromise: Promise<string> | null = null;

async function loadResearchContextInstructions(): Promise<string> {
  if (!researchContextPromise) {
    let baseDir = import.meta.dirname;
    if (baseDir.includes('/dist/')) {
      baseDir = baseDir.replace(/\/dist\/src\/engine\b/, '/src');
    } else {
      baseDir = resolve(baseDir, '..');
    }
    const promptPath = resolve(baseDir, 'prompts/security-research-context.md');
    researchContextPromise = readFile(promptPath, 'utf-8').then((text) => text.trim());
  }
  return researchContextPromise;
}

/** Account for the shared system prefix without exposing its contents to planners. */
export async function agentCallSystemPrefixBytes(): Promise<number> {
  return Buffer.byteLength(`${await loadResearchContextInstructions()}\n\n`, 'utf8');
}

async function withResearchContext(options: AgentCallOptions): Promise<AgentCallOptions> {
  const researchContext = await loadResearchContextInstructions();
  const signal = combineAbortSignals(options.signal, getAuditRuntimeState()?.signal);
  return {
    ...options,
    ...(signal ? { signal } : {}),
    systemPrompt: `${researchContext}\n\n${options.systemPrompt}`,
  };
}

function getAnthropicProvider(): AnthropicProvider {
  if (!anthropicProvider) {
    anthropicProvider = new AnthropicProvider();
  }
  return anthropicProvider;
}

/**
 * Reset the singleton provider instance.
 * Useful for testing to ensure clean state between tests.
 */
export function resetAnthropicProvider(): void {
  anthropicProvider = null;
}

// ─── Core Call Function ──────────────────────────────────────────────────────

/**
 * Execute a single Claude Agent SDK query() call with retry + exponential backoff.
 *
 * Delegates to AnthropicProvider for the actual Agent SDK interaction.
 * Optionally records tracing spans if a tracer + parentSpanId are provided.
 */
export async function agentCall(
  options: AgentCallOptions,
  tracer?: Tracer,
  parentSpanId?: string,
): Promise<AgentCallResult> {
  // Stale-policy tripwire BEFORE any provider instantiation (fix: process-
  // global policy must never leak across audit roots).
  const accessPolicy = resolveAccessPolicyForCall(options);
  const inspection = inspectionAuthorityForCall(options, accessPolicy);
  const provider = getAnthropicProvider();

  // Map AgentCallOptions to ModelCallOptions
  // Note: options.tools (string[]) are built-in tool names, which the provider
  // handles automatically when cwd is set. We need to include them in allowedTools.
  const allAllowedTools = [
    ...(options.allowedTools ?? []),
    ...(options.cwd ? ['Read', 'Grep', 'Glob'] : []),
    ...(options.tools ?? []),  // built-in tools also need to be in allowed
  ];

  const modelOptions: ModelCallOptions = {
    prompt: options.prompt,
    cacheableUserPrefix: options.cacheableUserPrefix,
    systemPrompt: options.systemPrompt,
    model: options.model,
    callName: options.callName,
    tools: options.customTools,
    // Don't pass options.tools (string[]) as ModelCallOptions.tools (ToolDefinition[])
    // The provider auto-adds built-in tools when cwd is set
    allowedTools: allAllowedTools,
    maxTurns: normalizeMaxTurns(options),
    cwd: options.cwd,
    inspection,
    accessPolicy,
    effort: options.effort,
    resume: options.resume,
    maxBudgetUsd: options.maxBudgetUsd,
    mcpServers: options.mcpServers,
    outputSchema: options.outputSchema,
    promptComponents: options.promptComponents,
    onProgress: options.onProgress,
    signal: options.signal,
  };

  // Roadmap §2.2: execute through the runner (strict anthropic intent, using
  // the SDK singleton) so the logical call is recorded in the attempt ledger.
  const runner = new ProviderCallRunner(getRouter(), { extraProviders: [provider] });
  const result = resultFromRun(
    await runner.runForResult(
      buildCallIntent(options, { providerMode: 'strict', requestedProvider: 'anthropic' }),
      modelOptions,
      tracer,
      parentSpanId,
    ),
  );

  return {
    text: result.text,
    toolCalls: result.toolCalls,
    costUsd: result.costUsd,
    usage: result.usage,
    durationMs: result.durationMs,
    sessionId: result.sessionId,
    stopReason: normalizePolicyStopReason(result.stopReason, result.text, result.providerStatus),
    numTurns: result.numTurns,
    providerStatus: result.providerStatus,
    diagnostics: result.diagnostics,
  };
}

// ─── Router Integration ─────────────────────────────────────────────────────

/**
 * Check if provider routing is enabled by audit-scoped or explicit
 * programmatic configuration.
 */
export function isRouterEnabled(): boolean {
  const auditState = getAuditRuntimeState();
  if (auditState) return auditState.routerEnabled;
  return getGlobalRouterSnapshot() !== undefined;
}

/**
 * Infer the provider role from a call name.
 * Used to route calls to the appropriate provider.
 */
function inferRole(callName: string): ProviderRole {
  const lower = callName.toLowerCase();
  if (lower.includes('recon') || lower.includes('synthesis')) return 'recon';
  if (lower.includes('hunter') && lower.includes('meta')) return 'meta_hunter';
  if (lower.includes('hunter')) return 'hunter';
  if (lower.includes('falsif')) return 'falsifier';
  if (lower.includes('valid')) return 'validator';
  return 'hunter'; // Default to hunter for unmatched calls
}

/** Resolve the routing role, preferring an explicit caller-supplied value. */
export function providerRoleForCall(
  options: Pick<AgentCallOptions, 'callName' | 'providerRole'>,
): ProviderRole {
  return options.providerRole ?? inferRole(options.callName);
}

/**
 * Classify replay safety for the complete call. MCP servers are conservative
 * because their tool metadata is opaque here. Custom tools must opt into a
 * replay-safe effect; missing metadata is non-idempotent by default.
 */
export function sideEffectClassForCall(
  options: Pick<AgentCallOptions, 'mcpServers' | 'customTools' | 'cwd'>,
): CallIntent['sideEffectClass'] {
  const hasMcpServers =
    options.mcpServers !== undefined && Object.keys(options.mcpServers).length > 0;
  const customTools = options.customTools ?? [];
  const hasPossiblyNonIdempotentCustomTool = customTools.some(
    (tool) => (tool.effect ?? 'non-idempotent') === 'non-idempotent',
  );
  if (hasMcpServers || hasPossiblyNonIdempotentCustomTool) return 'non-idempotent';
  if (customTools.length > 0 || options.cwd) return 'idempotent';
  return 'none';
}

// ─── Typed-outcome wiring (roadmap §2.2–§2.3) ────────────────────────────────
//
// Both entry points below execute through ProviderCallRunner so every logical
// call lands in the audit-scoped attempt ledger with a typed terminal
// outcome. The RETURNED shape (and thrown-error behavior) is unchanged:
// in-band refusals return normally and thrown provider errors still throw.

/**
 * Build the CallIntent for one call. Explicit provider configuration
 * (audit-scoped provider / role overrides, or agentCall's forced anthropic
 * path) maps to strict mode.
 */
function buildCallIntent(
  options: AgentCallOptions,
  routing: { providerMode: 'strict' | 'auto'; requestedProvider?: Exclude<ProviderName, 'auto'> },
): CallIntent {
  const role = providerRoleForCall(options);
  const lowerCallName = options.callName.toLowerCase();
  const modelRole: ModelRole =
    (role === 'hunter' || role === 'meta_hunter') && lowerCallName.includes('adversarial')
    ? 'hunter_adversarial'
    : role;
  const explicitModel = getModelOverride(modelRole);
  const modelSource = options.modelSource ?? (
    explicitModel !== undefined && explicitModel === options.model
      ? 'explicit'
      : 'role-default'
  );
  const hasMcpServers =
    options.mcpServers !== undefined && Object.keys(options.mcpServers).length > 0;
  const hasCustomTools = (options.customTools?.length ?? 0) > 0;
  return {
    role,
    providerMode: routing.providerMode,
    ...(routing.requestedProvider ? { requestedProvider: routing.requestedProvider } : {}),
    requestedModel: options.model,
    modelSource,
    ...(modelSource === 'role-default'
      ? {
          fallbackModels: {
            anthropic: PROVIDER_DEFAULT_MODELS.anthropic[modelRole],
            openai: PROVIDER_DEFAULT_MODELS.openai[modelRole],
            kimi: kimiDefaultModelForRole(modelRole),
            codex: pickSupportedCodexModel(modelRole),
            'claude-direct': PROVIDER_DEFAULT_MODELS['claude-direct'][modelRole],
          },
        }
      : {}),
    requirements: {
      inspectionAuthority: true,
      // Anthropic's Agent SDK cannot combine outputFormat with an active tool
      // loop. In that mode outputSchema remains a parser/prompt contract rather
      // than a hard transport capability.
      ...(options.outputSchema && !hasInteractiveTooling(options)
        ? { structuredOutput: true }
        : {}),
      ...(hasCustomTools ? { customTools: true } : {}),
      ...(hasMcpServers ? { mcpServers: true } : {}),
      // ARGUS_CODEX_NATIVE_MODE is a Codex transport choice, not a portable
      // requirement on the logical call. Cross-provider recovery still uses
      // the same scoped cwd/access policy through brokered provider tools.
      // Normal pipeline effort is best-effort. The runner still records the
      // requested and provider-effective values (including effective=null),
      // but a model such as Claude Haiku must not fail recon merely because
      // it has no explicit effort knob. Handcrafted CallIntents may declare a
      // hard `requirements.effort` when exact effort control is mandatory.
    },
    sideEffectClass: sideEffectClassForCall(options),
  };
}

export interface AgentCallRoutePreview {
  provider: ConcreteProviderName;
  model: string;
  contextCapacityTrusted: boolean;
}

/** Reuse dispatch routing for prompt capacity planning, including enabled fallbacks. */
export function previewAgentCallRoutes(options: AgentCallOptions): AgentCallRoutePreview[] {
  const role = providerRoleForCall(options);
  const trusted = (provider: { contextCapacityTrusted?: (model: string, role: ProviderRole) => boolean } | undefined, model: string): boolean => {
    try { return provider?.contextCapacityTrusted?.(model, role) === true; } catch { return false; }
  };
  const routingEnabled = isRouterEnabled();
  const sdkProvider = routingEnabled ? undefined : getAnthropicProvider();
  const auditState = getAuditRuntimeState();
  // Preview must not create the standalone router and accidentally enable
  // routing. A forced-SDK call can still use an already retained audit
  // router's fallbacks, just as agentCall's runner does at dispatch.
  const router = routingEnabled ? getRouter() : auditState ? auditState.router : getGlobalRouterSnapshot()?.router;
  if (!router) return [{ provider: 'anthropic', model: options.model,
    contextCapacityTrusted: trusted(sdkProvider, options.model) }];
  const config = router.getConfig();
  const configured = routingEnabled ? config.providerOverrides?.[role] ?? config.defaultProvider : 'anthropic';
  return new ProviderCallRunner(router, sdkProvider ? { extraProviders: [sdkProvider] } : {}).previewRoutes(buildCallIntent(options, {
    providerMode: configured === 'auto' ? 'auto' : 'strict',
    ...(configured !== 'auto' ? { requestedProvider: configured } : {}),
  }), {
    prompt: options.prompt, systemPrompt: options.systemPrompt, model: options.model, callName: options.callName,
    ...(options.outputSchema ? { outputSchema: options.outputSchema } : {}),
  }).map((route) => ({ ...route, contextCapacityTrusted: trusted(
    sdkProvider && route.provider === 'anthropic' ? sdkProvider : router.getProvider(route.provider), route.model,
  ) }));
}

/**
 * Convert a runner result back to the legacy ModelCallResult contract:
 * completed and in-band-refused calls return the provider result unchanged;
 * everything else re-throws the original provider error (which carries the
 * typed .providerFailure classification).
 */
function resultFromRun(run: ProviderRunResult): ModelCallResult {
  if (run.outcome.kind === 'completed') return run.outcome.result;
  if (run.result) return run.result;
  if (run.error) throw run.error;
  throw errorFromFailure(run.outcome.failure);
}

/**
 * Execute a model call through the provider router.
 *
 * This allows runtime switching between Anthropic, OpenAI, and other providers
 * based on configuration. Useful for:
 * - Using free OpenAI credits for specific phases
 * - A/B testing different providers
 * - Fallback when one provider is unavailable
 *
 * @param options Same options as agentCall
 * @param tracer Optional tracer for span logging
 * @param parentSpanId Optional parent span for tracing
 */
export async function agentCallRouted(
  options: AgentCallOptions,
  tracer?: Tracer,
  parentSpanId?: string,
): Promise<AgentCallResult> {
  // getRouter() reuses the router initialized once by the audit entrypoint;
  // individual calls never rebuild configuration from ambient state.
  const accessPolicy = resolveAccessPolicyForCall(options);
  const inspection = inspectionAuthorityForCall(options, accessPolicy);
  const router = getRouter();
  const role = providerRoleForCall(options);

  // Construct allowedTools the same way as agentCall:
  // Both MCP tool names and built-in tool names must be included
  // for permissionMode: 'dontAsk' to auto-approve them.
  const allAllowedTools = [
    ...(options.allowedTools ?? []),
    ...(options.cwd ? ['Read', 'Grep', 'Glob'] : []),
    ...(options.tools ?? []),
  ];

  const modelOptions: ModelCallOptions = {
    prompt: options.prompt,
    cacheableUserPrefix: options.cacheableUserPrefix,
    systemPrompt: options.systemPrompt,
    model: options.model,
    callName: options.callName,
    tools: options.customTools,
    allowedTools: allAllowedTools,
    maxTurns: normalizeMaxTurns(options),
    cwd: options.cwd,
    inspection,
    accessPolicy,
    effort: options.effort,
    resume: options.resume,
    maxBudgetUsd: options.maxBudgetUsd,
    mcpServers: options.mcpServers,
    outputSchema: options.outputSchema,
    promptComponents: options.promptComponents,
    onProgress: options.onProgress,
    signal: options.signal,
  };

  // Roadmap §2.2/§2.3: execute through the runner. An explicitly configured
  // provider (audit default / role override) is strict intent — no silent
  // failure fallback (the router's model-based rerouting is preserved inside
  // the runner); 'auto' stays auto. The returned shape is unchanged.
  const routerConfig = router.getConfig();
  const configuredProvider = routerConfig.providerOverrides?.[role] ?? routerConfig.defaultProvider;
  const runner = new ProviderCallRunner(router);
  const result = resultFromRun(
    await runner.runForResult(
      buildCallIntent(options, {
        providerMode: configuredProvider === 'auto' ? 'auto' : 'strict',
        ...(configuredProvider !== 'auto' ? { requestedProvider: configuredProvider } : {}),
      }),
      modelOptions,
      tracer,
      parentSpanId,
    ),
  );

  return {
    text: result.text,
    toolCalls: result.toolCalls,
    costUsd: result.costUsd,
    usage: result.usage,
    durationMs: result.durationMs,
    sessionId: result.sessionId,
    stopReason: normalizePolicyStopReason(result.stopReason, result.text, result.providerStatus),
    numTurns: result.numTurns,
    providerStatus: result.providerStatus,
    diagnostics: result.diagnostics,
  };
}

/**
 * Unified entry point that routes based on configuration.
 *
 * Audit-scoped or explicit programmatic router configuration uses the
 * provider router. Standalone calls without it use the Claude Agent SDK path.
 */
export async function agentCallAuto(
  options: AgentCallOptions,
  tracer?: Tracer,
  parentSpanId?: string,
): Promise<AgentCallResult> {
  const contextualOptions = await withResearchContext(options);
  if (isRouterEnabled()) {
    return agentCallRouted(contextualOptions, tracer, parentSpanId);
  }
  return agentCall(contextualOptions, tracer, parentSpanId);
}
