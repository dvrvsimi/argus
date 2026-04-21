/**
 * Agent SDK query() wrapper.
 *
 * Wraps @anthropic-ai/claude-agent-sdk with argus-specific defaults.
 * Authentication: OAuth via `claude login` (Max subscription).
 * No ANTHROPIC_API_KEY required.
 *
 * SDK features used:
 *   - effort: varies by role (low for recon, high for hunters, max for falsifier)
 *   - cwd: repo path for built-in tool access (Read/Grep/Glob)
 *   - tools: built-in tools enabled for multi-turn phases (falsification, hunting)
 *   - maxTurns: 1 for single-shot phases, 5+ for investigative phases
 *   - permissionMode: 'dontAsk' + allowedTools (locked down — only listed tools run)
 *     NOTE: bypassPermissions auto-approves ALL tools including Bash/Write/Edit.
 *     dontAsk + allowedTools = only listed tools approved, everything else denied.
 *   - resume: session reuse for prompt caching across perspectives
 *   - maxBudgetUsd: per-call spend cap (soft cap, checked between turns)
 *
 * Provider Routing:
 *   When USE_ROUTER is enabled (env ARGUS_USE_ROUTER=true), calls are routed
 *   through the provider abstraction layer, allowing runtime switching between
 *   Anthropic, OpenAI, and other providers.
 */

import type { Tracer } from '../trace/tracer.js';
import type { McpSdkServerConfig } from './tools.js';
import {
  getRouter,
  AnthropicProvider,
  type ProviderRole,
  type ProviderName,
  type EffortLevel,
  type ToolCallRecord,
  type ToolDefinition,
} from '../providers/index.js';

// Re-export for consumers that import from sdk-client
export type { EffortLevel, ToolCallRecord };

// ─── Model Role Type ────────────────────────────────────────────────────────
//
// IMPORTANT: Do NOT import model names directly. Use resolveModelForRole()
// which respects provider config and env overrides.

/** Internal — defines the set of valid roles. Not exported. */
const MODEL_ROLES = {
  recon: 'claude-haiku-4-5-20251001',
  hunter: 'claude-sonnet-4-6',
  hunter_adversarial: 'claude-opus-4-6',
  validator: 'claude-sonnet-4-6',
  falsifier: 'claude-sonnet-4-6',
} as const;

export type ModelRole = keyof typeof MODEL_ROLES;

const PROVIDER_DEFAULT_MODELS: Record<Exclude<ProviderName, 'auto'>, Record<ModelRole, string>> = {
  anthropic: {
    recon: 'claude-haiku-4-5-20251001',
    hunter: 'claude-sonnet-4-6',
    hunter_adversarial: 'claude-opus-4-6',
    validator: 'claude-sonnet-4-6',
    falsifier: 'claude-sonnet-4-6',
  },
  openai: {
    recon: 'gpt-5-mini',
    hunter: 'gpt-5',
    hunter_adversarial: 'gpt-5',
    validator: 'gpt-5',
    falsifier: 'gpt-5',
  },
  codex: {
    recon: 'gpt-5-mini',
    hunter: 'gpt-5',
    hunter_adversarial: 'gpt-5',
    validator: 'gpt-5',
    falsifier: 'gpt-5',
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
  hunter_adversarial: 'xhigh',  // creative attack chains need deeper reasoning
  validator: 'high',       // SDK default
  falsifier: 'max',        // thoroughness is critical — must exhaust all checks
} as const;

function modelRoleToProviderRole(role: ModelRole): ProviderRole {
  switch (role) {
    case 'recon':
      return 'recon';
    case 'falsifier':
      return 'falsifier';
    case 'validator':
      return 'validator';
    case 'hunter':
    case 'hunter_adversarial':
      return 'hunter';
  }
}

function getEnvModelOverride(role: ModelRole): string | undefined {
  const specificKey = `ARGUS_${role.toUpperCase()}_MODEL`;
  return process.env[specificKey] ?? process.env.ARGUS_MODEL;
}

/**
 * Resolve the concrete model name for a role.
 *
 * Precedence:
 * 1. Explicit role-specific env override (e.g. ARGUS_RECON_MODEL)
 * 2. Global env override (ARGUS_MODEL)
 * 3. Provider-aware default based on the active router configuration
 * 4. Anthropic default when routering is disabled
 */
export function resolveModelForRole(role: ModelRole): string {
  const envOverride = getEnvModelOverride(role);
  if (envOverride) return envOverride;

  if (!isRouterEnabled()) {
    return PROVIDER_DEFAULT_MODELS.anthropic[role];
  }

  const router = getRouter();
  const provider = router.getProviderForRole(modelRoleToProviderRole(role)).name;
  if (provider === 'openai' || provider === 'codex') {
    return PROVIDER_DEFAULT_MODELS[provider][role];
  }

  return PROVIDER_DEFAULT_MODELS.anthropic[role];
}

// ─── Query Options ───────────────────────────────────────────────────────────

export interface AgentCallOptions {
  /** The prompt to send (usually contains code + instructions). */
  prompt: string;
  /** Which model to use. */
  model: string;
  /** System prompt for this call. */
  systemPrompt: string;
  /** Identifier for this call (used in span names, NOT the system prompt). */
  callName: string;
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
  /** Built-in tools to enable (e.g., ['Read', 'Grep', 'Glob']). Empty = none. */
  tools?: string[];
  /** Effort level for this call. Overrides role-based default. */
  effort?: EffortLevel;
  /** Resume a previous session by ID (for prompt caching). */
  resume?: string;
  /** Per-call spend cap in USD. */
  maxBudgetUsd?: number;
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
  usage: { input_tokens: number; output_tokens: number };
  /** Duration in milliseconds. */
  durationMs: number;
  /** Session ID (for session reuse / prompt caching). */
  sessionId: string | null;
  /** How the call ended. */
  stopReason: string | null;
  /** Number of turns used. */
  numTurns: number;
}

// ─── Singleton Provider Instance ─────────────────────────────────────────────

let anthropicProvider: AnthropicProvider | null = null;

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
 * Execute a single Agent SDK query() call with retry + exponential backoff.
 *
 * Delegates to AnthropicProvider for the actual SDK interaction.
 * Optionally records tracing spans if a tracer + parentSpanId are provided.
 */
export async function agentCall(
  options: AgentCallOptions,
  tracer?: Tracer,
  parentSpanId?: string,
): Promise<AgentCallResult> {
  const provider = getAnthropicProvider();

  // Map AgentCallOptions to ModelCallOptions
  // Note: options.tools (string[]) are built-in tool names, which the provider
  // handles automatically when cwd is set. We need to include them in allowedTools.
  const allAllowedTools = [
    ...(options.allowedTools ?? []),
    ...(options.tools ?? []),  // built-in tools also need to be in allowed
  ];

  const result = await provider.call(
    {
      prompt: options.prompt,
      systemPrompt: options.systemPrompt,
      model: options.model,
      callName: options.callName,
      tools: options.customTools,
      // Don't pass options.tools (string[]) as ModelCallOptions.tools (ToolDefinition[])
      // The provider auto-adds built-in tools when cwd is set
      allowedTools: allAllowedTools,
      maxTurns: options.maxTurns,
      cwd: options.cwd,
      effort: options.effort,
      resume: options.resume,
      maxBudgetUsd: options.maxBudgetUsd,
      mcpServers: options.mcpServers,
    },
    tracer,
    parentSpanId,
  );

  return {
    text: result.text,
    toolCalls: result.toolCalls,
    costUsd: result.costUsd,
    usage: result.usage,
    durationMs: result.durationMs,
    sessionId: result.sessionId,
    stopReason: result.stopReason,
    numTurns: result.numTurns,
  };
}

// ─── Router Integration ─────────────────────────────────────────────────────

/**
 * Check if provider routing is enabled.
 * Set ARGUS_USE_ROUTER=true to use the multi-provider router.
 */
export function isRouterEnabled(): boolean {
  return process.env.ARGUS_USE_ROUTER === 'true';
}

/**
 * Infer the provider role from a call name.
 * Used to route calls to the appropriate provider.
 */
function inferRole(callName: string): ProviderRole {
  const lower = callName.toLowerCase();
  if (lower.includes('recon')) return 'recon';
  if (lower.includes('hunter')) return 'hunter';
  if (lower.includes('falsif')) return 'falsifier';
  if (lower.includes('valid')) return 'validator';
  return 'hunter'; // Default to hunter for unmatched calls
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
  // getRouter() reuses the existing singleton. initRouterFromEnv() should be
  // called once at startup (in the orchestrator), not on every call.
  const router = getRouter();
  const role = inferRole(options.callName);

  // Construct allowedTools the same way as agentCall:
  // Both MCP tool names and built-in tool names must be included
  // for permissionMode: 'dontAsk' to auto-approve them.
  const allAllowedTools = [
    ...(options.allowedTools ?? []),
    ...(options.tools ?? []),
  ];

  const result = await router.call(
    role,
    {
      prompt: options.prompt,
      systemPrompt: options.systemPrompt,
      model: options.model,
      callName: options.callName,
      tools: options.customTools,
      allowedTools: allAllowedTools,
      maxTurns: options.maxTurns,
      cwd: options.cwd,
      effort: options.effort,
      resume: options.resume,
      maxBudgetUsd: options.maxBudgetUsd,
      mcpServers: options.mcpServers,
    },
    tracer,
    parentSpanId,
  );

  return {
    text: result.text,
    toolCalls: result.toolCalls,
    costUsd: result.costUsd,
    usage: result.usage,
    durationMs: result.durationMs,
    sessionId: result.sessionId,
    stopReason: result.stopReason,
    numTurns: result.numTurns,
  };
}

/**
 * Unified entry point that routes based on configuration.
 *
 * When ARGUS_USE_ROUTER=true, uses the provider router.
 * Otherwise, uses direct Anthropic SDK call.
 */
export async function agentCallAuto(
  options: AgentCallOptions,
  tracer?: Tracer,
  parentSpanId?: string,
): Promise<AgentCallResult> {
  if (isRouterEnabled()) {
    return agentCallRouted(options, tracer, parentSpanId);
  }
  return agentCall(options, tracer, parentSpanId);
}
