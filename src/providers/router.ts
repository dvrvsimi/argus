/**
 * Model Router
 *
 * Routes agent calls to the appropriate provider based on:
 * - Role (recon, hunter, meta-hunter, falsifier, validator)
 * - Model name (claude-*, gpt-*, o3-*, etc.)
 * - Configuration overrides
 */

import type {
  ModelProvider,
  ModelCallOptions,
  ModelCallResult,
  ProviderRole,
  ProviderName,
  RouterConfig,
} from './types.js';
import { AnthropicProvider } from './anthropic.js';
import { OpenAIProvider } from './openai.js';
import { CodexProvider } from './codex.js';
import { ClaudeDirectProvider } from './claude-direct.js';
import { KimiProvider } from './kimi.js';
import type { Tracer } from '../trace/tracer.js';
import { getAuditRuntimeState } from '../runtime/audit-runtime-state.js';

// ─── Default Configuration ──────────────────────────────────────────────────

const DEFAULT_CONFIG: RouterConfig = {
  defaultProvider: 'anthropic',
  // Adapters execute one physical attempt. Transient retries are centralized
  // in ProviderCallRunner so every billed request is represented in the ledger.
  maxAttemptsPerProvider: 4,
  retryBaseDelayMs: 5_000,
  retryMaxDelayMs: 60_000,
  providerOverrides: {
    // Example: use OpenAI for falsifier to burn free credits
    // falsifier: 'openai',
  },
};

const warnedCapabilities = new Set<string>();

// ─── Model Router ───────────────────────────────────────────────────────────

export class ModelRouter {
  private providers: Map<string, ModelProvider> = new Map();
  private config: RouterConfig;

  constructor(config: Partial<RouterConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };

    // Register built-in providers
    this.register(new AnthropicProvider());
    this.register(new OpenAIProvider());
    this.register(new CodexProvider());
    this.register(new KimiProvider());
    if (process.env.ANTHROPIC_API_KEY) {
      this.register(new ClaudeDirectProvider());
    }
  }

  /**
   * Register a provider instance.
   */
  register(provider: ModelProvider): void {
    this.providers.set(provider.name, provider);
  }

  /**
   * Look up a registered provider by name.
   */
  getProvider(name: string): ModelProvider | undefined {
    return this.providers.get(name);
  }

  /**
   * Get provider for a specific role.
   * Uses role-specific override if configured, otherwise default.
   */
  getProviderForRole(role: ProviderRole): ModelProvider {
    const providerName =
      this.config.providerOverrides?.[role] ?? this.config.defaultProvider;

    if (providerName === 'auto') {
      return this.selectBestProvider();
    }

    const provider = this.providers.get(providerName);
    if (!provider) {
      throw new Error(`Provider '${providerName}' not found`);
    }
    return provider;
  }

  /**
   * Get provider that supports the given model.
   */
  getProviderForModel(model: string): ModelProvider {
    for (const provider of this.providers.values()) {
      if (provider.supportsModel(model)) {
        return provider;
      }
    }
    throw new Error(`No provider supports model '${model}'`);
  }

  /**
   * Execute a model call through the appropriate provider.
   * Provider is selected based on role configuration.
   */
  async call(
    role: ProviderRole,
    options: ModelCallOptions,
    tracer?: Tracer,
    parentSpanId?: string,
  ): Promise<ModelCallResult> {
    const provider = this.getProviderForRole(role);

    // Validate provider supports requested features
    if (options.effort && !provider.supportsEffort()) {
      const key = `${provider.name}:effort`;
      if (!warnedCapabilities.has(key) && provider.name !== 'codex') {
        warnedCapabilities.add(key);
        console.warn(
          `[Router] Provider '${provider.name}' doesn't support effort levels, ignoring`,
        );
      }
    }
    if (options.cwd && !provider.supportsBuiltInTools()) {
      const key = `${provider.name}:builtin-tools`;
      if (!warnedCapabilities.has(key)) {
        warnedCapabilities.add(key);
        const detail =
          provider.name === 'codex'
            ? "doesn't expose Anthropic-style Read/Grep/Glob tools through this provider; using Argus-provided source context (Codex native repo inspection is opt-in)"
            : "doesn't have built-in file tools, using custom implementations";
        console.warn(
          `[Router] Provider '${provider.name}' ${detail}`,
        );
      }
    }

    // Validate model is supported
    if (!provider.supportsModel(options.model)) {
      // Try to find a provider that supports this model
      const altProvider = this.getProviderForModel(options.model);
      console.warn(
        `[Router] Configured provider '${provider.name}' doesn't support model '${options.model}', ` +
          `using '${altProvider.name}' instead`,
      );
      return altProvider.call(options, tracer, parentSpanId);
    }

    return provider.call(options, tracer, parentSpanId);
  }

  /**
   * Execute a model call, auto-selecting provider based on model name.
   */
  async callWithModel(
    options: ModelCallOptions,
    tracer?: Tracer,
    parentSpanId?: string,
  ): Promise<ModelCallResult> {
    const provider = this.getProviderForModel(options.model);
    return provider.call(options, tracer, parentSpanId);
  }

  /**
   * Get current configuration.
   */
  getConfig(): RouterConfig {
    return { ...this.config };
  }

  /**
   * Update configuration.
   */
  updateConfig(config: Partial<RouterConfig>): void {
    this.config = { ...this.config, ...config };
    if (config.providerOverrides) {
      this.config.providerOverrides = {
        ...this.config.providerOverrides,
        ...config.providerOverrides,
      };
    }
  }

  /**
   * List all registered providers.
   */
  listProviders(): string[] {
    return Array.from(this.providers.keys());
  }

  /**
   * Auto-select provider by sniffing the runtime environment.
   *
   * Detection order (most-specific signal first):
   * 1. ~/.codex/auth.json                    → Codex CLI login → use codex provider
   * 2. CLAUDECODE=1                         → running inside Claude Code → use anthropic provider
   * 3. OPENAI_API_KEY                       → explicit OpenAI credentials → use openai provider
   * 4. Fallback                             → anthropic (always available via `claude login`)
   *
   * This means `argus audit ./repo` with --provider auto (the default)
   * picks the right backend without the user specifying anything.
   */
  private selectBestProvider(): ModelProvider {
    // ── Environment sniffing (detect which terminal we're inside) ──

    if (CodexProvider.hasCredentials()) {
      const codex = this.providers.get('codex');
      if (codex && CodexProvider.isAvailable()) {
        return codex;
      }
      // Codex credentials present but binary missing — fall through, don't crash.
    }

    if (process.env.ARGUS_USE_DIRECT_CLAUDE === 'true' && process.env.ANTHROPIC_API_KEY) {
      const direct = this.providers.get('claude-direct');
      if (direct) return direct;
    }

    // Claude Code sets CLAUDECODE=1 in its shell environment.
    if (process.env.CLAUDECODE === '1') {
      const anthropic = this.providers.get('anthropic');
      if (anthropic) return anthropic;
    }

    // ── Credential-based fallback (not inside a specific terminal) ──

    // Explicit OpenAI key means the user intends to use OpenAI.
    if (process.env.OPENAI_API_KEY) {
      const openai = this.providers.get('openai');
      if (openai) return openai;
    }

    // Default: Anthropic (always available via OAuth `claude login`).
    const anthropic = this.providers.get('anthropic');
    if (anthropic) return anthropic;

    // Last resort: first registered provider.
    const first = this.providers.values().next().value;
    if (!first) {
      throw new Error('No providers registered');
    }
    return first;
  }
}

// ─── Singleton Instance ─────────────────────────────────────────────────────

let routerInstance: ModelRouter | null = null;
let routerConfigSignature: string | null = null;

/** Return the process-level router without creating one. Audit contexts use
 * this to inherit an explicitly configured programmatic router by reference. */
export function getGlobalRouterSnapshot(): {
  router: ModelRouter;
  configSignature: string | undefined;
} | undefined {
  if (!routerInstance) return undefined;
  return {
    router: routerInstance,
    configSignature: routerConfigSignature ?? undefined,
  };
}

function configSignature(config: Partial<RouterConfig> | undefined): string {
  if (!config) return 'default';
  const overrides = config.providerOverrides ?? {};
  return JSON.stringify({
    defaultProvider: config.defaultProvider ?? null,
    providerOverrides: Object.fromEntries(Object.entries(overrides).sort(([a], [b]) => a.localeCompare(b))),
    refusalFallback: config.refusalFallback ?? null,
    providerFallback: config.providerFallback ?? null,
    maxAttemptsPerProvider: config.maxAttemptsPerProvider ?? null,
    retryBaseDelayMs: config.retryBaseDelayMs ?? null,
    retryMaxDelayMs: config.retryMaxDelayMs ?? null,
  });
}

function envBoolean(name: string): boolean | undefined {
  const raw = process.env[name]?.trim().toLowerCase();
  if (raw === undefined || raw === '') return undefined;
  if (raw === 'true' || raw === '1') return true;
  if (raw === 'false' || raw === '0') return false;
  throw new Error(`${name} must be true/false or 1/0`);
}

function envPositiveInteger(name: string): number | undefined {
  const raw = process.env[name]?.trim();
  if (raw === undefined || raw === '') return undefined;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`${name} must be a positive integer`);
  }
  return parsed;
}

function envNonNegativeInteger(name: string): number | undefined {
  const raw = process.env[name]?.trim();
  if (raw === undefined || raw === '') return undefined;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error(`${name} must be a non-negative integer`);
  }
  return parsed;
}

/**
 * Get or create the global router instance.
 * Only creates a new instance if one doesn't exist OR if config is explicitly provided.
 * Pass config=undefined to reuse existing instance.
 */
export function getRouter(config?: Partial<RouterConfig>): ModelRouter {
  const signature = configSignature(config);
  const auditState = getAuditRuntimeState();
  if (auditState) {
    if (
      !auditState.router ||
      (config !== undefined && signature !== auditState.routerConfigSignature)
    ) {
      auditState.router = new ModelRouter(config);
      auditState.routerConfigSignature = signature;
    }
    return auditState.router;
  }
  // Repeated agent calls commonly re-read the same environment configuration.
  // Preserve the singleton unless the effective configuration actually changes.
  if (!routerInstance || (config !== undefined && signature !== routerConfigSignature)) {
    routerInstance = new ModelRouter(config);
    routerConfigSignature = signature;
  }
  return routerInstance;
}

/**
 * Reset the global router instance.
 * Useful for testing.
 */
export function resetRouter(): void {
  const auditState = getAuditRuntimeState();
  if (auditState) {
    auditState.router = undefined;
    auditState.routerConfigSignature = undefined;
    return;
  }
  routerInstance = null;
  routerConfigSignature = null;
}

// ─── Environment Configuration ──────────────────────────────────────────────

/**
 * Load router configuration from environment variables.
 * Returns undefined if no configuration is set (avoids recreating router).
 *
 * ARGUS_PROVIDER=anthropic|openai|codex|claude-direct|kimi|auto
 * ARGUS_RECON_PROVIDER=anthropic|openai|codex|claude-direct|kimi
 * ARGUS_HUNTER_PROVIDER=anthropic|openai|codex|claude-direct|kimi
 * ARGUS_FALSIFIER_PROVIDER=anthropic|openai|codex|claude-direct|kimi
 * ARGUS_VALIDATOR_PROVIDER=anthropic|openai|codex|claude-direct|kimi
 * ARGUS_PROVIDER_MAX_ATTEMPTS=<positive integer>
 * ARGUS_PROVIDER_RETRY_BASE_MS=<non-negative integer>
 * ARGUS_PROVIDER_RETRY_MAX_MS=<non-negative integer>
 */
export function loadConfigFromEnv(): Partial<RouterConfig> | undefined {
  const defaultProvider =
    (process.env.ARGUS_PROVIDER as ProviderName | undefined) ??
    (process.env.ARGUS_USE_DIRECT_CLAUDE === 'true' && process.env.ANTHROPIC_API_KEY
      ? 'claude-direct'
      : undefined);
  const reconProvider = process.env.ARGUS_RECON_PROVIDER as ProviderName | undefined;
  const hunterProvider = process.env.ARGUS_HUNTER_PROVIDER as ProviderName | undefined;
  const falsifierProvider = process.env.ARGUS_FALSIFIER_PROVIDER as ProviderName | undefined;
  const validatorProvider = process.env.ARGUS_VALIDATOR_PROVIDER as ProviderName | undefined;
  const refusalFallback = envBoolean('ARGUS_REFUSAL_FALLBACK');
  const providerFallback = envBoolean('ARGUS_PROVIDER_FALLBACK');
  const maxAttemptsPerProvider = envPositiveInteger('ARGUS_PROVIDER_MAX_ATTEMPTS');
  const retryBaseDelayMs = envNonNegativeInteger('ARGUS_PROVIDER_RETRY_BASE_MS');
  const retryMaxDelayMs = envNonNegativeInteger('ARGUS_PROVIDER_RETRY_MAX_MS');

  // If no env vars set, return undefined to avoid recreating the router
  if (!defaultProvider && !reconProvider && !hunterProvider && !falsifierProvider &&
      !validatorProvider && refusalFallback === undefined && providerFallback === undefined &&
      maxAttemptsPerProvider === undefined && retryBaseDelayMs === undefined &&
      retryMaxDelayMs === undefined) {
    return undefined;
  }

  const config: Partial<RouterConfig> = {};

  if (defaultProvider) {
    config.defaultProvider = defaultProvider;
  }

  const overrides: Partial<Record<ProviderRole, ProviderName>> = {};
  if (reconProvider) overrides.recon = reconProvider;
  if (hunterProvider) overrides.hunter = hunterProvider;
  if (falsifierProvider) overrides.falsifier = falsifierProvider;
  if (validatorProvider) overrides.validator = validatorProvider;

  if (Object.keys(overrides).length > 0) {
    config.providerOverrides = overrides;
  }
  if (refusalFallback !== undefined) config.refusalFallback = refusalFallback;
  if (providerFallback !== undefined) config.providerFallback = providerFallback;
  if (maxAttemptsPerProvider !== undefined) {
    config.maxAttemptsPerProvider = maxAttemptsPerProvider;
  }
  if (retryBaseDelayMs !== undefined) config.retryBaseDelayMs = retryBaseDelayMs;
  if (retryMaxDelayMs !== undefined) config.retryMaxDelayMs = retryMaxDelayMs;

  return config;
}

/**
 * Initialize router from environment configuration.
 *
 * Pattern: Following MCP-Agent's MCPApp singleton pattern where a single
 * centralized runtime manages all provider lifecycle.
 * See: https://github.com/lastmile-ai/mcp-agent
 *
 * When no env vars are set, loadConfigFromEnv returns undefined,
 * causing getRouter to reuse the existing singleton instance.
 */
export function initRouterFromEnv(): ModelRouter {
  const config = loadConfigFromEnv();
  return getRouter(config);
}
