/**
 * Model Router
 *
 * Routes agent calls to the appropriate provider based on:
 * - Role (recon, hunter, meta-hunter, falsifier, validator)
 * - Model name (claude-*, gpt-*, o3-*, etc.)
 * - Configuration overrides
 */

import type {
  CallIntent,
  ConcreteProviderName,
  ModelProvider,
  ProviderRole,
  RouterConfig,
} from './types.js';
import { AnthropicProvider } from './anthropic.js';
import { OpenAIProvider } from './openai.js';
import { CodexProvider } from './codex.js';
import { ClaudeDirectProvider } from './claude-direct.js';
import { KimiProvider } from './kimi.js';
import { getAuditRuntimeState } from '../runtime/audit-runtime-state.js';
import { DEFAULT_PROVIDER_ATTEMPT_POLICY } from './attempt-policy.js';

// ─── Default Configuration ──────────────────────────────────────────────────

const DEFAULT_CONFIG: RouterConfig = {
  defaultProvider: 'anthropic',
  // Adapters execute one physical attempt. Transient retries are centralized
  // in ProviderCallRunner so every billed request is represented in the ledger.
  maxAttemptsPerProvider: DEFAULT_PROVIDER_ATTEMPT_POLICY.maxAttemptsPerProvider,
  maxFallbackAttempts: DEFAULT_PROVIDER_ATTEMPT_POLICY.maxFallbackAttempts,
  maxConcurrentAttemptsByProvider: { ...DEFAULT_PROVIDER_ATTEMPT_POLICY.maxConcurrentAttemptsByProvider },
  retryBaseDelayMs: 5_000,
  retryMaxDelayMs: 60_000,
  retryMaxElapsedMs: 180_000,
  retryJitterRatio: 0.2,
  providerOverrides: {
    // Example: use OpenAI for falsifier to burn free credits
    // falsifier: 'openai',
  },
};

// ─── Model Router ───────────────────────────────────────────────────────────

export class ModelRouter {
  private providers: Map<string, ModelProvider> = new Map();
  private config: RouterConfig;

  constructor(config: Partial<RouterConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config,
      maxConcurrentAttemptsByProvider: { ...DEFAULT_CONFIG.maxConcurrentAttemptsByProvider, ...config.maxConcurrentAttemptsByProvider } };
    this.validateAttemptPolicy(this.config);
    this.normalizePinnedRefusalFallback(config);
    this.normalizePinnedProviderFallback(config);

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
   * Validate one configured role without touching a provider endpoint.
   * This catches missing credentials, unavailable local binaries, model
   * mismatches, and provider-specific surface mismatches before acquisition.
   */
  preflightRole(
    role: ProviderRole,
    model: string,
    requirements: CallIntent['requirements'] = {},
  ): ModelProvider {
    const provider = this.getProviderForRole(role);
    return this.preflightProvider(
      provider.name as ConcreteProviderName,
      role,
      model,
      requirements,
    );
  }

  /** Validate an exact provider/role/model tuple without contacting it. */
  preflightProvider(
    providerName: ConcreteProviderName,
    role: ProviderRole,
    model: string,
    requirements: CallIntent['requirements'] = {},
  ): ModelProvider {
    const provider = this.providers.get(providerName);
    if (!provider) {
      throw new Error(
        `Provider preflight failed for role '${role}': '${providerName}' is not registered`,
      );
    }
    if (provider.isAvailable?.() === false) {
      throw new Error(
        `Provider preflight failed for role '${role}': ${provider.unavailabilityReason?.() ?? `'${provider.name}' is unavailable or missing credentials`}`,
      );
    }
    if (!provider.supportsModel(model)) {
      throw new Error(
        `Provider preflight failed for role '${role}': '${provider.name}' does not support model '${model}'`,
      );
    }
    provider.validateConfiguration?.(model, role);
    const missingCapabilities = [
      requirements.structuredOutput && provider.supportsStructuredOutput?.() !== true
        ? 'structured output'
        : undefined,
      requirements.customTools && provider.supportsCustomTools?.() !== true
        ? 'custom tools'
        : undefined,
      requirements.mcpServers && provider.supportsMcpServers?.() !== true
        ? 'MCP servers'
        : undefined,
      requirements.nativeFileInspection && provider.supportsNativeFileInspection?.() !== true
        ? 'native file inspection'
        : undefined,
      requirements.inspectionAuthority && provider.supportsInspectionAuthority?.() !== true
        ? 'explicit inspection authority'
        : undefined,
    ].filter((capability): capability is string => capability !== undefined);
    if (missingCapabilities.length > 0) {
      throw new Error(
        `Provider preflight failed for role '${role}': '${provider.name}' cannot satisfy required capabilities: ${missingCapabilities.join(', ')}`,
      );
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
   * Get current configuration.
   */
  getConfig(): RouterConfig {
    return { ...this.config, maxConcurrentAttemptsByProvider: { ...this.config.maxConcurrentAttemptsByProvider } };
  }

  /**
   * Update configuration.
   */
  updateConfig(config: Partial<RouterConfig>): void {
    const nextConfig: RouterConfig = {
      ...this.config,
      ...config,
      maxConcurrentAttemptsByProvider: { ...this.config.maxConcurrentAttemptsByProvider, ...config.maxConcurrentAttemptsByProvider },
      providerOverrides: config.providerOverrides
        ? { ...this.config.providerOverrides, ...config.providerOverrides }
        : this.config.providerOverrides,
    };
    this.validateAttemptPolicy(nextConfig);
    if (nextConfig.refusalFallbackProvider && config.refusalFallback === false) {
      throw new Error('refusalFallbackProvider cannot be combined with refusalFallback=false');
    }
    if (nextConfig.providerFallbackProvider && config.providerFallback === false) {
      throw new Error('providerFallbackProvider cannot be combined with providerFallback=false');
    }
    this.config = nextConfig;
    this.normalizePinnedRefusalFallback(config);
    this.normalizePinnedProviderFallback(config);
  }

  private validateAttemptPolicy(config: RouterConfig): void {
    const limits = [config.maxAttemptsPerProvider, config.maxFallbackAttempts,
      ...Object.values(config.maxConcurrentAttemptsByProvider ?? {})];
    if (limits.some(value => value !== undefined && (!Number.isSafeInteger(value) || value <= 0))) {
      throw new Error('Provider attempt and concurrency limits must be positive integers');
    }
  }

  private normalizePinnedRefusalFallback(config: Partial<RouterConfig>): void {
    if (!this.config.refusalFallbackProvider) return;
    if (config.refusalFallback === false) {
      throw new Error('refusalFallbackProvider cannot be combined with refusalFallback=false');
    }
    this.config.refusalFallback = true;
  }

  private normalizePinnedProviderFallback(config: Partial<RouterConfig>): void {
    if (!this.config.providerFallbackProvider) return;
    if (config.providerFallback === false) {
      throw new Error('providerFallbackProvider cannot be combined with providerFallback=false');
    }
    this.config.providerFallback = true;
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

    if (CodexProvider.isAvailable()) {
      const codex = this.providers.get('codex');
      if (codex) {
        return codex;
      }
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

/** Return the process-level router without creating one. Standalone callers
 * use this only to detect explicit programmatic router configuration. */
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
    refusalFallback: config.refusalFallback ?? (config.refusalFallbackProvider ? true : null),
    refusalFallbackProvider: config.refusalFallbackProvider ?? null,
    providerFallback: config.providerFallback ?? (config.providerFallbackProvider ? true : null),
    providerFallbackProvider: config.providerFallbackProvider ?? null,
    maxAttemptsPerProvider: config.maxAttemptsPerProvider ?? null,
    maxFallbackAttempts: config.maxFallbackAttempts ?? null,
    maxConcurrentAttemptsByProvider: Object.fromEntries(Object.entries(config.maxConcurrentAttemptsByProvider ?? {}).sort(([a], [b]) => a.localeCompare(b))),
    retryBaseDelayMs: config.retryBaseDelayMs ?? null,
    retryMaxDelayMs: config.retryMaxDelayMs ?? null,
    retryMaxElapsedMs: config.retryMaxElapsedMs ?? null,
    retryJitterRatio: config.retryJitterRatio ?? null,
  });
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
  // Preserve the standalone singleton unless explicit programmatic
  // configuration changes. Audit calls use async-local router state.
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
