import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { CallIntent, ModelCallOptions, ModelCallResult, ModelProvider, ProviderRole, RouterConfig } from '../../src/providers/types.js';
import type { ModelRouter } from '../../src/providers/router.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import { agentCallSystemPrefixBytes, previewAgentCallRoutes } from '../../src/engine/sdk-client.js';

const state = vi.hoisted(() => ({ router: undefined as unknown, enabled: true, forcedSdkAudit: false, getRouter: vi.fn(),
  prefix: '  Synthetic π context.\n', readFile: vi.fn(), cacheExists: vi.fn(() => false) }));
vi.mock('fs', async (original) => ({ ...await original<typeof import('fs')>(),
  existsSync: state.cacheExists,
  readFileSync: vi.fn(() => { throw new Error('unexpected filesystem content read'); }),
}));
vi.mock('fs/promises', async (original) => ({ ...await original<typeof import('fs/promises')>(),
  readFile: state.readFile,
}));
vi.mock('../../src/runtime/audit-runtime-state.js', () => ({ getAuditRuntimeState: () => state.forcedSdkAudit
  ? { auditId: 'synthetic-preview', routerEnabled: false, router: state.router } : undefined }));
vi.mock('../../src/providers/index.js', async (original) => ({
  ...await original<typeof import('../../src/providers/index.js')>(),
  getRouter: state.getRouter,
  getGlobalRouterSnapshot: () => state.enabled ? {} : undefined,
  defaultKimiModelForRole: (role: string) => role === 'hunter_adversarial' || role === 'meta_hunter' ? 'k3' : 'k3-256k',
}));

function result(): ModelCallResult {
  return { text: 'synthetic', toolCalls: [], costUsd: 0, usage: { input_tokens: 1, output_tokens: 1 },
    durationMs: 0, sessionId: null, stopReason: 'stop', numTurns: 1 };
}
function provider(name: string, model: string, overrides: Partial<ModelProvider> = {}): ModelProvider {
  return { name, supportsModel: (candidate) => candidate === model, defaultModelForRole: () => model,
    supportsEffort: () => true, supportsBuiltInTools: () => false, supportsCustomTools: () => true,
    supportsInspectionAuthority: () => true,
    supportsStructuredOutput: () => true, supportsMcpServers: () => true, isAvailable: () => true,
    call: vi.fn(async () => result()), ...overrides };
}
function makeRouter(providers: ModelProvider[], config: Partial<RouterConfig> = {}): ModelRouter {
  const byName = new Map(providers.map((entry) => [entry.name, entry]));
  const resolved = { defaultProvider: 'anthropic' as const, maxAttemptsPerProvider: 1, ...config };
  return { getConfig: () => resolved, getProvider: (name: string) => byName.get(name),
    listProviders: () => [...byName.keys()], getProviderForRole: (role: ProviderRole) => {
      const selected = resolved.providerOverrides?.[role] ?? resolved.defaultProvider;
      const match = selected === 'auto' ? providers[0] : byName.get(selected);
      if (!match) throw new Error('synthetic missing provider');
      return match;
    } } as unknown as ModelRouter;
}
function intent(overrides: Partial<CallIntent> = {}): CallIntent {
  return { role: 'hunter', providerMode: 'strict', requestedProvider: 'anthropic', requestedModel: 'claude-sonnet-4-6',
    modelSource: 'role-default', requirements: {}, sideEffectClass: 'none', ...overrides };
}
type PreviewOptions = Pick<ModelCallOptions, 'model' | 'callName' | 'prompt' | 'systemPrompt'>;
function options(overrides: Partial<PreviewOptions> = {}): PreviewOptions {
  return { model: 'claude-sonnet-4-6', callName: 'hunter-synthetic', prompt: 'synthetic prompt',
    systemPrompt: 'synthetic system', ...overrides };
}
let providers: ModelProvider[];
beforeEach(() => {
  state.enabled = true;
  state.forcedSdkAudit = false;
  state.getRouter.mockImplementation(() => state.router);
  providers = [provider('anthropic', 'claude-sonnet-4-6'), provider('openai', 'gpt-5'),
    provider('claude-direct', 'claude-sonnet-4-6'), provider('kimi', 'k3-256k')];
  state.router = makeRouter(providers);
  state.readFile.mockImplementation(async (path: unknown) => {
    if (typeof path !== 'string' || !path.endsWith('/prompts/security-research-context.md')) throw new Error('unexpected read');
    return state.prefix;
  });
});
afterEach(() => {
  for (const entry of providers) expect(entry.call).not.toHaveBeenCalled();
  state.router = undefined;
  vi.clearAllMocks();
});

describe('runner route preview', () => {
  it('keeps strict route and concrete initial model without choosing a role default again', () => {
    providers[0].defaultModelForRole = () => 'wrong-default';
    expect(new ProviderCallRunner(state.router as ModelRouter).previewRoutes(intent(), options()))
      .toEqual([{ provider: 'anthropic', model: 'claude-sonnet-4-6' }]);
  });

  it.each([false, true])('inventories the generic fallback envelope in auto mode, generic opt-in=%s', (providerFallback) => {
    state.router = makeRouter(providers, { defaultProvider: 'auto', providerFallback });
    const routes = new ProviderCallRunner(state.router as ModelRouter).previewRoutes(intent({ providerMode: 'auto' }), options());
    expect(routes).toEqual([{ provider: 'anthropic', model: 'claude-sonnet-4-6' },
      { provider: 'openai', model: 'gpt-5' }, { provider: 'claude-direct', model: 'claude-sonnet-4-6' }]);
  });

  it('includes independently pinned provider and refusal alternatives without implicit Kimi opt-in', () => {
    state.router = makeRouter(providers, { providerFallback: true, providerFallbackProvider: 'openai',
      refusalFallback: true, refusalFallbackProvider: 'claude-direct' });
    expect(new ProviderCallRunner(state.router as ModelRouter).previewRoutes(intent(), options())).toEqual([
      { provider: 'anthropic', model: 'claude-sonnet-4-6' }, { provider: 'openai', model: 'gpt-5' },
      { provider: 'claude-direct', model: 'claude-sonnet-4-6' },
    ]);
  });

  it('includes Kimi only when the fallback explicitly names it', () => {
    state.router = makeRouter(providers, { refusalFallback: true, refusalFallbackProvider: 'kimi' });
    expect(new ProviderCallRunner(state.router as ModelRouter).previewRoutes(intent(), options())).toEqual([
      { provider: 'anthropic', model: 'claude-sonnet-4-6' }, { provider: 'kimi', model: 'k3-256k' },
    ]);
  });

  it('preserves explicit model identity across fallback and excludes incompatible alternatives', () => {
    state.router = makeRouter(providers, { providerFallback: true });
    expect(new ProviderCallRunner(state.router as ModelRouter).previewRoutes(intent({ modelSource: 'explicit' }), options()))
      .toEqual([{ provider: 'anthropic', model: 'claude-sonnet-4-6' }, { provider: 'claude-direct', model: 'claude-sonnet-4-6' }]);
  });

  it('honors the fine-grained fallback model rather than a provider generic default', () => {
    providers[1].supportsModel = (model) => model === 'gpt-5-mini';
    state.router = makeRouter(providers, { providerFallback: true, providerFallbackProvider: 'openai' });
    const routes = new ProviderCallRunner(state.router as ModelRouter).previewRoutes(intent({ fallbackModels: { openai: 'gpt-5-mini' } }), options());
    expect(routes[1]).toEqual({ provider: 'openai', model: 'gpt-5-mini' });
  });

  it('excludes unavailable, capability-incompatible and configuration-invalid fallback providers', () => {
    providers[1].supportsStructuredOutput = () => false;
    providers[2].validateConfiguration = () => { throw new Error('synthetic invalid configuration'); };
    providers[3].isAvailable = () => false;
    state.router = makeRouter(providers, { providerFallback: true, refusalFallback: true, refusalFallbackProvider: 'kimi' });
    expect(new ProviderCallRunner(state.router as ModelRouter).previewRoutes(intent({ requirements: { structuredOutput: true } }), options()))
      .toEqual([{ provider: 'anthropic', model: 'claude-sonnet-4-6' }]);
  });

  it('returns no route for strict failed preflight but finds the same enabled preflight fallback', () => {
    providers[0].supportsCustomTools = () => false;
    const callIntent = intent({ requirements: { customTools: true } });
    expect(new ProviderCallRunner(state.router as ModelRouter).previewRoutes(callIntent, options())).toEqual([]);
    state.router = makeRouter(providers, { providerFallback: true, providerFallbackProvider: 'openai' });
    expect(new ProviderCallRunner(state.router as ModelRouter).previewRoutes(callIntent, options()))
      .toEqual([{ provider: 'openai', model: 'gpt-5' }]);
  });
});

describe('agent call route preview', () => {
  it('uses the standalone Anthropic model when routing is disabled', () => {
    state.enabled = false;
    expect(previewAgentCallRoutes(options())).toMatchObject([{ provider: 'anthropic', model: 'claude-sonnet-4-6' }]);
    expect(state.getRouter).not.toHaveBeenCalled();
  });

  it('previews a forced SDK call with the retained audit router fallback envelope', () => {
    state.forcedSdkAudit = true;
    state.router = makeRouter(providers, { defaultProvider: 'openai', providerFallback: true, providerFallbackProvider: 'openai',
      refusalFallback: true, refusalFallbackProvider: 'kimi' });
    providers[1].contextCapacityTrusted = () => true;
    expect(previewAgentCallRoutes(options())).toEqual([
      { provider: 'anthropic', model: 'claude-sonnet-4-6', contextCapacityTrusted: false },
      { provider: 'openai', model: 'gpt-5', contextCapacityTrusted: true },
      { provider: 'kimi', model: 'k3-256k', contextCapacityTrusted: false },
    ]);
    expect(state.getRouter).not.toHaveBeenCalled();
  });

  it('uses a role override and preserves its already-resolved concrete model', () => {
    providers[1].supportsModel = (model) => model === 'gpt-5-mini';
    state.router = makeRouter(providers, { providerOverrides: { recon: 'openai' } });
    expect(previewAgentCallRoutes({ ...options({ model: 'gpt-5-mini' }), providerRole: 'recon' }))
      .toMatchObject([{ provider: 'openai', model: 'gpt-5-mini' }]);
  });

  it('requires an affirmative adapter capacity hook and handles hook failure conservatively', () => {
    expect(previewAgentCallRoutes(options())[0].contextCapacityTrusted).toBe(false);
    providers[0].contextCapacityTrusted = vi.fn(() => true);
    expect(previewAgentCallRoutes(options())[0].contextCapacityTrusted).toBe(true);
    expect(providers[0].contextCapacityTrusted).toHaveBeenCalledWith('claude-sonnet-4-6', 'hunter');
    providers[0].contextCapacityTrusted = () => { throw new Error('synthetic unverified runtime'); };
    expect(previewAgentCallRoutes(options())[0].contextCapacityTrusted).toBe(false);
  });

  it('keeps explicit overrides pinned while role defaults select provider-native fallback models', () => {
    state.router = makeRouter(providers, { providerFallback: true, providerFallbackProvider: 'openai' });
    expect(previewAgentCallRoutes({ ...options(), modelSource: 'explicit' })).toHaveLength(1);
    expect(previewAgentCallRoutes({ ...options(), modelSource: 'role-default' })).toMatchObject([
      { provider: 'anthropic', model: 'claude-sonnet-4-6' }, { provider: 'openai', model: 'gpt-5' },
    ]);
  });

  it('preserves exact adversarial fallback defaults', () => {
    providers[3].supportsModel = (model) => model === 'k3';
    state.router = makeRouter(providers, { providerFallback: true, providerFallbackProvider: 'kimi' });
    expect(previewAgentCallRoutes({ ...options({ callName: 'hunter_adversarial_synthetic' }), modelSource: 'role-default' }))
      .toMatchObject([{ provider: 'anthropic', model: 'claude-sonnet-4-6' }, { provider: 'kimi', model: 'k3' }]);
  });

  it('enforces custom tool requirements during preview without invoking the tool', () => {
    providers[0].supportsCustomTools = () => false;
    const handler = vi.fn(async () => ({ content: [{ type: 'text' as const, text: 'synthetic' }] }));
    expect(previewAgentCallRoutes({ ...options(), customTools: [{ name: 'Synthetic', description: 'synthetic',
      inputSchema: { type: 'object' }, handler, effect: 'read-only' }] })).toEqual([]);
    expect(handler).not.toHaveBeenCalled();
  });

  it('counts the same trimmed UTF8 system prefix and separators without returning content', async () => {
    const bytes = await agentCallSystemPrefixBytes();
    expect(bytes).toBe(Buffer.byteLength(`${state.prefix.trim()}\n\n`, 'utf8'));
    expect(typeof bytes).toBe('number');
    expect(state.readFile).toHaveBeenCalledTimes(1);
    expect(await agentCallSystemPrefixBytes()).toBe(bytes);
    expect(state.readFile).toHaveBeenCalledTimes(1);
  });
});
