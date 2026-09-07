import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AnthropicProvider } from '../../src/providers/anthropic.js';
import { ClaudeDirectProvider } from '../../src/providers/claude-direct.js';
import { OpenAIProvider } from '../../src/providers/openai.js';
import { KimiProvider } from '../../src/providers/kimi.js';
import type { KimiProviderConfig } from '../../src/providers/kimi-config.js';
import { hasStandardContextEndpoint } from '../../src/providers/model-context-limits.js';

vi.mock('openai', () => ({ default: class {
  baseURL = process.env.OPENAI_BASE_URL ?? 'https://api.openai.com/v1';
} }));

const endpointOverrides = ['OPENAI_BASE_URL', 'OPENAI_API_BASE', 'AZURE_OPENAI_ENDPOINT', 'OPENAI_API_TYPE',
  'ANTHROPIC_BASE_URL', 'ANTHROPIC_VERTEX_BASE_URL', 'ANTHROPIC_FOUNDRY_BASE_URL', 'ANTHROPIC_FOUNDRY_RESOURCE',
  'ANTHROPIC_AWS_BASE_URL', 'CLAUDE_CODE_USE_BEDROCK', 'CLAUDE_CODE_USE_VERTEX', 'CLAUDE_CODE_USE_FOUNDRY',
  'CLAUDE_CODE_USE_MANTLE'];
const sdkOverrides = ['ANTHROPIC_MODEL', 'ANTHROPIC_AUTH_TOKEN', 'CLAUDE_CODE_OAUTH_TOKEN', 'ANTHROPIC_DEFAULT_MODEL',
  'CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST', 'CLAUDE_CODE_DISABLE_1M_CONTEXT', 'CLAUDE_CODE_MAX_CONTEXT_TOKENS', 'CLAUDE_CODE_AUTO_COMPACT_WINDOW',
  'CLAUDE_AUTOCOMPACT_PCT_OVERRIDE', 'CLAUDE_CODE_MAX_OUTPUT_TOKENS', 'MAX_THINKING_TOKENS'];

beforeEach(() => {
  for (const name of [...endpointOverrides, ...sdkOverrides, ...Object.keys(process.env).filter((key) =>
    key.startsWith('ANTHROPIC_DEFAULT_') || key.startsWith('ANTHROPIC_CUSTOM_MODEL_OPTION') || key.startsWith('CLAUDE_CODE_CUSTOM_MODEL_OPTION'))]) vi.stubEnv(name, undefined);
  vi.stubEnv('ANTHROPIC_API_KEY', 'synthetic-not-a-real-key');
  vi.stubGlobal('fetch', vi.fn(() => { throw new Error('unexpected physical request'); }));
});
afterEach(() => {
  expect(fetch).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe('endpoint and runtime capacity trust', () => {
  it('trusts standard built-in direct endpoints without making requests', () => {
    expect(new OpenAIProvider().contextCapacityTrusted()).toBe(true);
    expect(new ClaudeDirectProvider().contextCapacityTrusted()).toBe(true);
  });

  it('does not infer SDK subscription capacity from model identity alone', () => {
    vi.stubEnv('ANTHROPIC_API_KEY', undefined);
    expect(new AnthropicProvider().contextCapacityTrusted()).toBe(false);
  });

  it('keeps even a clean API-key SDK surface untrusted without effective managed runtime binding', () => {
    const provider = new AnthropicProvider();
    expect(provider.contextCapacityTrusted()).toBe(false);
    vi.stubEnv('CLAUDE_CODE_MAX_CONTEXT_TOKENS', '32768');
    expect(provider.contextCapacityTrusted()).toBe(false);
    const overridden = new AnthropicProvider();
    vi.stubEnv('CLAUDE_CODE_MAX_CONTEXT_TOKENS', undefined);
    expect(overridden.contextCapacityTrusted()).toBe(false);
  });

  it.each(endpointOverrides)('rejects endpoint/cloud override presence: %s', (name) => {
    const env = { [name]: 'synthetic-override' };
    const family = name.startsWith('OPENAI_') || name.startsWith('AZURE_') ? 'openai' : 'anthropic';
    expect(hasStandardContextEndpoint(family, env)).toBe(false);
    expect(hasStandardContextEndpoint(family, { [name]: '' })).toBe(false);
  });

  it('retains construction-time direct endpoint distrust after ambient configuration changes', () => {
    vi.stubEnv('OPENAI_BASE_URL', 'https://synthetic.invalid/v1');
    vi.stubEnv('ANTHROPIC_BASE_URL', 'https://synthetic.invalid');
    const openai = new OpenAIProvider();
    const claude = new ClaudeDirectProvider();
    vi.stubEnv('OPENAI_BASE_URL', undefined);
    vi.stubEnv('ANTHROPIC_BASE_URL', undefined);
    expect(openai.contextCapacityTrusted()).toBe(false);
    expect(claude.contextCapacityTrusted()).toBe(false);
  });

  it('checks the actual eagerly created direct client endpoint', () => {
    const claude = new ClaudeDirectProvider();
    (claude as unknown as { client: { baseURL: string } }).client.baseURL = 'https://synthetic.invalid';
    expect(claude.contextCapacityTrusted()).toBe(false);
  });

  it('checks the lazily captured OpenAI client endpoint after override removal', async () => {
    const provider = new OpenAIProvider();
    vi.stubEnv('OPENAI_BASE_URL', 'https://synthetic.invalid/v1');
    await (provider as unknown as { getClient(): Promise<unknown> }).getClient();
    vi.stubEnv('OPENAI_BASE_URL', undefined);
    expect(provider.contextCapacityTrusted()).toBe(false);
  });

  it('continues trusting a lazily initialized standard client', async () => {
    const provider = new OpenAIProvider();
    await (provider as unknown as { getClient(): Promise<unknown> }).getClient();
    expect(provider.contextCapacityTrusted()).toBe(true);
  });
});

function config(overrides: Partial<KimiProviderConfig> = {}): KimiProviderConfig {
  return { surface: 'kimi-code', apiKey: 'synthetic-key', baseUrl: 'https://api.kimi.com/coding/v1', model: 'k3',
    maxCompletionTokens: 16_384, idleTimeoutMs: 1000, absoluteTimeoutMs: 2000,
    toolResultMaxBytes: 1000, historyWarningBytes: 1000, streaming: false, ...overrides };
}

describe('Kimi capacity trust', () => {
  it('checks exact surface endpoint, model and bounded output without creating the client', () => {
    const provider = new KimiProvider({ loadConfig: () => config() });
    expect(provider.contextCapacityTrusted('k3', 'hunter')).toBe(true);
    expect(provider.contextCapacityTrusted('k3-256k', 'hunter')).toBe(true);
    expect(provider.contextCapacityTrusted('kimi-k3', 'hunter')).toBe(false);
  });

  it.each([
    { baseUrl: 'https://synthetic.invalid/v1' }, { maxCompletionTokens: 0 },
    { maxCompletionTokens: NaN }, { baseUrl: 'https://api.kimi.com/coding/v1?synthetic=1' },
  ])('does not expand for invalid injected configuration %j', (overrides) => {
    expect(new KimiProvider({ loadConfig: () => config(overrides) }).contextCapacityTrusted('k3', 'hunter')).toBe(false);
  });

  it('does not trust an injected transport automatically', () => {
    const createClient = vi.fn(() => { throw new Error('must not create client'); });
    expect(new KimiProvider({ loadConfig: () => config(), createClient }).contextCapacityTrusted('k3', 'hunter')).toBe(false);
    expect(createClient).not.toHaveBeenCalled();
  });
});
