import type { ProviderRole } from './types.js';
import { KimiConfigError } from './kimi-errors.js';

export type KimiSurface = 'open-platform' | 'kimi-code';

export interface KimiProviderConfig {
  surface: KimiSurface;
  apiKey: string;
  baseUrl: string;
  model: string;
  maxCompletionTokens: number;
  idleTimeoutMs: number;
  absoluteTimeoutMs: number;
  toolResultMaxBytes: number;
  historyWarningBytes: number;
  streaming: boolean;
}

const KIMI_IDLE_TIMEOUT_MS = 120_000;
const KIMI_ABSOLUTE_TIMEOUT_MS = 1_800_000;
const KIMI_TOOL_RESULT_MAX_BYTES = 256 * 1024;
const KIMI_HISTORY_WARNING_BYTES = 8 * 1024 * 1024;

export const KIMI_SURFACE_DEFAULTS: Record<
  KimiSurface,
  { baseUrl: string; models: readonly string[] }
> = {
  'open-platform': {
    baseUrl: 'https://api.moonshot.ai/v1',
    models: ['kimi-k3'],
  },
  'kimi-code': {
    baseUrl: 'https://api.kimi.com/coding/v1',
    models: ['k3', 'k3-256k'],
  },
};

function nonEmpty(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed ? trimmed : undefined;
}

export function inferKimiSurface(env: NodeJS.ProcessEnv = process.env): KimiSurface {
  // Kimi Code membership is the primary surface whenever its credential is
  // available. Surface choice is derived only from the matching secret: env
  // files do not carry non-secret provider configuration.
  return nonEmpty(env.KIMI_CODE_API_KEY) ? 'kimi-code' :
    nonEmpty(env.MOONSHOT_API_KEY) ? 'open-platform' : 'kimi-code';
}

export function defaultKimiModel(env: NodeJS.ProcessEnv = process.env): string {
  const surface = inferKimiSurface(env);
  return KIMI_SURFACE_DEFAULTS[surface].models[0];
}

/**
 * Provider-native model split for Kimi role-default calls.
 *
 * Kimi Code exposes both K3 variants. The operator-selected policy keeps the
 * deep composition/adversarial/falsification lanes on `k3`, while the smaller
 * recon, ordinary-hunter, and validator lanes use `k3-256k`. Open Platform has
 * only `kimi-k3`, so it remains unchanged. Explicit audit-scoped model
 * overrides still take precedence in sdk-client.
 */
export function defaultKimiModelForRole(
  roleOrCallName?: string | ProviderRole,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const surface = inferKimiSurface(env);
  if (surface !== 'kimi-code') return KIMI_SURFACE_DEFAULTS[surface].models[0];

  switch (kimiLane(roleOrCallName)) {
    case 'recon':
    case 'hunter':
    case 'validator':
      return 'k3-256k';
    default:
      return 'k3';
  }
}

export function supportedKimiModels(env: NodeJS.ProcessEnv = process.env): readonly string[] {
  return KIMI_SURFACE_DEFAULTS[inferKimiSurface(env)].models;
}

export function kimiLane(value?: string | ProviderRole): string {
  const lane = (value ?? '').trim().toLowerCase();
  if (lane.includes('poc')) return 'poc';
  if (lane.includes('adversarial')) return 'adversarial';
  if (lane.includes('composition') || lane.includes('meta_hunter') || lane.includes('meta-hunter')) return 'composition';
  if (lane.includes('slot')) return 'slot_graph';
  if (lane.includes('falsif')) return 'falsifier';
  if (lane.includes('valid')) return 'validator';
  if (lane.includes('recon') || lane.includes('synthesis')) return 'recon';
  return lane === 'hunter' ? 'hunter' : 'hunter';
}

export function kimiRoleCeiling(value?: string | ProviderRole): number {
  switch (kimiLane(value)) {
    case 'recon': return 8_192;
    case 'hunter': return 16_384;
    case 'slot_graph': return 16_384;
    case 'composition': return 32_768;
    case 'adversarial': return 32_768;
    case 'validator': return 16_384;
    case 'falsifier': return 32_768;
    case 'poc': return 65_536;
    default: return 16_384;
  }
}

function validateBaseUrl(surface: KimiSurface, raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new KimiConfigError(`[kimi] invalid Kimi base URL: ${raw}`);
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    throw new KimiConfigError('[kimi] base URL must be an HTTPS origin/path without credentials, query, or fragment');
  }
  const path = url.pathname.replace(/\/+$/u, '') || '/';
  if (surface === 'kimi-code') {
    if (url.hostname !== 'api.kimi.com' || path !== '/coding/v1') {
      throw new KimiConfigError(`[kimi] KIMI_CODE_API_KEY requires https://api.kimi.com/coding/v1, got ${raw}`);
    }
  } else if (
    !['api.moonshot.ai', 'api.moonshot.cn'].includes(url.hostname) ||
    path !== '/v1'
  ) {
    throw new KimiConfigError(`[kimi] MOONSHOT_API_KEY requires an api.moonshot.ai|cn /v1 endpoint, got ${raw}`);
  }
  return `${url.origin}${path}`;
}

export function loadKimiConfig(
  roleOrCallName?: string | ProviderRole,
  env: NodeJS.ProcessEnv = process.env,
): KimiProviderConfig {
  const surface = inferKimiSurface(env);
  const platformKey = nonEmpty(env.MOONSHOT_API_KEY);
  const membershipKey = nonEmpty(env.KIMI_CODE_API_KEY);
  const apiKey = surface === 'kimi-code' ? membershipKey : platformKey;
  if (!apiKey) {
    throw new KimiConfigError(
      surface === 'kimi-code'
        ? '[kimi] set KIMI_CODE_API_KEY for the kimi-code surface'
        : '[kimi] set MOONSHOT_API_KEY for the open-platform surface',
    );
  }

  const defaults = KIMI_SURFACE_DEFAULTS[surface];
  const baseUrl = validateBaseUrl(surface, defaults.baseUrl);
  const lane = kimiLane(roleOrCallName);

  return {
    surface,
    apiKey,
    baseUrl,
    model: defaultKimiModelForRole(lane, env),
    maxCompletionTokens: kimiRoleCeiling(lane),
    idleTimeoutMs: KIMI_IDLE_TIMEOUT_MS,
    absoluteTimeoutMs: KIMI_ABSOLUTE_TIMEOUT_MS,
    toolResultMaxBytes: KIMI_TOOL_RESULT_MAX_BYTES,
    historyWarningBytes: KIMI_HISTORY_WARNING_BYTES,
    streaming: true,
  };
}
