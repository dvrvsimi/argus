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
  const explicit = nonEmpty(env.ARGUS_KIMI_SURFACE);
  if (explicit === 'open-platform' || explicit === 'kimi-code') return explicit;
  if (explicit) {
    throw new KimiConfigError("[kimi] ARGUS_KIMI_SURFACE must be 'open-platform' or 'kimi-code'");
  }
  return nonEmpty(env.MOONSHOT_API_KEY) ? 'open-platform' :
    nonEmpty(env.KIMI_CODE_API_KEY) ? 'kimi-code' : 'open-platform';
}

export function defaultKimiModel(env: NodeJS.ProcessEnv = process.env): string {
  const surface = inferKimiSurface(env);
  return nonEmpty(env.ARGUS_KIMI_MODEL) ?? KIMI_SURFACE_DEFAULTS[surface].models[0];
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

function positiveInteger(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: number,
  maximum: number,
): number {
  const raw = nonEmpty(env[name]);
  if (!raw) return fallback;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > maximum) {
    throw new KimiConfigError(`[kimi] ${name} must be a positive safe integer no greater than ${maximum}`);
  }
  return parsed;
}

function booleanValue(env: NodeJS.ProcessEnv, name: string, fallback: boolean): boolean {
  const raw = nonEmpty(env[name])?.toLowerCase();
  if (!raw) return fallback;
  if (raw === 'true' || raw === '1') return true;
  if (raw === 'false' || raw === '0') return false;
  throw new KimiConfigError(`[kimi] ${name} must be true/false or 1/0`);
}

function validateBaseUrl(surface: KimiSurface, raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new KimiConfigError(`[kimi] invalid ARGUS_KIMI_BASE_URL: ${raw}`);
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
  const baseUrl = validateBaseUrl(surface, nonEmpty(env.ARGUS_KIMI_BASE_URL) ?? defaults.baseUrl);
  const lane = kimiLane(roleOrCallName);
  const roleModelKey = `ARGUS_KIMI_MODEL_${lane.toUpperCase()}`;
  const model = nonEmpty(env[roleModelKey]) ?? nonEmpty(env.ARGUS_KIMI_MODEL) ?? defaults.models[0];
  if (!defaults.models.includes(model)) {
    throw new KimiConfigError(
      `[kimi] model '${model}' is incompatible with ${surface}; expected ${defaults.models.join(' or ')}`,
    );
  }

  const roleTokenKey = `ARGUS_KIMI_MAX_COMPLETION_TOKENS_${lane.toUpperCase()}`;
  const maxCompletionTokens = positiveInteger(
    env,
    nonEmpty(env[roleTokenKey]) ? roleTokenKey : 'ARGUS_KIMI_MAX_COMPLETION_TOKENS',
    kimiRoleCeiling(lane),
    131_072,
  );
  const idleTimeoutMs = positiveInteger(env, 'ARGUS_KIMI_IDLE_TIMEOUT_MS', 120_000, 7_200_000);
  const absoluteTimeoutMs = positiveInteger(env, 'ARGUS_KIMI_ABSOLUTE_TIMEOUT_MS', 1_800_000, 7_200_000);
  if (idleTimeoutMs >= absoluteTimeoutMs) {
    throw new KimiConfigError('[kimi] ARGUS_KIMI_IDLE_TIMEOUT_MS must be smaller than ARGUS_KIMI_ABSOLUTE_TIMEOUT_MS');
  }
  const toolResultMaxBytes = positiveInteger(
    env,
    'ARGUS_KIMI_TOOL_RESULT_MAX_BYTES',
    256 * 1024,
    4 * 1024 * 1024,
  );
  if (toolResultMaxBytes < 1024) {
    throw new KimiConfigError('[kimi] ARGUS_KIMI_TOOL_RESULT_MAX_BYTES must be at least 1024');
  }
  const historyWarningBytes = positiveInteger(
    env,
    'ARGUS_KIMI_HISTORY_WARNING_BYTES',
    8 * 1024 * 1024,
    64 * 1024 * 1024,
  );

  return {
    surface,
    apiKey,
    baseUrl,
    model,
    maxCompletionTokens,
    idleTimeoutMs,
    absoluteTimeoutMs,
    toolResultMaxBytes,
    historyWarningBytes,
    streaming: booleanValue(env, 'ARGUS_KIMI_STREAMING', true),
  };
}
