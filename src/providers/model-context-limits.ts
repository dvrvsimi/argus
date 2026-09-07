/** Documentation-backed capacity, not a provider-access or billing entitlement. */
export interface ModelContextProvenance {
  kind: 'official-model-documentation' | 'conservative-unknown';
  sourceUrl?: string;
  checkedDate?: string;
  note?: string;
}

export interface ModelContextLimits {
  contextWindowTokens: number;
  maxOutputTokens?: number;
  provenance: Readonly<ModelContextProvenance>;
}

export interface PromptBudgetPolicy {
  schemaVersion: 1;
  provider: string;
  model: string;
  logicalCeilingTokens: number;
  maxOutputTokens?: number;
  outputReserveTokens: number;
  outputReserveSource: 'configured' | 'model-maximum' | 'legacy-assumption';
  safetyMarginTokens: number;
  operationalInputCapTokens: number;
  admissionTargetTokens: number;
  provenance: Readonly<ModelContextProvenance>;
}

export const PROJECTED_OPERATIONAL_INPUT_CAP_TOKENS = 160_000;
export const LEGACY_PROMPT_LOGICAL_CEILING_TOKENS = 100_000;
export const LEGACY_PROMPT_ADMISSION_TARGET_TOKENS = 80_000;

/** Presence-only checks: endpoint/configuration values never become budget metadata. */
export function hasStandardContextEndpoint(provider: 'openai' | 'anthropic', env: NodeJS.ProcessEnv = process.env): boolean {
  const overrides = provider === 'openai'
    ? ['OPENAI_BASE_URL', 'OPENAI_API_BASE', 'AZURE_OPENAI_ENDPOINT', 'OPENAI_API_TYPE']
    : ['ANTHROPIC_BASE_URL', 'ANTHROPIC_VERTEX_BASE_URL', 'ANTHROPIC_FOUNDRY_BASE_URL',
      'ANTHROPIC_FOUNDRY_RESOURCE', 'ANTHROPIC_AWS_BASE_URL', 'CLAUDE_CODE_USE_BEDROCK',
      'CLAUDE_CODE_USE_VERTEX', 'CLAUDE_CODE_USE_FOUNDRY', 'CLAUDE_CODE_USE_MANTLE'];
  return overrides.every((name) => env[name] === undefined);
}

const CHECKED_DATE = '2026-09-05';
const OPENAI_DOCS = 'https://developers.openai.com/api/docs/models/';
const CLAUDE_CONTEXT_DOCS = 'https://platform.claude.com/docs/en/build-with-claude/context-windows';
const KIMI_CODE_DOCS = 'https://www.kimi.com/code/docs/en/third-party-tools/claude-code.html';

function documented(contextWindowTokens: number, sourceUrl: string, maxOutputTokens?: number, note?: string): Readonly<ModelContextLimits> {
  return Object.freeze({
    contextWindowTokens,
    ...(maxOutputTokens === undefined ? {} : { maxOutputTokens }),
    provenance: Object.freeze({
      kind: 'official-model-documentation' as const,
      sourceUrl,
      checkedDate: CHECKED_DATE,
      ...(note === undefined ? {} : { note }),
    }),
  });
}

// Exact published IDs only. A future dated suffix, family prefix, SDK alias,
// or provider/model mismatch must not inherit a larger window. The caller
// separately validates the endpoint and any runtime-specific lower limits.
const OPENAI_LIMITS = new Map<string, Readonly<ModelContextLimits>>([
  ['gpt-5', documented(400_000, `${OPENAI_DOCS}gpt-5`, 128_000)],
  ['gpt-5-mini', documented(400_000, `${OPENAI_DOCS}gpt-5-mini`, 128_000)],
  ['gpt-5.2', documented(400_000, `${OPENAI_DOCS}gpt-5.2`, 128_000)],
  ['gpt-5.4', documented(1_050_000, `${OPENAI_DOCS}gpt-5.4`, 128_000)],
  ['gpt-5.4-mini', documented(400_000, `${OPENAI_DOCS}gpt-5.4-mini`, 128_000)],
  ['gpt-5.5', documented(1_050_000, `${OPENAI_DOCS}gpt-5.5`, 128_000)],
  ['gpt-5.6-sol', documented(1_050_000, `${OPENAI_DOCS}gpt-5.6-sol`, 128_000)],
  ['gpt-4.1', documented(1_047_576, `${OPENAI_DOCS}gpt-4.1`, 32_768)],
  ['gpt-4o', documented(128_000, `${OPENAI_DOCS}gpt-4o`, 16_384)],
  ['o3', documented(200_000, `${OPENAI_DOCS}o3`, 100_000)],
]);
const CLAUDE_LIMITS = new Map<string, Readonly<ModelContextLimits>>([
  ['claude-sonnet-4-6', documented(1_000_000, CLAUDE_CONTEXT_DOCS, 128_000)],
  ['claude-opus-4-6', documented(1_000_000, CLAUDE_CONTEXT_DOCS, 128_000)],
  ['claude-opus-4-7', documented(1_000_000, CLAUDE_CONTEXT_DOCS, 128_000)],
  ['claude-haiku-4-5', documented(200_000, 'https://platform.claude.com/docs/en/models/haiku-4-5/overview', 64_000)],
  ['claude-haiku-4-5-20251001', documented(200_000, 'https://platform.claude.com/docs/en/models/haiku-4-5/overview', 64_000)],
]);
const KIMI_LIMITS = new Map<string, Readonly<ModelContextLimits>>([
  ['k3', documented(262_144, KIMI_CODE_DOCS, undefined,
    'Kimi Code baseline: higher-tier 1M access is not assumed; the documented Moderato limit is 262144.')],
  ['k3-256k', documented(262_144, KIMI_CODE_DOCS)],
  ['kimi-k3', documented(1_000_000, 'https://platform.kimi.ai/docs/guide/kimi-k3-quickstart', undefined,
    'Open Platform documents 1M context; decimal 1000000 is used conservatively. Output reserve must come from the adapter configuration.')],
]);

export function getModelContextLimits(provider: string, model: string): Readonly<ModelContextLimits> | undefined {
  switch (provider) {
    case 'openai':
    case 'codex': return OPENAI_LIMITS.get(model);
    case 'anthropic':
    case 'claude-direct': return CLAUDE_LIMITS.get(model);
    case 'kimi': return KIMI_LIMITS.get(model);
    default: return undefined;
  }
}

function tokenCount(value: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError(`${label} must be a nonnegative safe integer`);
  return value;
}

/** The caller supplies the resolved physical route and actual output cap. */
export function resolveModelContextBudget(input: {
  provider: string;
  model: string;
  outputReserveTokens?: number;
  safetyMarginTokens?: number;
  /** Planning leaves room for the transport envelope and subsequent tool turns. */
  purpose?: 'projected-input' | 'physical-request';
}): Readonly<PromptBudgetPolicy> {
  const limits = getModelContextLimits(input.provider, input.model);
  const logicalCeilingTokens = limits?.contextWindowTokens ?? LEGACY_PROMPT_LOGICAL_CEILING_TOKENS;
  const outputReserveTokens = tokenCount(input.outputReserveTokens ?? limits?.maxOutputTokens ?? 20_000, 'output reserve');
  const safetyMarginTokens = tokenCount(input.safetyMarginTokens ?? 20_000, 'safety margin');
  const hasOutputBound = input.outputReserveTokens !== undefined || limits?.maxOutputTokens !== undefined;
  const usableContextTokens = Math.max(0, logicalCeilingTokens - outputReserveTokens - safetyMarginTokens);
  // The projected-input cap bounds the initial source allocation, not the
  // complete serialized transport history. Applying it again at dispatch
  // rejects envelope overhead and valid tool continuations despite available
  // verified model capacity. Unknown runtimes retain the conservative cap.
  const operationalInputCapTokens = limits && hasOutputBound
    ? input.purpose === 'physical-request' ? logicalCeilingTokens : PROJECTED_OPERATIONAL_INPUT_CAP_TOKENS
    : LEGACY_PROMPT_ADMISSION_TARGET_TOKENS;
  return Object.freeze({
    schemaVersion: 1,
    provider: input.provider,
    model: input.model,
    logicalCeilingTokens,
    ...(limits?.maxOutputTokens === undefined ? {} : { maxOutputTokens: limits.maxOutputTokens }),
    outputReserveTokens,
    outputReserveSource: input.outputReserveTokens !== undefined ? 'configured' : limits?.maxOutputTokens !== undefined ? 'model-maximum' : 'legacy-assumption',
    safetyMarginTokens,
    operationalInputCapTokens,
    admissionTargetTokens: Math.min(operationalInputCapTokens, usableContextTokens),
    provenance: limits?.provenance ?? Object.freeze({
      kind: 'conservative-unknown' as const,
      note: 'No exact documented provider/model capacity: legacy 100k logical ceiling and at most 80k input; neither is a verified model guarantee.',
    }),
  });
}
